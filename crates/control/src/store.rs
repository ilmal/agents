//! Postgres store: agents, spawn attempts, approvals and the audit chain.
//! Queries are checked at runtime (no compile-time database needed).

use agents_core::audit::{self, Entry, NewEntry};
use agents_core::policy::Usage;
use serde::Serialize;
use sqlx::postgres::{PgPool, PgPoolOptions};
use sqlx::Row;
use time::OffsetDateTime;

/// Embedded migrations from `migrations/`.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// Advisory lock key that serializes audit appends.
const AUDIT_LOCK: i64 = 0x6167_656e_7473; // "agents"

/// Store error.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Database.
    #[error("database: {0}")]
    Db(#[from] sqlx::Error),
    /// Migration.
    #[error("migration: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// The database schema doesn't match this build.
    #[error("schema: {0}")]
    Schema(String),
    /// Stored JSON didn't parse.
    #[error("stored json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Lifecycle of an agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Waiting for a person to approve the spawn.
    Parked,
    /// Objects applied, pod not yet reported running.
    Starting,
    /// Pod running.
    Running,
    /// Finished and its result collected.
    Done,
    /// Failed to start or crashed.
    Failed,
    /// Killed by an operator.
    Killed,
    /// A parked spawn that a person denied.
    Denied,
}

impl Status {
    /// Database value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Parked => "parked",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
            Self::Killed => "killed",
            Self::Denied => "denied",
        }
    }
    /// Whether the agent may still hold cluster objects.
    #[must_use]
    pub fn is_live(self) -> bool {
        matches!(self, Self::Starting | Self::Running)
    }
}

/// An agent row.
#[derive(Debug, Clone, Serialize)]
pub struct AgentRow {
    /// Agent id.
    pub id: String,
    /// Template id.
    pub template_id: String,
    /// Template version at spawn.
    pub template_version: i32,
    /// Tier at spawn.
    pub tier: String,
    /// Who spawned it.
    pub caller: String,
    /// Current status.
    pub status: String,
    /// The normalized spawn request.
    pub request: serde_json::Value,
    /// Granted capabilities.
    pub granted: Vec<String>,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last heartbeat from the agent, if any.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_heartbeat: Option<OffsetDateTime>,
    /// When the result arrived, if it has.
    #[serde(with = "time::serde::rfc3339::option")]
    pub finished_at: Option<OffsetDateTime>,
    /// A stall alert is open (no heartbeat for too long).
    pub stalled: bool,
    /// What it has used through the gateway.
    pub usage: AgentUsage,
}

/// One transcript row.
#[derive(Debug, Clone, Serialize)]
pub struct MessageRow {
    /// Increasing across all agents; page with `after`.
    pub seq: i64,
    /// When the gateway saw it.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// system, user, assistant, tool (as the agent claimed, on `llm_in`), or operator.
    pub role: String,
    /// What the gateway recorded; see migration 0004.
    pub kind: String,
    /// The message.
    pub content: serde_json::Value,
}

/// Roles stored as the agent claims them; anything else is stored as `unknown`.
const AGENT_ROLES: [&str; 4] = ["system", "user", "assistant", "tool"];

fn history_hash(msgs: &[serde_json::Value]) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(Sha256::digest(serde_json::Value::from(msgs.to_vec()).to_string().as_bytes()))
}

/// One agent's use of the gateway.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct AgentUsage {
    /// Model calls.
    pub llm_calls: i64,
    /// Model tokens, including reservations for calls in flight.
    pub llm_tokens: i64,
    /// Tool calls the gateway saw, allowed or not.
    pub tool_calls: i64,
    /// Of those, denied by a layer or an approval check.
    pub tool_denies: i64,
}

/// An approval row.
#[derive(Debug, Clone, Serialize)]
pub struct ApprovalRow {
    /// Id.
    pub id: i64,
    /// Agent concerned.
    pub agent_id: String,
    /// `spawn` or `tool`.
    pub kind: String,
    /// Tool name for tool approvals.
    pub tool: Option<String>,
    /// Arguments or request.
    pub args: serde_json::Value,
    /// Risk level.
    pub level: String,
    /// Why it was parked.
    pub reason: String,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// `approved` / `denied`, once decided.
    pub decision: Option<String>,
    /// Who decided.
    pub decided_by: Option<String>,
}

/// Handle to the database.
#[derive(Clone)]
pub struct Store {
    pool: PgPool,
    metrics: std::sync::Arc<crate::metrics::Metrics>,
}

fn now_rfc3339() -> String {
    OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl Store {
    /// Connect as the app role and check that the schema matches this
    /// build. Never migrates: the app role must not create (and so own)
    /// tables, or the INSERT-only audit grant would mean nothing.
    pub async fn connect(url: &str) -> Result<Self, StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(url)
            .await?;
        let applied: Vec<(i64, Vec<u8>)> = sqlx::query_as("SELECT version, checksum FROM _sqlx_migrations WHERE success ORDER BY version")
            .fetch_all(&pool)
            .await
            .map_err(|e| StoreError::Schema(format!("cannot read migration state ({e}); run `agents-control migrate` as the database owner")))?;
        for m in MIGRATOR.iter() {
            match applied.iter().find(|(v, _)| *v == m.version) {
                None => {
                    return Err(StoreError::Schema(format!(
                        "migration {} ({}) is not applied; run `agents-control migrate` as the database owner",
                        m.version, m.description
                    )));
                }
                Some((_, sum)) if sum.as_slice() != &*m.checksum => {
                    return Err(StoreError::Schema(format!(
                        "migration {} was changed after it was applied",
                        m.version
                    )));
                }
                Some(_) => {}
            }
        }
        Ok(Self { pool, metrics: std::sync::Arc::default() })
    }

    /// This process's metrics, shared by every clone of the store.
    #[must_use]
    pub fn metrics(&self) -> &std::sync::Arc<crate::metrics::Metrics> {
        &self.metrics
    }

    /// Apply pending migrations. Run with the database owner's URL.
    pub async fn migrate(owner_url: &str) -> Result<(), StoreError> {
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(owner_url)
            .await?;
        MIGRATOR.run(&pool).await?;
        pool.close().await;
        Ok(())
    }

    /// Counters for L1.
    pub async fn usage(&self, caller: &str) -> Result<Usage, StoreError> {
        let row = sqlx::query(
            "SELECT
               (SELECT count(*) FROM spawn_attempts WHERE caller = $1 AND at > now() - interval '1 hour') AS hour,
               (SELECT count(*) FROM agents WHERE caller = $1 AND status IN ('starting','running')) AS live",
        )
        .bind(caller)
        .fetch_one(&self.pool)
        .await?;
        let hour: i64 = row.try_get("hour")?;
        let live: i64 = row.try_get("live")?;
        Ok(Usage {
            spawns_last_hour: u32::try_from(hour).unwrap_or(u32::MAX),
            running: u32::try_from(live).unwrap_or(u32::MAX),
        })
    }

    /// Record an attempt; returns its id.
    pub async fn record_attempt(&self, caller: &str, request: &serde_json::Value) -> Result<i64, StoreError> {
        let id: i64 = sqlx::query_scalar("INSERT INTO spawn_attempts (caller, request) VALUES ($1, $2) RETURNING id")
            .bind(caller)
            .bind(request)
            .fetch_one(&self.pool)
            .await?;
        Ok(id)
    }

    /// Set an attempt's outcome.
    pub async fn finish_attempt(&self, id: i64, outcome: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE spawn_attempts SET outcome = $2 WHERE id = $1").bind(id).bind(outcome).execute(&self.pool).await?;
        Ok(())
    }

    /// Record why an attempt was refused, so the judge sees the reason rather
    /// than only that something was denied.
    pub async fn finish_attempt_reason(&self, id: i64, outcome: &str, reason: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE spawn_attempts SET outcome = $2, deny_reason = left($3, 500) WHERE id = $1")
            .bind(id)
            .bind(outcome)
            .bind(reason)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// The caller's recent attempts before `before_id`, newest first, with the
    /// reason for any refusal.
    ///
    /// A refusal is only recorded after the judge has judged it, so counting
    /// refusals forever would mean every later attempt of a caller with a few
    /// denials looked like an escalation, and the window could never drain.
    /// The window is therefore bounded in time: a burst within minutes is
    /// what escalation looks like, while a caller who stops is not locked out.
    pub async fn recent_attempts(&self, caller: &str, before_id: i64, n: i64, within: i64) -> Result<Vec<serde_json::Value>, StoreError> {
        let rows = sqlx::query(
            // Transport failures (guard unreachable) are not refusals: they
            // say nothing about the caller, so they never count as escalation.
            "SELECT at, request, outcome, deny_reason FROM spawn_attempts
             WHERE caller = $1 AND id < $2 AND at > now() - make_interval(secs => $4)
               AND (outcome NOT LIKE 'deny%' OR deny_reason NOT LIKE '%transport:%')
             ORDER BY id DESC LIMIT $3",
        )
        .bind(caller)
        .bind(before_id)
        .bind(n)
        .bind(within)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                let at: OffsetDateTime = r.try_get("at")?;
                let request: serde_json::Value = r.try_get("request")?;
                let outcome: Option<String> = r.try_get("outcome")?;
                let reason: Option<String> = r.try_get("deny_reason")?;
                Ok(serde_json::json!({
                    "at": at.format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
                    "request": request,
                    "deny_reason": reason,
                    "outcome": outcome,
                }))
            })
            .collect()
    }

    /// Append to the audit chain. Serialized with an advisory lock so two
    /// writers can't fork the chain.
    pub async fn audit(&self, source: &str, agent: Option<&str>, event: &str, detail: serde_json::Value) -> Result<Entry, StoreError> {
        let r = self.append_audit(source, agent, event, detail).await;
        self.metrics.audit_write(source, r.is_ok());
        r
    }

    async fn append_audit(&self, source: &str, agent: Option<&str>, event: &str, detail: serde_json::Value) -> Result<Entry, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)").bind(AUDIT_LOCK).execute(&mut *tx).await?;
        let last = sqlx::query("SELECT seq, at, source, agent, event, detail, prev, hash FROM audit ORDER BY seq DESC LIMIT 1")
            .fetch_optional(&mut *tx)
            .await?
            .map(|r| row_to_entry(&r))
            .transpose()?;
        let e = audit::next(
            last.as_ref(),
            NewEntry { at: now_rfc3339(), source: source.into(), agent: agent.map(Into::into), event: event.into(), detail },
        );
        sqlx::query("INSERT INTO audit (seq, at, source, agent, event, detail, prev, hash) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
            .bind(i64::try_from(e.seq).unwrap_or(i64::MAX))
            .bind(&e.at)
            .bind(&e.source)
            .bind(&e.agent)
            .bind(&e.event)
            .bind(serde_json::to_string(&e.detail)?)
            .bind(&e.prev)
            .bind(&e.hash)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(e)
    }

    /// Audit entries with `seq > after`, oldest first.
    pub async fn audit_page(&self, after: i64, limit: i64, agent: Option<&str>) -> Result<Vec<Entry>, StoreError> {
        let rows = sqlx::query(
            "SELECT seq, at, source, agent, event, detail, prev, hash FROM audit
             WHERE seq > $1 AND ($3::text IS NULL OR agent = $3) ORDER BY seq LIMIT $2",
        )
        .bind(after)
        .bind(limit)
        .bind(agent)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_entry).collect()
    }

    /// The newest `limit` audit entries, oldest first. The caller passes the
    /// last seq it already has; nothing newer means an empty vector, which is
    /// how the dashboard tells "no new rows" from "a page of old ones".
    pub async fn audit_tail(&self, before: Option<i64>, limit: i64) -> Result<Vec<Entry>, StoreError> {
        let rows = sqlx::query(
            "SELECT seq, at, source, agent, event, detail, prev, hash FROM audit
             WHERE ($1::bigint IS NULL OR seq < $1)
             ORDER BY seq DESC LIMIT $2",
        )
        .bind(before)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut out: Vec<Entry> = rows.iter().map(row_to_entry).collect::<Result<_, _>>()?;
        out.reverse();
        Ok(out)
    }

    /// The whole chain, for verification.
    pub async fn audit_all(&self) -> Result<Vec<Entry>, StoreError> {
        let rows = sqlx::query("SELECT seq, at, source, agent, event, detail, prev, hash FROM audit ORDER BY seq")
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(row_to_entry).collect()
    }

    /// Insert a new agent, unless the caller already has `max_live` live
    /// agents. Counting and inserting happen under a per-caller lock, so
    /// concurrent spawns can't both slip under the limit while L2 runs.
    /// Returns whether the row was inserted.
    #[allow(clippy::too_many_arguments)]
    pub async fn insert_agent(
        &self,
        id: &str,
        template_id: &str,
        template_version: u32,
        tier: &str,
        caller: &str,
        status: Status,
        request: &serde_json::Value,
        granted: &[String],
        max_live: u32,
    ) -> Result<bool, StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))").bind(caller).execute(&mut *tx).await?;
        let live: i64 = sqlx::query_scalar("SELECT count(*) FROM agents WHERE caller = $1 AND status IN ('starting','running')")
            .bind(caller)
            .fetch_one(&mut *tx)
            .await?;
        if live >= i64::from(max_live) {
            return Ok(false);
        }
        sqlx::query(
            "INSERT INTO agents (id, template_id, template_version, tier, caller, status, request, granted)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)",
        )
        .bind(id)
        .bind(template_id)
        .bind(i32::try_from(template_version).unwrap_or(i32::MAX))
        .bind(tier)
        .bind(caller)
        .bind(status.as_str())
        .bind(request)
        .bind(granted)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Move an agent to `to` only if it is currently in one of `from`.
    /// Returns whether the row changed, so concurrent kills/approvals race safely.
    pub async fn transition(&self, id: &str, from: &[Status], to: Status) -> Result<bool, StoreError> {
        let from: Vec<&str> = from.iter().map(|s| s.as_str()).collect();
        let n = sqlx::query("UPDATE agents SET status = $3, updated_at = now() WHERE id = $1 AND status = ANY($2)")
            .bind(id)
            .bind(&from)
            .bind(to.as_str())
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(n == 1)
    }

    /// One agent.
    pub async fn agent(&self, id: &str) -> Result<Option<AgentRow>, StoreError> {
        let r = sqlx::query(AGENT_SELECT_ONE).bind(id).fetch_optional(&self.pool).await?;
        r.as_ref().map(row_to_agent).transpose()
    }

    /// Agents, newest first; only `caller`'s when given.
    pub async fn agents(&self, caller: Option<&str>, limit: i64) -> Result<Vec<AgentRow>, StoreError> {
        let rows = sqlx::query(AGENT_SELECT_MANY).bind(caller).bind(limit).fetch_all(&self.pool).await?;
        rows.iter().map(row_to_agent).collect()
    }

    /// Park something for a person.
    pub async fn insert_approval(
        &self,
        agent_id: &str,
        kind: &str,
        tool: Option<&str>,
        args: &serde_json::Value,
        level: &str,
        reason: &str,
    ) -> Result<i64, StoreError> {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO approvals (agent_id, kind, tool, args, level, reason) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id",
        )
        .bind(agent_id)
        .bind(kind)
        .bind(tool)
        .bind(args)
        .bind(level)
        .bind(reason)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    /// Undecided approvals, oldest first.
    pub async fn open_approvals(&self) -> Result<Vec<ApprovalRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, agent_id, kind, tool, args, level, reason, created_at, decision, decided_by
             FROM approvals WHERE decided_at IS NULL ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_approval).collect()
    }

    /// Decide an approval exactly once. `None` if already decided or missing.
    pub async fn decide(&self, id: i64, approved: bool, by: &str) -> Result<Option<ApprovalRow>, StoreError> {
        let r = sqlx::query(
            "UPDATE approvals SET decided_at = now(), decision = $2, decided_by = $3
             WHERE id = $1 AND decided_at IS NULL
             RETURNING id, agent_id, kind, tool, args, level, reason, created_at, decision, decided_by",
        )
        .bind(id)
        .bind(if approved { "approved" } else { "denied" })
        .bind(by)
        .fetch_optional(&self.pool)
        .await?;
        r.as_ref().map(row_to_approval).transpose()
    }
}

/// A tool call the gateway recorded.
#[derive(Debug, Clone, Serialize)]
pub struct ToolCallRow {
    /// When.
    pub at: String,
    /// Tool.
    pub tool: String,
    /// Arguments.
    pub args: serde_json::Value,
    /// `allow`, `deny:l1`, `deny:l2`, `park`, `error`.
    pub outcome: String,
}

impl Store {
    /// Record a tool call and its outcome.
    pub async fn record_tool_call(
        &self,
        agent: &str,
        tool: &str,
        args: &serde_json::Value,
        outcome: &str,
        approval: Option<i64>,
    ) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("INSERT INTO tool_calls (agent_id, tool, args, outcome, approval_id) VALUES ($1,$2,$3,$4,$5)")
            .bind(agent)
            .bind(tool)
            .bind(args)
            .bind(outcome)
            .bind(approval)
            .execute(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO messages (agent_id, role, kind, content) VALUES ($1, 'tool', 'tool_call', $2)")
            .bind(agent)
            .bind(serde_json::json!({ "tool": tool, "arguments": args, "outcome": outcome, "approval_id": approval }))
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The agent's most recent tool calls, newest first.
    pub async fn recent_tool_calls(
        &self,
        agent: &str,
        n: i64,
    ) -> Result<Vec<ToolCallRow>, StoreError> {
        let rows = sqlx::query("SELECT at, tool, args, outcome FROM tool_calls WHERE agent_id = $1 ORDER BY id DESC LIMIT $2")
            .bind(agent)
            .bind(n)
            .fetch_all(&self.pool)
            .await?;
        rows.iter()
            .map(|r| {
                let at: OffsetDateTime = r.try_get("at")?;
                Ok(ToolCallRow {
                    at: at
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_default(),
                    tool: r.try_get("tool")?,
                    args: r.try_get("args")?,
                    outcome: r.try_get("outcome")?,
                })
            })
            .collect()
    }

    /// Use an approved tool call exactly once: same agent, tool and
    /// arguments as approved, not used before. Returns whether it matched.
    pub async fn consume_tool_approval(
        &self,
        id: i64,
        agent: &str,
        tool: &str,
        args: &serde_json::Value,
    ) -> Result<bool, StoreError> {
        let n = sqlx::query(
            "UPDATE approvals SET consumed_at = now()
             WHERE id = $1 AND agent_id = $2 AND kind = 'tool' AND tool = $3 AND args = $4
               AND decision = 'approved' AND consumed_at IS NULL",
        )
        .bind(id)
        .bind(agent)
        .bind(tool)
        .bind(args)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    /// One approval, for the agent that owns it.
    pub async fn approval_for(
        &self,
        id: i64,
        agent: &str,
    ) -> Result<Option<ApprovalRow>, StoreError> {
        let r = sqlx::query(
            "SELECT id, agent_id, kind, tool, args, level, reason, created_at, decision, decided_by
             FROM approvals WHERE id = $1 AND agent_id = $2",
        )
        .bind(id)
        .bind(agent)
        .fetch_optional(&self.pool)
        .await?;
        r.as_ref().map(row_to_approval).transpose()
    }

    /// Reserve `tokens` of the agent's model budget. Atomic: concurrent
    /// calls can't overshoot. Returns false when the budget would be exceeded.
    pub async fn reserve_tokens(
        &self,
        agent: &str,
        tokens: i64,
        budget: i64,
    ) -> Result<bool, StoreError> {
        sqlx::query("INSERT INTO llm_usage (agent_id) VALUES ($1) ON CONFLICT DO NOTHING")
            .bind(agent)
            .execute(&self.pool)
            .await?;
        let n = sqlx::query("UPDATE llm_usage SET tokens = tokens + $2, updated_at = now() WHERE agent_id = $1 AND tokens + $2 <= $3")
            .bind(agent)
            .bind(tokens)
            .bind(budget)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(n == 1)
    }

    /// Replace a reservation with what the call actually used.
    pub async fn settle_tokens(
        &self,
        agent: &str,
        reserved: i64,
        used: i64,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE llm_usage SET tokens = GREATEST(tokens - $2 + $3, 0), calls = calls + 1, updated_at = now() WHERE agent_id = $1")
            .bind(agent)
            .bind(reserved)
            .bind(used)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Tokens used (and reserved) so far.
    pub async fn tokens_used(&self, agent: &str) -> Result<i64, StoreError> {
        let n: Option<i64> = sqlx::query_scalar("SELECT tokens FROM llm_usage WHERE agent_id = $1")
            .bind(agent)
            .fetch_optional(&self.pool)
            .await?;
        Ok(n.unwrap_or(0))
    }

    /// Mark the agent alive now, and clear a stall alert if one was raised.
    /// Returns whether a stall alert was cleared.
    pub async fn heartbeat(&self, agent: &str) -> Result<bool, StoreError> {
        let cleared: Option<bool> = sqlx::query_scalar(
            "UPDATE agents SET last_heartbeat = now(), stall_alerted_at = NULL
             WHERE id = $1 RETURNING (SELECT stall_alerted_at IS NOT NULL FROM agents WHERE id = $1)",
        )
        .bind(agent)
        .fetch_optional(&self.pool)
        .await?;
        Ok(cleared.unwrap_or(false))
    }

    /// Store the agent's result and move it from running to done, once.
    pub async fn finish(
        &self,
        agent: &str,
        result: &serde_json::Value,
    ) -> Result<bool, StoreError> {
        // A result that carries an error is a failed run, not a finished one:
        // otherwise a crashed run is indistinguishable from a successful one
        // everywhere the status is read.
        let failed = result.get("status").and_then(serde_json::Value::as_str) == Some("error");
        let status = if failed { "failed" } else { "done" };
        let n = sqlx::query(
            "UPDATE agents SET result = $2, status = $3, finished_at = now(), updated_at = now()
             WHERE id = $1 AND status = 'running'",
        )
        .bind(agent)
        .bind(result)
        .bind(status)
        .execute(&self.pool)
        .await?
        .rows_affected();
        Ok(n == 1)
    }

    /// Agents that finished recently carrying a `follow_up` request, that were
    /// not themselves started by the chainer (so chains cannot loop).
    pub async fn pending_follow_ups(
        &self,
        chainer: &str,
    ) -> Result<Vec<(String, serde_json::Value)>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, result->'answer'->'follow_up' AS fu FROM agents
             WHERE status IN ('done','failed')
               AND finished_at > now() - interval '30 minutes'
               AND caller <> $1
               AND result->'answer'->'follow_up' IS NOT NULL",
        )
        .bind(chainer)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::new();
        for r in rows {
            let id: String = r.try_get("id")?;
            let fu: serde_json::Value = r.try_get("fu")?;
            out.push((id, fu));
        }
        Ok(out)
    }

    /// Whether a run of `template` was spawned in the last `minutes` minutes
    /// (any caller), so a chain does not duplicate the scheduler's own run.
    pub async fn template_spawned_recently(&self, template: &str, minutes: i64) -> Result<bool, StoreError> {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM agents WHERE template_id = $1 AND created_at > now() - make_interval(mins => $2::int)",
        )
        .bind(template)
        .bind(i32::try_from(minutes).unwrap_or(i32::MAX))
        .fetch_one(&self.pool)
        .await?;
        Ok(n > 0)
    }

    /// Whether this agent+template pair has already been chained.
    pub async fn follow_up_chained(&self, agent: &str, template: &str) -> Result<bool, StoreError> {
        let n: i64 = sqlx::query_scalar(
            // audit.detail is stored as text, so cast before the json operator.
            "SELECT count(*) FROM audit WHERE agent = $1 AND event = 'agent.follow_up' AND detail::jsonb->>'template' = $2",
        )
        .bind(agent)
        .bind(template)
        .fetch_one(&self.pool)
        .await?;
        Ok(n > 0)
    }

    /// The stored result, if any.
    pub async fn result(&self, agent: &str) -> Result<Option<serde_json::Value>, StoreError> {
        let r: Option<Option<serde_json::Value>> =
            sqlx::query_scalar("SELECT result FROM agents WHERE id = $1")
                .bind(agent)
                .fetch_optional(&self.pool)
                .await?;
        Ok(r.flatten())
    }

    /// Append a transcript row; returns its `seq`.
    pub async fn add_message(&self, agent: &str, role: &str, kind: &str, content: &serde_json::Value) -> Result<i64, StoreError> {
        Ok(sqlx::query_scalar("INSERT INTO messages (agent_id, role, kind, content) VALUES ($1, $2, $3, $4) RETURNING seq")
            .bind(agent)
            .bind(role)
            .bind(kind)
            .bind(content)
            .fetch_one(&self.pool)
            .await?)
    }

    /// Transcript rows after `after`, oldest first, optionally only some kinds.
    pub async fn messages(&self, agent: &str, after: i64, limit: i64, kinds: Option<&[&str]>) -> Result<Vec<MessageRow>, StoreError> {
        let kinds: Option<Vec<String>> = kinds.map(|k| k.iter().map(|&x| x.to_owned()).collect());
        let rows = sqlx::query(
            "SELECT seq, at, role, kind, content FROM messages
             WHERE agent_id = $1 AND seq > $2 AND ($4::text[] IS NULL OR kind = ANY($4))
             ORDER BY seq LIMIT $3",
        )
        .bind(agent)
        .bind(after)
        .bind(limit)
        .bind(kinds)
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| {
                Ok(MessageRow {
                    seq: r.try_get("seq")?,
                    at: r.try_get("at")?,
                    role: r.try_get("role")?,
                    kind: r.try_get("kind")?,
                    content: r.try_get("content")?,
                })
            })
            .collect()
    }

    /// Store the part of a model request's message history not stored yet.
    /// Agents resend their whole history each call; when the stored part is
    /// a prefix of the new request only the tail is new. Anything else is a
    /// rewrite of history, stored whole with `rewrite: true` so it shows.
    pub async fn record_llm_input(&self, agent: &str, msgs: &[serde_json::Value]) -> Result<(), StoreError> {
        let mut tx = self.pool.begin().await?;
        let prev = sqlx::query("SELECT msg_count, msg_hash FROM llm_usage WHERE agent_id = $1 FOR UPDATE")
            .bind(agent)
            .fetch_optional(&mut *tx)
            .await?;
        let (count, hash): (i32, String) = match prev {
            Some(r) => (r.try_get("msg_count")?, r.try_get("msg_hash")?),
            None => (0, String::new()),
        };
        let count = usize::try_from(count).unwrap_or(usize::MAX);
        let fresh = match msgs.get(..count) {
            Some(_) if count == 0 => Some(msgs),
            Some(prefix) if history_hash(prefix) == hash => msgs.get(count..),
            _ => None,
        };
        let insert = "INSERT INTO messages (agent_id, role, kind, content) VALUES ($1, $2, 'llm_in', $3)";
        if let Some(tail) = fresh {
            for m in tail {
                let claimed = m.get("role").and_then(serde_json::Value::as_str).unwrap_or_default();
                let role = AGENT_ROLES.iter().find(|&&r| r == claimed).copied().unwrap_or("unknown");
                sqlx::query(insert).bind(agent).bind(role).bind(m).execute(&mut *tx).await?;
            }
        } else {
            let whole = serde_json::json!({ "rewrite": true, "messages": msgs });
            sqlx::query(insert).bind(agent).bind("unknown").bind(whole).execute(&mut *tx).await?;
        }
        sqlx::query(
            "INSERT INTO llm_usage (agent_id, msg_count, msg_hash) VALUES ($1, $2, $3)
             ON CONFLICT (agent_id) DO UPDATE SET msg_count = $2, msg_hash = $3",
        )
        .bind(agent)
        .bind(i32::try_from(msgs.len()).unwrap_or(i32::MAX))
        .bind(history_hash(msgs))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(())
    }

    /// An interactive agent's latest answer, while it keeps running.
    pub async fn set_answer(&self, agent: &str, answer: &serde_json::Value) -> Result<bool, StoreError> {
        let n = sqlx::query("UPDATE agents SET result = $2, updated_at = now() WHERE id = $1 AND status = 'running'")
            .bind(agent)
            .bind(answer)
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(n == 1)
    }

    /// Agents that finished more than `after_secs` ago and still have objects
    /// in the cluster.
    pub async fn reapable(&self, after_secs: u32) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query(
            // Any agent whose pod has stopped is reclaimable: `done` never
            // sets a kill switch, but `failed` and `killed` leave the pod and
            // its skill ConfigMap behind forever if only `done` is swept.
            "SELECT id FROM agents
               WHERE status IN ('done', 'failed', 'killed') AND reaped_at IS NULL
                 AND COALESCE(finished_at, updated_at) < now() - ($1::float8 * interval '1 second')
               ORDER BY COALESCE(finished_at, updated_at) LIMIT 100",
        )
        .bind(f64::from(after_secs))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| r.try_get("id").map_err(StoreError::from)).collect()
    }

    /// Parked agents older than `secs`, for the reaper to refuse.
    pub async fn parked_expired(&self, secs: u32) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query(
            "SELECT id FROM agents WHERE status = 'parked' AND created_at < now() - ($1::float8 * interval '1 second') LIMIT 50",
        )
        .bind(f64::from(secs))
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(|r| r.try_get("id").map_err(StoreError::from)).collect()
    }

    /// Agents still marked running, so the reaper can check whether their pod
    /// has actually exited.
    pub async fn running_ids(&self) -> Result<Vec<String>, StoreError> {
        let rows = sqlx::query("SELECT id FROM agents WHERE status = 'running' AND reaped_at IS NULL LIMIT 200")
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(|r| r.try_get("id").map_err(StoreError::from)).collect()
    }

    /// Record that an agent's cluster objects are gone.
    pub async fn mark_reaped(&self, agent: &str) -> Result<(), StoreError> {
        sqlx::query("UPDATE agents SET reaped_at = now() WHERE id = $1").bind(agent).execute(&self.pool).await?;
        Ok(())
    }

    /// When an agent's objects were deleted after it finished, if they were.
    pub async fn reaped_at(&self, agent: &str) -> Result<Option<OffsetDateTime>, StoreError> {
        let r = sqlx::query("SELECT reaped_at FROM agents WHERE id = $1").bind(agent).fetch_optional(&self.pool).await?;
        Ok(match r {
            Some(r) => r.try_get("reaped_at")?,
            None => None,
        })
    }

    /// Running agents silent for longer than `after_secs` that haven't been
    /// flagged yet. Flags them in the same statement, so two gateway
    /// replicas never alert twice for one stall.
    pub async fn flag_stalled(
        &self,
        after_secs: u32,
    ) -> Result<Vec<(String, Option<OffsetDateTime>)>, StoreError> {
        let rows = sqlx::query(
            "UPDATE agents SET stall_alerted_at = now()
             WHERE status = 'running' AND stall_alerted_at IS NULL
               AND COALESCE(last_heartbeat, updated_at) < now() - ($1::float8 * interval '1 second')
             RETURNING id, last_heartbeat",
        )
        .bind(f64::from(after_secs))
        .fetch_all(&self.pool)
        .await?;
        rows.iter()
            .map(|r| Ok((r.try_get("id")?, r.try_get("last_heartbeat")?)))
            .collect()
    }
}

impl Store {
    /// What the scrape reports from the database: agents by status, stalled
    /// agents, open approvals and the audit log's size. Counts only; nothing
    /// per agent leaves this function.
    pub async fn metrics_snapshot(&self) -> Result<crate::metrics::StoreSnapshot, StoreError> {
        let mut snap = crate::metrics::StoreSnapshot::default();
        let by_status = sqlx::query("SELECT status, count(*) AS n FROM agents GROUP BY status").fetch_all(&self.pool).await?;
        for r in &by_status {
            snap.agents_by_status.insert(r.try_get("status")?, r.try_get("n")?);
        }
        snap.stalled = sqlx::query_scalar("SELECT count(*) FROM agents WHERE status = 'running' AND stall_alerted_at IS NOT NULL")
            .fetch_one(&self.pool)
            .await?;
        let pending = sqlx::query(
            "SELECT kind, count(*) AS n, COALESCE(EXTRACT(EPOCH FROM now() - min(created_at)), 0)::float8 AS oldest
             FROM approvals WHERE decided_at IS NULL GROUP BY kind",
        )
        .fetch_all(&self.pool)
        .await?;
        for r in &pending {
            snap.pending.insert(r.try_get("kind")?, (r.try_get("n")?, r.try_get("oldest")?));
        }
        let audit = sqlx::query("SELECT count(*) AS n, COALESCE(max(seq), -1) AS head FROM audit").fetch_one(&self.pool).await?;
        snap.audit_entries = audit.try_get("n")?;
        snap.audit_head = audit.try_get("head")?;
        Ok(snap)
    }
}

/// The agent columns plus gateway usage; a macro so the queries stay `&'static str`.
macro_rules! agent_select {
    ($tail:literal) => {
        concat!("SELECT a.id, a.template_id, a.template_version, a.tier, a.caller, a.status, a.request, a.granted, a.created_at, a.last_heartbeat,
        a.finished_at, a.stall_alerted_at IS NOT NULL AS stalled,
        COALESCE(u.calls, 0) AS llm_calls, COALESCE(u.tokens, 0) AS llm_tokens,
        (SELECT count(*) FROM tool_calls t WHERE t.agent_id = a.id) AS tool_calls,
        (SELECT count(*) FROM tool_calls t WHERE t.agent_id = a.id AND t.outcome LIKE 'deny%') AS tool_denies
    FROM agents a LEFT JOIN llm_usage u ON u.agent_id = a.id", $tail)
    };
}
const AGENT_SELECT_ONE: &str = agent_select!(" WHERE a.id = $1");
const AGENT_SELECT_MANY: &str = agent_select!(" WHERE ($1::text IS NULL OR a.caller = $1) ORDER BY a.created_at DESC LIMIT $2");

fn row_to_entry(r: &sqlx::postgres::PgRow) -> Result<Entry, StoreError> {
    let seq: i64 = r.try_get("seq")?;
    let detail: String = r.try_get("detail")?;
    Ok(Entry {
        seq: u64::try_from(seq).unwrap_or_default(),
        at: r.try_get("at")?,
        source: r.try_get("source")?,
        agent: r.try_get("agent")?,
        event: r.try_get("event")?,
        detail: serde_json::from_str(&detail)?,
        prev: r.try_get("prev")?,
        hash: r.try_get("hash")?,
    })
}

fn row_to_agent(r: &sqlx::postgres::PgRow) -> Result<AgentRow, StoreError> {
    Ok(AgentRow {
        id: r.try_get("id")?,
        template_id: r.try_get("template_id")?,
        template_version: r.try_get("template_version")?,
        tier: r.try_get("tier")?,
        caller: r.try_get("caller")?,
        status: r.try_get("status")?,
        request: r.try_get("request")?,
        granted: r.try_get("granted")?,
        created_at: r.try_get("created_at")?,
        last_heartbeat: r.try_get("last_heartbeat")?,
        finished_at: r.try_get("finished_at")?,
        stalled: r.try_get("stalled")?,
        usage: AgentUsage {
            llm_calls: r.try_get("llm_calls")?,
            llm_tokens: r.try_get("llm_tokens")?,
            tool_calls: r.try_get("tool_calls")?,
            tool_denies: r.try_get("tool_denies")?,
        },
    })
}

fn row_to_approval(r: &sqlx::postgres::PgRow) -> Result<ApprovalRow, StoreError> {
    Ok(ApprovalRow {
        id: r.try_get("id")?,
        agent_id: r.try_get("agent_id")?,
        kind: r.try_get("kind")?,
        tool: r.try_get("tool")?,
        args: r.try_get("args")?,
        level: r.try_get("level")?,
        reason: r.try_get("reason")?,
        created_at: r.try_get("created_at")?,
        decision: r.try_get("decision")?,
        decided_by: r.try_get("decided_by")?,
    })
}
