//! The one path every spawn takes, whichever door it came through:
//! identity (from auth) → template → usage → L1 → L2 → park, deny or launch.
//! Every step lands in the audit chain.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use agents_core::guard::{combine, Outcome};
use agents_core::ids::{AgentId, TemplateId};
use agents_core::model::{Capability, Level, Scope, SpawnRequest, Template};
use agents_core::policy::{check_spawn, ClusterCaps, L1Report};
use agents_core::render::{object_name, render, RenderConfig};
use serde::Serialize;
use serde_json::json;

use crate::config::CallerConfig;
use crate::guard_client::Guard;
use crate::spawner::Spawner;
use crate::store::{Status, Store, StoreError};

/// How many earlier requests from the same caller the guard sees.
const GUARD_WINDOW: i64 = 10;

/// Shared state.
pub struct Orchestrator {
    /// Database.
    pub store: Store,
    /// Template registry, fixed at startup.
    pub templates: BTreeMap<TemplateId, Template>,
    /// Rendering settings.
    pub render: RenderConfig,
    /// Cluster or dry run.
    pub spawner: Spawner,
    /// Semantic guard.
    pub guard: Guard,
    /// What the cluster supports, read at startup.
    pub cluster: ClusterCaps,
    /// Where template skills are read from.
    pub skills: crate::skills::Skills,
}

/// Result of a spawn attempt, returned to the caller.
#[derive(Debug, Serialize)]
#[serde(tag = "result", rename_all = "lowercase")]
pub enum SpawnResult {
    /// Running (or starting).
    Spawned {
        /// The new agent.
        agent_id: String,
    },
    /// Waiting for a person.
    Parked {
        /// The parked agent.
        agent_id: String,
        /// Approval to decide.
        approval_id: i64,
        /// Why.
        reason: String,
    },
    /// Refused.
    Denied {
        /// Why.
        reason: String,
        /// L1 checks, if L1 was the refusal.
        checks: Option<L1Report>,
    },
}

/// Orchestrator error. Never includes a partial spawn: failures after
/// apply are recorded as `failed` agents.
#[derive(Debug, thiserror::Error)]
pub enum OrchestratorError {
    /// Store.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Not found or not visible to this caller.
    #[error("not found")]
    NotFound,
    /// Caller lacks the scope.
    #[error("forbidden: {0}")]
    Forbidden(&'static str),
    /// Already decided or in the wrong state.
    #[error("conflict: {0}")]
    Conflict(&'static str),
}

/// Largest follow-up message, in bytes.
pub const MAX_FOLLOW_UP: usize = 16 * 1024;

fn new_agent_id() -> AgentId {
    AgentId::from_random(rand::random())
}

impl Orchestrator {
    /// Handle one spawn request. `caller` comes from authentication; the
    /// request's own `caller_identity` is overwritten with it.
    pub async fn spawn(self: &Arc<Self>, caller: &CallerConfig, mut req: SpawnRequest) -> Result<SpawnResult, OrchestratorError> {
        req.caller_identity = caller.identity();
        let caller_id = caller.id.as_str();
        let req_json = serde_json::to_value(&req).unwrap_or_default();

        let template = self.templates.get(&req.template_id);
        let usage = self.store.usage(caller_id).await?;
        let attempt = self.store.record_attempt(caller_id, &req_json).await?;

        // L1.
        let l1 = check_spawn(&req, template, Some(&caller.policy), usage, &self.cluster);
        self.store
            .audit("control", None, "spawn.l1", json!({ "caller": caller_id, "template": req.template_id, "passed": l1.passed(), "checks": l1.checks }))
            .await?;
        let Some(template) = template.filter(|_| l1.passed()) else {
            self.store.finish_attempt(attempt, "deny:l1").await?;
            self.store.audit("control", None, "spawn.deny", json!({ "caller": caller_id, "layer": "l1", "failed": l1.failed() })).await?;
            return Ok(SpawnResult::Denied { reason: format!("L1: {}", l1.failed().join(", ")), checks: Some(l1) });
        };

        // L2: every spawn is judged; critical templates also need a person.
        let recent = self.store.recent_attempts(caller_id, attempt, GUARD_WINDOW).await?;
        let l2 = self.guard.judge_spawn(template, &req, &recent).await;
        self.store
            .audit("guard", None, "spawn.l2", match &l2 {
                Ok(r) => json!({ "caller": caller_id, "verdict": r.verdict, "reason": r.reason }),
                Err(e) => json!({ "caller": caller_id, "failure": e.to_string() }),
            })
            .await?;
        let level = template.tier.max(Level::High);
        let level = if template.tier == Level::Critical { Level::Critical } else { level };
        let outcome = combine(true, level, Some(l2));

        let granted: BTreeSet<Capability> = req.requested_capabilities.iter().copied().collect();
        let granted_s: Vec<String> = granted.iter().map(|c| c.as_str().to_owned()).collect();
        let agent = new_agent_id();

        match outcome {
            Outcome::Deny { reason } => {
                self.store.finish_attempt(attempt, "deny:l2").await?;
                self.store.audit("control", None, "spawn.deny", json!({ "caller": caller_id, "layer": "l2", "reason": reason })).await?;
                Ok(SpawnResult::Denied { reason, checks: None })
            }
            Outcome::Park { reason } => {
                if !self
                    .store
                    .insert_agent(agent.as_str(), template.id.as_str(), template.version, template.tier.as_str(), caller_id, Status::Parked, &req_json, &granted_s, caller.policy.max_running)
                    .await?
                {
                    return self.lost_race(attempt, caller_id).await;
                }
                let approval = self.store.insert_approval(agent.as_str(), "spawn", None, &req_json, template.tier.as_str(), &reason).await?;
                self.store.finish_attempt(attempt, "park").await?;
                self.store.audit("control", Some(agent.as_str()), "spawn.park", json!({ "approval": approval, "reason": reason })).await?;
                Ok(SpawnResult::Parked { agent_id: agent.to_string(), approval_id: approval, reason })
            }
            Outcome::Allow => {
                if !self
                    .store
                    .insert_agent(agent.as_str(), template.id.as_str(), template.version, template.tier.as_str(), caller_id, Status::Starting, &req_json, &granted_s, caller.policy.max_running)
                    .await?
                {
                    return self.lost_race(attempt, caller_id).await;
                }
                self.store.finish_attempt(attempt, "allow").await?;
                self.store.audit("control", Some(agent.as_str()), "spawn.allow", json!({ "template": template.id, "version": template.version, "granted": granted_s })).await?;
                self.launch(template, &agent, &granted).await?;
                Ok(SpawnResult::Spawned { agent_id: agent.to_string() })
            }
        }
    }

    /// Another spawn from the same caller took the last slot while L2 ran.
    async fn lost_race(&self, attempt: i64, caller_id: &str) -> Result<SpawnResult, OrchestratorError> {
        self.store.finish_attempt(attempt, "deny:concurrency").await?;
        self.store.audit("control", None, "spawn.deny", json!({ "caller": caller_id, "layer": "l1", "failed": ["concurrency-limit"], "note": "rechecked at insert" })).await?;
        Ok(SpawnResult::Denied { reason: "L1: concurrency-limit".into(), checks: None })
    }

    /// Render and apply; records the result.
    async fn launch(&self, template: &Template, agent: &AgentId, granted: &BTreeSet<Capability>) -> Result<(), OrchestratorError> {
        let mut rendered = match render(template, agent, granted, &self.render) {
            Ok(r) => r,
            Err(e) => {
                self.store.transition(agent.as_str(), &[Status::Starting], Status::Failed).await?;
                self.store.audit("control", Some(agent.as_str()), "agent.render_failed", json!({ "error": e.to_string() })).await?;
                return Ok(());
            }
        };
        // Skills come from the control plane, never from the pod: read each
        // allowlisted skill's text and hand it over as a read-only ConfigMap.
        // A template asking for a skill that cannot be read fails the launch
        // rather than starting an agent with a partial skill set.
        if let Some(files) = self.skills.load(template).await {
            if let Some(mut cm) = agents_core::render::skill_bundle(agent, template, &files) {
                cm.metadata.namespace = Some(self.render.namespace.clone());
                rendered.skills = Some(cm);
            } else if !template.skills.is_empty() {
                self.store.transition(agent.as_str(), &[Status::Starting], Status::Failed).await?;
                self.store.audit(
                    "control",
                    Some(agent.as_str()),
                    "agent.skills_unavailable",
                    json!({ "skills": template.skills.iter().map(ToString::to_string).collect::<Vec<_>>() }),
                ).await?;
                return Ok(());
            }
        }
        match self.spawner.apply(&rendered).await {
            Ok(()) => {
                self.store.transition(agent.as_str(), &[Status::Starting], Status::Running).await?;
                self.store.audit("control", Some(agent.as_str()), "agent.created", json!({ "objects": ["NetworkPolicy", "ServiceAccount", "Pod"], "name": object_name(agent) })).await?;
            }
            Err(e) => {
                self.store.transition(agent.as_str(), &[Status::Starting], Status::Failed).await?;
                self.store.audit("control", Some(agent.as_str()), "agent.apply_failed", json!({ "error": e.to_string() })).await?;
            }
        }
        Ok(())
    }

    /// Decide a parked item. The approver needs `approve:<level>` at or
    /// above the item's level.
    pub async fn decide(&self, who: &CallerConfig, approval_id: i64, approve: bool) -> Result<String, OrchestratorError> {
        let open = self.store.open_approvals().await?;
        let item = open.into_iter().find(|a| a.id == approval_id).ok_or(OrchestratorError::NotFound)?;
        let level = Level::parse(&item.level).unwrap_or(Level::Critical);
        let may = who.scopes.iter().any(|s| matches!(s, Scope::ApproveUpTo(l) if *l >= level));
        if !may {
            return Err(OrchestratorError::Forbidden("needs approve scope for this level"));
        }
        let decided = self.store.decide(approval_id, approve, who.id.as_str()).await?.ok_or(OrchestratorError::Conflict("already decided"))?;
        self.store
            .audit("operator", Some(&decided.agent_id), if approve { "approval.approve" } else { "approval.deny" }, json!({ "approval": approval_id, "by": who.id }))
            .await?;

        if decided.kind != "spawn" {
            return Ok(decided.decision.unwrap_or_default());
        }
        if !approve {
            self.store.transition(&decided.agent_id, &[Status::Parked], Status::Denied).await?;
            return Ok("denied".into());
        }
        let row = self.store.agent(&decided.agent_id).await?.ok_or(OrchestratorError::NotFound)?;
        let tid = TemplateId::new(row.template_id.clone()).map_err(|_| OrchestratorError::NotFound)?;
        let template = self.templates.get(&tid).ok_or(OrchestratorError::NotFound)?;
        if i64::from(template.version) != i64::from(row.template_version) {
            // The template changed while parked: the approval was for a grant that no longer exists.
            self.store.transition(&row.id, &[Status::Parked], Status::Failed).await?;
            self.store.audit("control", Some(&row.id), "spawn.stale_template", json!({ "parked_version": row.template_version, "current": template.version })).await?;
            return Err(OrchestratorError::Conflict("template changed since the spawn was parked"));
        }
        if !self.store.transition(&row.id, &[Status::Parked], Status::Starting).await? {
            return Err(OrchestratorError::Conflict("agent is no longer parked"));
        }
        let agent = AgentId::new(row.id.clone()).map_err(|_| OrchestratorError::NotFound)?;
        let granted: BTreeSet<Capability> = row
            .granted
            .iter()
            .filter_map(|g| serde_json::from_value(serde_json::Value::String(g.clone())).ok())
            .collect();
        self.launch(template, &agent, &granted).await?;
        Ok("approved".into())
    }

    /// Kill an agent: delete its objects (voids its token) and mark it.
    /// Allowed for its own caller with `kill:own`, or anyone with `spawn:*`.
    pub async fn kill(&self, who: &CallerConfig, agent_id: &str) -> Result<(), OrchestratorError> {
        let row = self.store.agent(agent_id).await?.ok_or(OrchestratorError::NotFound)?;
        if !Self::may_act(who, &row) {
            return Err(OrchestratorError::NotFound);
        }
        let agent = AgentId::new(row.id.clone()).map_err(|_| OrchestratorError::NotFound)?;
        if let Err(e) = self.spawner.delete(&object_name(&agent)).await {
            self.store.audit("control", Some(agent_id), "agent.kill_failed", json!({ "by": who.id, "error": e.to_string() })).await?;
            return Err(OrchestratorError::Conflict("delete failed; see audit log"));
        }
        let changed = self.store.transition(agent_id, &[Status::Parked, Status::Starting, Status::Running], Status::Killed).await?;
        self.store.audit("operator", Some(agent_id), "agent.kill", json!({ "by": who.id, "was_live": changed })).await?;
        Ok(())
    }

    /// Whether `who` may act on this agent (kill, message, end): its own
    /// caller with `kill:own`, or an operator with `spawn:*` or `manage:all`.
    /// Never approval: that is `decide`, which needs `approve:LEVEL`.
    fn may_act(who: &CallerConfig, row: &crate::store::AgentRow) -> bool {
        let admin = (who.scopes.contains(&Scope::SpawnAny) || who.scopes.contains(&Scope::ManageAll))
            && who.kind != agents_core::model::CallerKind::Mcp;
        let own = who.scopes.contains(&Scope::KillOwn) && row.caller == who.id.as_str();
        admin || own
    }

    /// Whether this agent's template is interactive.
    #[must_use]
    pub fn interactive(&self, row: &crate::store::AgentRow) -> bool {
        TemplateId::new(row.template_id.clone()).ok().and_then(|t| self.templates.get(&t)).is_some_and(|t| t.interactive)
    }

    /// Checks shared by follow-up messages and end requests. MCP callers are
    /// refused: a follow-up is a new instruction, and theirs must pass the
    /// semantic guard, which only spawns do.
    async fn live_session(&self, who: &CallerConfig, agent_id: &str) -> Result<(), OrchestratorError> {
        let row = self.store.agent(agent_id).await?.ok_or(OrchestratorError::NotFound)?;
        if !Self::may_act(who, &row) {
            return Err(OrchestratorError::NotFound);
        }
        if who.kind == agents_core::model::CallerKind::Mcp {
            return Err(OrchestratorError::Forbidden("MCP callers cannot message agents"));
        }
        if !self.interactive(&row) {
            return Err(OrchestratorError::Conflict("template is not interactive"));
        }
        if row.status != "running" {
            return Err(OrchestratorError::Conflict("agent is not running"));
        }
        Ok(())
    }

    /// Send a follow-up message to a live interactive agent. Returns its seq.
    pub async fn post_message(&self, who: &CallerConfig, agent_id: &str, text: &str) -> Result<i64, OrchestratorError> {
        if text.trim().is_empty() || text.len() > MAX_FOLLOW_UP {
            return Err(OrchestratorError::Conflict("message must be 1 to 16384 bytes"));
        }
        self.live_session(who, agent_id).await?;
        let seq = self.store.add_message(agent_id, "operator", "operator", &json!({ "text": text, "by": who.id })).await?;
        self.store.audit("operator", Some(agent_id), "agent.message", json!({ "by": who.id, "seq": seq, "bytes": text.len() })).await?;
        Ok(seq)
    }

    /// Ask a live interactive agent to post its result and exit.
    pub async fn request_end(&self, who: &CallerConfig, agent_id: &str) -> Result<i64, OrchestratorError> {
        self.live_session(who, agent_id).await?;
        let seq = self.store.add_message(agent_id, "operator", "end", &json!({ "by": who.id })).await?;
        self.store.audit("operator", Some(agent_id), "agent.end_requested", json!({ "by": who.id, "seq": seq })).await?;
        Ok(seq)
    }

    /// Delete the cluster objects of agents that finished more than
    /// `after_secs` ago. The row, result and audit trail stay. Returns how many
    /// were reaped; a failed delete is audited and retried next sweep.
    pub async fn reap(&self, after_secs: u32) -> Result<usize, OrchestratorError> {
        // An agent whose pod has exited but which never posted a result stays
        // `running` forever: nothing else observes the pod. Mark those failed
        // so they are swept below and stop looking alive on the dashboard.
        for id in self.store.running_ids().await? {
            let Ok(agent) = AgentId::new(id.clone()) else { continue };
            // Only a definite "stopped" counts; an API error or dry-run's
            // "can't tell" leaves the agent alone.
            let Ok(Some(true)) = self.spawner.pod_stopped(&object_name(&agent)).await else { continue };
            // Give a just-started agent a moment: its pod may not exist yet.
            let Ok(Some(row)) = self.store.agent(&id).await else { continue };
            if row.created_at > time::OffsetDateTime::now_utc() - time::Duration::minutes(2) {
                continue;
            }
            // Audit only if this sweep made the change; the agent may have
            // posted its result between the two reads.
            if self.store.transition(&id, &[Status::Running], Status::Failed).await? {
                self.store.audit("control", Some(&id), "agent.pod_stopped", json!({})).await?;
            }
        }
        let mut n = 0;
        for id in self.store.reapable(after_secs).await? {
            let Ok(agent) = AgentId::new(id.clone()) else { continue };
            match self.spawner.delete(&object_name(&agent)).await {
                Ok(()) => {
                    self.store.mark_reaped(&id).await?;
                    self.store.audit("control", Some(&id), "agent.reaped", json!({ "objects": ["Pod", "ServiceAccount", "NetworkPolicy", "ConfigMap"] })).await?;
                    n += 1;
                }
                Err(e) => {
                    self.store.audit("control", Some(&id), "agent.reap_failed", json!({ "error": e.to_string() })).await?;
                }
            }
        }
        Ok(n)
    }

    /// Whether `who` may see everything or only its own agents: operators
    /// (`spawn:*`), managers (`manage:all`) and read-only viewers
    /// (`read:all`), never MCP callers.
    #[must_use]
    pub fn sees_all(who: &CallerConfig) -> bool {
        who.kind != agents_core::model::CallerKind::Mcp
            && (who.scopes.contains(&Scope::SpawnAny)
                || who.scopes.contains(&Scope::ReadAll)
                || who.scopes.contains(&Scope::ManageAll))
    }
}
