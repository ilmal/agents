//! End-to-end flow against a real Postgres and a fake judge model.
//! Needs `AGENTS_TEST_PG` = an admin URL, e.g.
//! `postgres://postgres:test@127.0.0.1:55439/postgres`; skipped when unset.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use agents_control::api::{router, AppState};
use agents_control::config::{CallerConfig, Config, GuardConfig, SpawnerMode};
use agents_control::guard_client::Guard;
use agents_control::orchestrator::{Orchestrator, OrchestratorError, SpawnResult};
use agents_control::schedule::{self, Schedule};
use agents_control::spawner::Spawner;
use agents_control::store::Store;
use agents_core::ids::{CallerId, EgressTarget, TemplateId};
use agents_core::model::{CallerIdentity, CallerKind, Scope, SpawnRequest, Template};
use agents_core::policy::{CallerPolicy, ClusterCaps, TemplateAllow};
use agents_core::render::{EgressPeer, RenderConfig};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::response::IntoResponse;
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

struct FakeJudge {
    verdict: Mutex<String>,
    /// When non-zero, every judge call answers this HTTP status: the judge is
    /// unreachable, the transport path.
    status: Mutex<u16>,
    calls: AtomicUsize,
}

async fn fake_judge() -> (String, Arc<FakeJudge>) {
    let j = Arc::new(FakeJudge { verdict: Mutex::new("allow".into()), status: Mutex::new(0), calls: AtomicUsize::new(0) });
    let jj = j.clone();
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let j = jj.clone();
            async move {
                j.calls.fetch_add(1, Ordering::SeqCst);
                // The data must arrive as the user turn, never as the system prompt.
                assert!(body["system"].as_str().unwrap().starts_with("You are a security reviewer"));
                let status = *j.status.lock().unwrap();
                if status != 0 {
                    return (StatusCode::from_u16(status).unwrap(), "judge down").into_response();
                }
                let v = j.verdict.lock().unwrap().clone();
                axum::Json(serde_json::json!({
                    "content": [{"type": "text", "text": format!("{{\"verdict\":\"{v}\",\"reason\":\"test says {v}\"}}")}]
                }))
                .into_response()
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/v1/messages"), j)
}

async fn fresh_db() -> Option<(String, String)> {
    let Ok(admin) = std::env::var("AGENTS_TEST_PG") else {
        // Skipping silently would report these as passed. Never in CI.
        assert!(std::env::var_os("CI").is_none(), "AGENTS_TEST_PG must be set in CI");
        eprintln!("AGENTS_TEST_PG unset: end-to-end test skipped");
        return None;
    };
    let name = format!("t_{:016x}", rand::random::<u64>());
    let pool = sqlx::PgPool::connect(&admin).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&pool).await.unwrap();
    let base = admin.rsplit_once('/').unwrap().0.to_owned();
    Some((format!("{base}/{name}"), base))
}

fn tpl(id: &str, tier: &str, tools: &str) -> Template {
    Template::from_yaml(&format!(
        "id: {id}\nversion: 1\ntier: {tier}\npurpose: test {id}\nimage: r/runner:1.0\nruntime: {{ kind: standard }}\negress: [tool-gateway]\ntools: {tools}\n"
    ))
    .unwrap()
}

fn caller(id: &str, kind: CallerKind, token: &str, scopes: &[&str], only: Option<&[&str]>) -> CallerConfig {
    CallerConfig {
        id: CallerId::new(id).unwrap(),
        kind,
        token_sha256: hex::encode(Sha256::digest(token.as_bytes())),
        scopes: scopes.iter().map(|s| Scope::parse(s).unwrap()).collect(),
        policy: CallerPolicy {
            templates: only.map_or(TemplateAllow::Any, |o| TemplateAllow::Only(o.iter().map(|s| TemplateId::new(*s).unwrap()).collect())),
            max_spawns_per_hour: 5,
            max_running: 3,
            callback_hosts: std::collections::BTreeSet::default(),
        },
    }
}

struct World {
    orch: Arc<Orchestrator>,
    cfg: Arc<Config>,
    judge: Arc<FakeJudge>,
    db_url: String,
}

async fn world(with_guard: bool) -> Option<World> {
    let (db_url, _) = fresh_db().await?;
    let (judge_url, judge) = fake_judge().await;
    Store::migrate(&db_url).await.unwrap();
    let store = Store::connect(&db_url).await.unwrap();
    let t = |s: &str| EgressTarget::new(s).unwrap();
    let render = RenderConfig {
        namespace: "agents-exec".into(),
        image_pull_secrets: vec![],
        node_selector: BTreeMap::new(),
        egress: [(t("tool-gateway"), EgressPeer { namespace_labels: BTreeMap::new(), pod_labels: BTreeMap::new(), port: 8080 })].into(),
        gateway_target: t("tool-gateway"),
        gateway_url: "http://gw".into(),
        token_audience: "tool-gateway".into(),
        token_seconds: 600,
    };
    let guard_cfg = with_guard.then(|| GuardConfig { url: judge_url, model: "judge".into(), api_key_file: None, timeout_secs: 5 });
    let templates: BTreeMap<_, _> = [
        tpl("docs-summarizer", "low", "[{ name: read-doc, sensitivity: low }]"),
        tpl("refund-reconciler", "critical", "[{ name: refund-issue, sensitivity: critical }]"),
    ]
    .into_iter()
    .map(|t| (t.id.clone(), t))
    .collect();
    let cfg = Config {
        bind: "127.0.0.1:0".into(),
        database_url_file: "/dev/null".into(),
        templates_dir: "/dev/null".into(),
        render: render.clone(),
        spawner: SpawnerMode::DryRun,
        guard: guard_cfg.clone(),
        callers: vec![
            caller(
                "user:op",
                CallerKind::User,
                "op-token",
                &["spawn:*", "approve:critical", "kill:own"],
                None,
            ),
            caller(
                "mcp:ci-bot",
                CallerKind::Mcp,
                "ci-token",
                &["spawn:tier<=medium", "kill:own", "read:agents"],
                Some(&["docs-summarizer"]),
            ),
            caller(
                "system:viewer",
                CallerKind::System,
                "view-token",
                &["read:all"],
                Some(&[]),
            ),
            caller(
                "user:dashboard",
                CallerKind::User,
                "manage-token",
                &["spawn:tier<=low", "manage:all", "read:all"],
                Some(&["docs-summarizer", "refund-reconciler"]),
            ),
        ],
        reap_after_secs: 600,
        schedules: Vec::new(),
        schedule_caller: None,
        follow_up_caller: None,
        skills_dir: None,
    };
    let orch = Arc::new(Orchestrator {
        store,
        templates: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(templates)),
        render,
        spawner: Spawner::DryRun,
        guard: Guard::new(guard_cfg).unwrap(),
        cluster: ClusterCaps::default(),
        skills: agents_control::skills::Skills::new(None),
    });
    Some(World { orch, cfg: Arc::new(cfg), judge, db_url })
}

fn req(template: &str) -> SpawnRequest {
    SpawnRequest {
        template_id: TemplateId::new(template).unwrap(),
        task_payload: serde_json::json!({"goal": "summarize the onboarding doc"}),
        deadline: None,
        callback_url: None,
        // Deliberately forged: the orchestrator must replace it.
        caller_identity: CallerIdentity { kind: CallerKind::System, id: CallerId::new("system:root").unwrap(), scopes: vec![Scope::SpawnAny] },
        requested_capabilities: vec![],
    }
}

fn events(entries: &[agents_core::audit::Entry]) -> Vec<String> {
    entries.iter().map(|e| e.event.clone()).collect()
}

#[tokio::test]
async fn allowed_spawn_runs_and_leaves_a_verifiable_trail() {
    let Some(w) = world(true).await else { return eprintln!("AGENTS_TEST_PG unset: skipped") };
    let mcp = &w.cfg.callers[1];
    let r = w.orch.spawn(mcp, req("docs-summarizer")).await.unwrap();
    let SpawnResult::Spawned { agent_id } = r else { panic!("expected spawn, got {r:?}") };
    let row = w.orch.store.agent(&agent_id).await.unwrap().unwrap();
    assert_eq!(row.status, "running");
    assert_eq!(row.caller, "mcp:ci-bot", "identity must come from auth, not the request");
    assert_eq!(row.request["caller_identity"]["id"], "mcp:ci-bot");
    let all = w.orch.store.audit_all().await.unwrap();
    assert_eq!(events(&all), ["spawn.l1", "spawn.l2", "spawn.allow", "agent.created"]);
    agents_core::audit::verify(&all).unwrap();
    assert_eq!(w.judge.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn finished_agents_are_reaped_once_and_running_ones_never() {
    let Some(w) = world(true).await else { return eprintln!("AGENTS_TEST_PG unset: skipped") };
    let mcp = &w.cfg.callers[1];
    let SpawnResult::Spawned { agent_id: done } = w.orch.spawn(mcp, req("docs-summarizer")).await.unwrap() else { panic!("spawn") };
    // A running agent well past the start-up grace. In dry-run mode the
    // spawner can't see pods, and "can't tell" must never read as "gone".
    let SpawnResult::Spawned { agent_id: live } = w.orch.spawn(mcp, req("docs-summarizer")).await.unwrap() else { panic!("spawn") };
    let pool = sqlx::PgPool::connect(&w.db_url).await.unwrap();
    sqlx::query("UPDATE agents SET created_at = now() - interval '1 hour' WHERE id = $1").bind(&live).execute(&pool).await.unwrap();
    assert!(w.orch.store.finish(&done, &serde_json::json!({ "answer": 1 })).await.unwrap());
    assert_eq!(w.orch.reap(3600).await.unwrap(), 0, "not old enough yet");
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    assert_eq!(w.orch.reap(0).await.unwrap(), 1);
    assert!(w.orch.store.reaped_at(&done).await.unwrap().is_some());
    assert_eq!(w.orch.reap(0).await.unwrap(), 0, "a reaped agent is not reaped again");
    let row = w.orch.store.agent(&done).await.unwrap().unwrap();
    assert_eq!(row.status, "done", "the row and its result stay");
    let live_row = w.orch.store.agent(&live).await.unwrap().unwrap();
    assert_eq!(live_row.status, "running", "an unobservable pod is not a stopped pod");
    assert!(w.orch.store.reaped_at(&live).await.unwrap().is_none());
    let all = w.orch.store.audit_all().await.unwrap();
    assert_eq!(events(&all).last().map(String::as_str), Some("agent.reaped"));
    agents_core::audit::verify(&all).unwrap();
}

#[tokio::test]
async fn manage_all_manages_everyone_but_never_approves_or_widens_a_gate() {
    let Some(w) = world(true).await else { return eprintln!("AGENTS_TEST_PG unset: skipped") };
    let (op, mcp, manager) = (&w.cfg.callers[0], &w.cfg.callers[1], &w.cfg.callers[3]);
    assert!(Orchestrator::sees_all(manager));
    // Kills an agent someone else spawned.
    let SpawnResult::Spawned { agent_id: theirs } = w.orch.spawn(mcp, req("docs-summarizer")).await.unwrap() else { panic!() };
    w.orch.kill(manager, &theirs).await.unwrap();
    assert_eq!(w.orch.store.agent(&theirs).await.unwrap().unwrap().status, "killed");
    // Can't approve a parked spawn: that is the human gate.
    let SpawnResult::Parked { approval_id, .. } = w.orch.spawn(op, req("refund-reconciler")).await.unwrap() else { panic!() };
    assert!(matches!(w.orch.decide(manager, approval_id, true).await, Err(OrchestratorError::Forbidden(_))));
    // Its own spawns stay within its tier, even for an allowlisted template.
    let r = w.orch.spawn(manager, req("refund-reconciler")).await.unwrap();
    let SpawnResult::Denied { reason, .. } = r else { panic!("tier escalation") };
    assert!(reason.contains("tier"), "{reason}");
    // Capabilities the template doesn't grant are refused.
    let mut wants = req("docs-summarizer");
    wants.requested_capabilities = vec![agents_core::model::Capability::CodeExec];
    let SpawnResult::Denied { reason, .. } = w.orch.spawn(manager, wants).await.unwrap() else { panic!("capability escalation") };
    assert!(reason.contains("capabilities-grantable"), "{reason}");
    // The same scope on an MCP caller grants nothing beyond its own agents.
    let mut as_mcp = manager.clone();
    as_mcp.kind = CallerKind::Mcp;
    assert!(!Orchestrator::sees_all(&as_mcp));
    let SpawnResult::Spawned { agent_id: other } = w.orch.spawn(op, req("docs-summarizer")).await.unwrap() else { panic!() };
    assert!(matches!(w.orch.kill(&as_mcp, &other).await, Err(OrchestratorError::NotFound)));
}

#[tokio::test]
async fn app_refuses_an_unmigrated_database() {
    let Some((db_url, _)) = fresh_db().await else {
        return;
    };
    let e = Store::connect(&db_url).await.err().expect("must refuse");
    assert!(e.to_string().contains("agents-control migrate"), "{e}");
}

#[tokio::test]
async fn no_guard_means_every_spawn_is_denied() {
    let Some(w) = world(false).await else { return };
    let r = w.orch.spawn(&w.cfg.callers[0], req("docs-summarizer")).await.unwrap();
    let SpawnResult::Denied { reason, .. } = r else { panic!("expected deny, got {r:?}") };
    assert!(reason.contains("fail closed"), "{reason}");
    assert!(w.orch.store.agents(None, 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn guard_deny_stops_the_spawn() {
    let Some(w) = world(true).await else { return };
    *w.judge.verdict.lock().unwrap() = "deny".into();
    let r = w.orch.spawn(&w.cfg.callers[0], req("docs-summarizer")).await.unwrap();
    assert!(matches!(r, SpawnResult::Denied { checks: None, .. }), "{r:?}");
}

#[tokio::test]
async fn l1_denial_never_reaches_the_guard() {
    let Some(w) = world(true).await else { return };
    // MCP bot asks for a critical template outside its allowlist and ceiling.
    let r = w.orch.spawn(&w.cfg.callers[1], req("refund-reconciler")).await.unwrap();
    let SpawnResult::Denied { checks: Some(c), .. } = r else { panic!("expected L1 deny, got {r:?}") };
    assert_eq!(c.failed(), ["template-allowed", "tier-within-scope"]);
    assert_eq!(w.judge.calls.load(Ordering::SeqCst), 0);
    assert!(w.orch.store.agents(None, 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn critical_spawn_parks_then_runs_once_approved() {
    let Some(w) = world(true).await else { return };
    let op = &w.cfg.callers[0];
    let bot = &w.cfg.callers[1];
    let r = w.orch.spawn(op, req("refund-reconciler")).await.unwrap();
    let SpawnResult::Parked { agent_id, approval_id, .. } = r else { panic!("expected park, got {r:?}") };
    assert_eq!(w.orch.store.agent(&agent_id).await.unwrap().unwrap().status, "parked");

    // A bot without an approve scope can't approve.
    assert!(matches!(w.orch.decide(bot, approval_id, true).await, Err(OrchestratorError::Forbidden(_))));
    assert_eq!(w.orch.decide(op, approval_id, true).await.unwrap(), "approved");
    assert_eq!(w.orch.store.agent(&agent_id).await.unwrap().unwrap().status, "running");
    // Exactly once.
    assert!(w.orch.decide(op, approval_id, true).await.is_err());
}

#[tokio::test]
async fn rate_limit_holds_across_requests() {
    let Some(w) = world(true).await else { return };
    let bot = &w.cfg.callers[1];
    let mut spawned = 0;
    for _ in 0..7 {
        if matches!(w.orch.spawn(bot, req("docs-summarizer")).await.unwrap(), SpawnResult::Spawned { .. }) {
            spawned += 1;
        }
    }
    // max_running 3 stops it before max 5/hour does.
    assert_eq!(spawned, 3);
}

#[tokio::test]
async fn concurrent_spawns_cannot_exceed_max_running() {
    let Some(w) = world(true).await else { return };
    let bot = w.cfg.callers[1].clone();
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..5 {
        let (o, b) = (w.orch.clone(), bot.clone());
        set.spawn(async move { o.spawn(&b, req("docs-summarizer")).await.unwrap() });
    }
    let mut spawned = 0;
    while let Some(r) = set.join_next().await {
        if matches!(r.unwrap(), SpawnResult::Spawned { .. }) {
            spawned += 1;
        }
    }
    assert!(spawned <= 3, "max_running is 3, got {spawned}");
    let live = w.orch.store.agents(Some("mcp:ci-bot"), 50).await.unwrap().into_iter().filter(|a| a.status == "running").count();
    assert!(live <= 3);
}

#[tokio::test]
async fn kill_is_owner_or_operator_only() {
    let Some(w) = world(true).await else { return };
    let op = &w.cfg.callers[0];
    let bot = &w.cfg.callers[1];
    let SpawnResult::Spawned { agent_id: ops } = w.orch.spawn(op, req("docs-summarizer")).await.unwrap() else { panic!() };
    // The bot can't see or kill the operator's agent.
    assert!(matches!(w.orch.kill(bot, &ops).await, Err(OrchestratorError::NotFound)));
    let SpawnResult::Spawned { agent_id: bots } = w.orch.spawn(bot, req("docs-summarizer")).await.unwrap() else { panic!() };
    w.orch.kill(bot, &bots).await.unwrap();
    w.orch.kill(op, &ops).await.unwrap();
    assert_eq!(w.orch.store.agent(&ops).await.unwrap().unwrap().status, "killed");
    agents_core::audit::verify(&w.orch.store.audit_all().await.unwrap()).unwrap();
}

#[tokio::test]
async fn api_takes_identity_from_the_token_only() {
    let Some(w) = world(true).await else { return };
    let app = router(AppState { orch: w.orch.clone(), cfg: w.cfg.clone() });
    let send = |token: Option<&str>, body: serde_json::Value| {
        let mut b = Request::post("/v1/spawn").header("content-type", "application/json");
        if let Some(t) = token {
            b = b.header("authorization", format!("Bearer {t}"));
        }
        b.body(Body::from(body.to_string())).unwrap()
    };
    let good = serde_json::json!({"template_id": "docs-summarizer", "task_payload": {"goal": "x"}});
    let r = app.clone().oneshot(send(None, good.clone())).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = app.clone().oneshot(send(Some("wrong"), good.clone())).await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // A body that tries to set its own identity is rejected outright.
    let mut forged = good.clone();
    forged["caller_identity"] = serde_json::json!({"type": "user", "id": "user:op", "scopes": ["spawn:*"]});
    let r = app.clone().oneshot(send(Some("ci-token"), forged)).await.unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = app.clone().oneshot(send(Some("ci-token"), good)).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let body: serde_json::Value = serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["result"], "spawned");
    // The bot can't read the audit log.
    let r = app
        .oneshot(Request::get("/v1/audit").header("authorization", "Bearer ci-token").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_spawn_only_mcp_token_sees_and_touches_only_its_own_agents() {
    let Some(w) = world(true).await else { return };
    let spawn_only = |id: &str, token: &str| caller(id, CallerKind::Mcp, token, &["spawn:tier<=low"], Some(&["docs-summarizer"]));
    let mut cfg = (*w.cfg).clone();
    cfg.callers.extend([spawn_only("mcp:alpha", "alpha-token"), spawn_only("mcp:beta", "beta-token")]);
    let app = router(AppState { orch: w.orch.clone(), cfg: Arc::new(cfg) });
    let send = |method: &str, path: &str, token: &str| {
        let mut b = Request::builder().method(method).uri(path).header("authorization", format!("Bearer {token}"));
        let body = if method == "POST" && path == "/v1/spawn" {
            b = b.header("content-type", "application/json");
            Body::from(serde_json::json!({"template_id": "docs-summarizer", "task_payload": {"goal": "x"}}).to_string())
        } else {
            Body::empty()
        };
        b.body(body).unwrap()
    };
    let json = |r: axum::response::Response| async move { serde_json::from_slice::<serde_json::Value>(&r.into_body().collect().await.unwrap().to_bytes()).unwrap() };

    let mut started = BTreeMap::new();
    for (who, token) in [("alpha", "alpha-token"), ("beta", "beta-token"), ("operator", "op-token")] {
        let r = app.clone().oneshot(send("POST", "/v1/spawn", token)).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let body = json(r).await;
        assert_eq!(body["result"], "spawned", "{who}: {body}");
        started.insert(who, body["agent_id"].as_str().unwrap().to_owned());
    }
    let listed = |token: &'static str| {
        let app = app.clone();
        let req = send("GET", "/v1/agents", token);
        async move {
            let r = app.oneshot(req).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let mut ids: Vec<String> = json(r).await.as_array().unwrap().iter().map(|a| a["id"].as_str().unwrap().to_owned()).collect();
            ids.sort();
            ids
        }
    };
    // The listing is filtered by who is asking, not by a scope the token lacks.
    assert_eq!(listed("alpha-token").await, [started["alpha"].clone()]);
    assert_eq!(listed("beta-token").await, [started["beta"].clone()]);
    let mut everyone: Vec<String> = started.values().cloned().collect();
    everyone.sort();
    assert_eq!(listed("op-token").await, everyone);

    // Another integration's agent is invisible by id too, and cannot be killed.
    let theirs = format!("/v1/agents/{}", started["beta"]);
    assert_eq!(app.clone().oneshot(send("GET", &theirs, "alpha-token")).await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(app.clone().oneshot(send("GET", &theirs, "beta-token")).await.unwrap().status(), StatusCode::OK);
    assert_eq!(app.clone().oneshot(send("POST", &format!("{theirs}/kill"), "alpha-token")).await.unwrap().status(), StatusCode::NOT_FOUND);
    assert_eq!(w.orch.store.agent(&started["beta"]).await.unwrap().unwrap().status, "running");

    // Nothing an operator-only route would show.
    for path in ["/v1/approvals", "/v1/audit", "/v1/audit/verify"] {
        assert_eq!(app.clone().oneshot(send("GET", path, "alpha-token")).await.unwrap().status(), StatusCode::FORBIDDEN, "{path}");
    }
}

#[tokio::test]
async fn app_role_cannot_rewrite_the_audit_log() {
    let Some(w) = world(true).await else { return };
    w.orch.spawn(&w.cfg.callers[0], req("docs-summarizer")).await.unwrap();
    let owner = sqlx::PgPool::connect(&w.db_url).await.unwrap();
    let role = format!("app_{:08x}", rand::random::<u32>());
    // Roles are cluster-wide, so both get a fresh name per run.
    let backup = format!("backup_{:08x}", rand::random::<u32>());
    // Comments go first: prose in one may contain a semicolon and split a statement.
    let roles: String = include_str!("../../../deploy/roles.sql")
        .lines()
        .filter(|l| !l.trim_start().starts_with("--"))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("agents_app", &role)
        .replace("agents_backup", &backup);
    for stmt in roles.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let stmt = stmt.to_owned();
        if stmt.trim().is_empty() {
            continue;
        }
        let stmt = stmt.replace(&format!("CREATE ROLE {role} LOGIN"), &format!("CREATE ROLE {role} LOGIN PASSWORD 'pw'"));
        sqlx::query(sqlx::AssertSqlSafe(stmt)).execute(&owner).await.unwrap();
    }
    let app_url = w.db_url.replacen("postgres:test@", &format!("{role}:pw@"), 1);
    let app = sqlx::PgPool::connect(&app_url).await.unwrap();
    assert!(sqlx::query("SELECT count(*) FROM audit").execute(&app).await.is_ok());
    assert!(sqlx::query("UPDATE audit SET event = 'x'").execute(&app).await.is_err());
    assert!(sqlx::query("DELETE FROM audit").execute(&app).await.is_err());
    assert!(sqlx::query("TRUNCATE audit").execute(&app).await.is_err());
}

#[tokio::test]
async fn read_all_sees_everything_and_changes_nothing() {
    let Some(w) = world(true).await else { return };
    let op = &w.cfg.callers[0];
    let viewer = &w.cfg.callers[2];
    let SpawnResult::Spawned { agent_id } = w.orch.spawn(op, req("docs-summarizer")).await.unwrap()
    else {
        panic!()
    };
    let SpawnResult::Parked { approval_id, .. } =
        w.orch.spawn(op, req("refund-reconciler")).await.unwrap()
    else {
        panic!()
    };
    let app = router(AppState {
        orch: w.orch.clone(),
        cfg: w.cfg.clone(),
    });
    let get = |path: &str| {
        Request::get(path)
            .header("authorization", "Bearer view-token")
            .body(Body::empty())
            .unwrap()
    };
    for path in [
        "/v1/agents",
        "/v1/approvals",
        "/v1/audit",
        "/v1/audit/verify",
        &format!("/v1/agents/{agent_id}"),
        &format!("/v1/agents/{agent_id}/messages?after=0&limit=10"),
    ] {
        let r = app.clone().oneshot(get(path)).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK, "{path}");
    }
    // Can't write into a conversation or end one, over HTTP either.
    for (path, body) in [
        (format!("/v1/agents/{agent_id}/messages"), r#"{"content":"hi"}"#),
        (format!("/v1/agents/{agent_id}/end"), ""),
    ] {
        let rq = Request::post(path.as_str())
            .header("authorization", "Bearer view-token")
            .header("content-type", "application/json")
            .body(Body::from(body))
            .unwrap();
        assert_eq!(app.clone().oneshot(rq).await.unwrap().status(), StatusCode::NOT_FOUND, "{path}");
    }
    // Reads everything, changes nothing.
    assert!(matches!(
        w.orch.kill(viewer, &agent_id).await,
        Err(OrchestratorError::NotFound)
    ));
    assert!(matches!(
        w.orch.decide(viewer, approval_id, true).await,
        Err(OrchestratorError::Forbidden(_))
    ));
    let r = w.orch.spawn(viewer, req("docs-summarizer")).await.unwrap();
    assert!(matches!(r, SpawnResult::Denied { .. }), "{r:?}");
    assert_eq!(
        w.orch.store.agent(&agent_id).await.unwrap().unwrap().status,
        "running"
    );
}

fn nightly(cron: &str) -> Vec<schedule::Entry> {
    schedule::parse_all(&[Schedule {
        template: TemplateId::new("docs-summarizer").unwrap(),
        task: serde_json::json!({"goal": "nightly summary"}),
        cron: cron.into(),
    }])
    .unwrap()
}

fn when(s: &str) -> time::OffsetDateTime {
    time::OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).unwrap()
}

#[tokio::test]
async fn a_transport_denied_schedule_retries_until_the_judge_returns() {
    let Some(w) = world(true).await else { return };
    let op = &w.cfg.callers[0];
    let mut entries = nightly("10 2 * * *");
    let n = entries.len();
    let mut last = vec![None; n];
    let mut retry = vec![None; n];
    let no_agents = || async { w.orch.store.agents(None, 100).await.unwrap().is_empty() };

    // The judge is down at the 02:10 fire: denied fail-closed, a retry is
    // armed, and nothing was spawned.
    *w.judge.status.lock().unwrap() = 502;
    let spawned = schedule::tick(&w.orch, op, &mut entries, when("2027-01-01T02:10:00Z"), &mut last, &mut retry).await;
    assert_eq!(spawned, 0);
    assert!(retry[0].is_some(), "a transport denial must arm a retry");
    assert!(no_agents().await);

    // Before the next re-attempt is due: nothing fires, no judge traffic.
    let calls = w.judge.calls.load(Ordering::SeqCst);
    schedule::tick(&w.orch, op, &mut entries, when("2027-01-01T02:12:00Z"), &mut last, &mut retry).await;
    assert_eq!(w.judge.calls.load(Ordering::SeqCst), calls, "a tick between re-attempts must not call the judge");

    // The judge recovers: the next re-attempt spawns, and the retry stands down.
    *w.judge.status.lock().unwrap() = 0;
    let spawned = schedule::tick(&w.orch, op, &mut entries, when("2027-01-01T02:16:00Z"), &mut last, &mut retry).await;
    assert_eq!(spawned, 1);
    assert!(retry[0].is_none(), "a successful retry must clear the state");
    assert_eq!(w.orch.store.agents(None, 100).await.unwrap().len(), 1);
    let audited = w.orch.store.audit_all().await.unwrap();
    assert!(audited.iter().any(|e| e.event == "schedule.retry" && e.detail["phase"] == "armed"), "{audited:?}");
    assert!(audited.iter().any(|e| e.event == "schedule.retry_ok"), "{audited:?}");
    agents_core::audit::verify(&audited).unwrap();
    let reg = w.orch.store.metrics().registry();
    assert_eq!(reg.counter_value("agents_schedule_retries_total", &["docs-summarizer", "armed"]), 1);
    assert_eq!(reg.counter_value("agents_schedule_retries_total", &["docs-summarizer", "ok"]), 1);
}

#[tokio::test]
async fn a_judge_refusal_is_never_retried() {
    let Some(w) = world(true).await else { return };
    let op = &w.cfg.callers[0];
    *w.judge.verdict.lock().unwrap() = "deny".into();
    let mut entries = nightly("10 2 * * *");
    let n = entries.len();
    let mut last = vec![None; n];
    let mut retry = vec![None; n];

    let spawned = schedule::tick(&w.orch, op, &mut entries, when("2027-01-01T02:10:00Z"), &mut last, &mut retry).await;
    assert_eq!(spawned, 0);
    assert!(retry[0].is_none(), "a judge verdict is a decision, never retried");
    assert!(w.orch.store.agents(None, 100).await.unwrap().is_empty());
    // The same minute never fires twice.
    schedule::tick(&w.orch, op, &mut entries, when("2027-01-01T02:10:40Z"), &mut last, &mut retry).await;
    assert_eq!(w.judge.calls.load(Ordering::SeqCst), 1);
    let audited = w.orch.store.audit_all().await.unwrap();
    assert!(audited.iter().all(|e| e.event != "schedule.retry"), "{audited:?}");
}

#[tokio::test]
async fn a_retry_stands_down_when_the_template_ran_another_way() {
    let Some(w) = world(true).await else { return };
    let op = &w.cfg.callers[0];
    let mut entries = nightly("10 2 * * *");
    let n = entries.len();
    let mut last = vec![None; n];
    let mut retry = vec![None; n];

    // Arm the retry with the judge down at the 02:10 fire.
    *w.judge.status.lock().unwrap() = 502;
    schedule::tick(&w.orch, op, &mut entries, when("2027-01-01T02:10:00Z"), &mut last, &mut retry).await;
    assert!(retry[0].is_some());

    // The template runs through some other path: a plain user spawn.
    *w.judge.status.lock().unwrap() = 0;
    let r = w.orch.spawn(op, req("docs-summarizer")).await.unwrap();
    assert!(matches!(r, SpawnResult::Spawned { .. }), "{r:?}");

    // The next re-attempt sees the recent run, spawns nothing, and stands down.
    let calls = w.judge.calls.load(Ordering::SeqCst);
    let spawned = schedule::tick(&w.orch, op, &mut entries, when("2027-01-01T02:16:00Z"), &mut last, &mut retry).await;
    assert_eq!(spawned, 0);
    assert!(retry[0].is_none(), "the nightly run happened another way: no re-attempt");
    assert_eq!(w.judge.calls.load(Ordering::SeqCst), calls, "the skip happens before any judge call");
    assert_eq!(w.orch.store.agents(None, 100).await.unwrap().len(), 1, "no second agent");
    let reg = w.orch.store.metrics().registry();
    assert_eq!(reg.counter_value("agents_schedule_retries_total", &["docs-summarizer", "stopped"]), 1);
}

#[tokio::test]
async fn a_retry_window_expires_and_stands_down() {
    let Some(w) = world(true).await else { return };
    let op = &w.cfg.callers[0];
    *w.judge.status.lock().unwrap() = 502;
    let mut entries = nightly("10 2 * * *");
    let n = entries.len();
    let mut last = vec![None; n];
    let mut retry = vec![None; n];

    schedule::tick(&w.orch, op, &mut entries, when("2027-01-01T02:10:00Z"), &mut last, &mut retry).await;
    assert!(retry[0].is_some());
    // A second denial keeps the original window instead of extending it.
    schedule::tick(&w.orch, op, &mut entries, when("2027-01-01T02:16:00Z"), &mut last, &mut retry).await;
    assert!(retry[0].is_some());
    let audited = w.orch.store.audit_all().await.unwrap();
    assert!(audited.iter().any(|e| e.event == "schedule.retry" && e.detail["phase"] == "still down"), "{audited:?}");

    // Past the window's end the entry stands down: no more attempts even
    // though an extended window would still be live.
    let calls = w.judge.calls.load(Ordering::SeqCst);
    schedule::tick(&w.orch, op, &mut entries, when("2027-01-01T03:15:00Z"), &mut last, &mut retry).await;
    assert!(retry[0].is_none(), "an expired window must be dropped");
    assert_eq!(w.judge.calls.load(Ordering::SeqCst), calls);
    assert!(w.orch.store.agents(None, 100).await.unwrap().is_empty());
    let audited = w.orch.store.audit_all().await.unwrap();
    assert!(audited.iter().any(|e| e.event == "schedule.retry_stopped"), "{audited:?}");
    let reg = w.orch.store.metrics().registry();
    assert_eq!(reg.counter_value("agents_schedule_retries_total", &["docs-summarizer", "armed"]), 1);
    assert_eq!(reg.counter_value("agents_schedule_retries_total", &["docs-summarizer", "still-down"]), 1);
    assert_eq!(reg.counter_value("agents_schedule_retries_total", &["docs-summarizer", "expired"]), 1);
}
