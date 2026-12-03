//! Tool gateway end to end: real Postgres, fake judge, fake model upstream.
//! Needs `AGENTS_TEST_PG` like `flow.rs`; skipped when unset (never in CI).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use agents_control::config::{CallerConfig, GuardConfig};
use agents_control::gateway::{Budgets, Gateway, GatewayConfig, LlmConfig, ToolBackend, Verifier, router};
use agents_control::guard_client::Guard;
use agents_control::orchestrator::{Orchestrator, SpawnResult};
use agents_control::spawner::Spawner;
use agents_control::store::Store;
use agents_core::ids::{AgentId, CallerId, EgressTarget, TemplateId, ToolName};
use agents_core::model::{CallerIdentity, CallerKind, Scope, SpawnRequest, Template};
use agents_core::policy::{CallerPolicy, ClusterCaps, TemplateAllow};
use agents_core::render::{EgressPeer, RenderConfig, object_name};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

const TEMPLATE: &str = "id: worker
version: 1
tier: critical
purpose: Answer one question using the echo tool
image: r/runner:1.0
runtime: { kind: standard }
egress: [tool-gateway]
tools:
  - { name: echo, sensitivity: low }
  - { name: lookup, sensitivity: high }
  - { name: pay, sensitivity: critical }
  - { name: orphan, sensitivity: low }
";

/// What the fake upstreams saw and should answer.
#[derive(Default)]
struct Fakes {
    verdict: Mutex<String>,
    llm_seen: Mutex<Vec<(Option<String>, Value)>>,
}

async fn serve(app: axum::Router) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    format!("http://{addr}")
}

async fn fakes() -> (Arc<Fakes>, String, String) {
    let f = Arc::new(Fakes { verdict: Mutex::new("allow".into()), ..Fakes::default() });
    let ff = f.clone();
    let judge = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move || {
            let f = ff.clone();
            async move {
                let v = f.verdict.lock().unwrap().clone();
                axum::Json(json!({"content": [{"type": "text", "text": format!("{{\"verdict\":\"{v}\",\"reason\":\"judge says {v}\"}}")}]}))
            }
        }),
    );
    let ff = f.clone();
    let llm = axum::Router::new().route(
        "/v1/chat",
        axum::routing::post(move |headers: axum::http::HeaderMap, axum::Json(body): axum::Json<Value>| {
            let f = ff.clone();
            async move {
                let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).map(str::to_owned);
                f.llm_seen.lock().unwrap().push((auth, body));
                axum::Json(json!({"content": "hello", "usage": {"prompt_tokens": 40, "completion_tokens": 10}}))
            }
        }),
    );
    let judge_url = format!("{}/v1/messages", serve(judge).await);
    let llm_url = format!("{}/v1/chat", serve(llm).await);
    (f, judge_url, llm_url)
}

struct World {
    orch: Arc<Orchestrator>,
    gw: Arc<Gateway>,
    app: axum::Router,
    op: CallerConfig,
    agent: String,
    fakes: Arc<Fakes>,
    db_url: String,
}

async fn world(budget: i64) -> Option<World> {
    let Ok(admin) = std::env::var("AGENTS_TEST_PG") else {
        assert!(std::env::var_os("CI").is_none(), "AGENTS_TEST_PG must be set in CI");
        eprintln!("AGENTS_TEST_PG unset: gateway test skipped");
        return None;
    };
    let name = format!("g_{:016x}", rand::random::<u64>());
    let pool = sqlx::PgPool::connect(&admin).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&pool).await.unwrap();
    let db_url = format!("{}/{name}", admin.rsplit_once('/').unwrap().0);
    Store::migrate(&db_url).await.unwrap();

    let (fakes, judge_url, llm_url) = fakes().await;
    let guard = GuardConfig { url: judge_url, model: "judge".into(), api_key_file: None, timeout_secs: 5 };
    let template = Template::from_yaml(TEMPLATE).unwrap();
    let templates: BTreeMap<_, _> = [(template.id.clone(), template)].into();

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
    let orch = Arc::new(Orchestrator {
        store: Store::connect(&db_url).await.unwrap(),
        templates: templates.clone(),
        render,
        spawner: Spawner::DryRun,
        guard: Guard::new(Some(guard.clone())).unwrap(),
        cluster: ClusterCaps::default(),
    });
    let op = CallerConfig {
        id: CallerId::new("user:op").unwrap(),
        kind: CallerKind::User,
        token_sha256: hex::encode(Sha256::digest(b"op")),
        scopes: vec![Scope::SpawnAny, Scope::ApproveUpTo(agents_core::model::Level::Critical)],
        policy: CallerPolicy {
            templates: TemplateAllow::Any,
            max_spawns_per_hour: 50,
            max_running: 10,
            callback_hosts: std::collections::BTreeSet::default(),
        },
    };
    let req = SpawnRequest {
        template_id: TemplateId::new("worker").unwrap(),
        task_payload: json!({"question": "what is 2+2"}),
        deadline: None,
        callback_url: None,
        caller_identity: CallerIdentity { kind: CallerKind::User, id: op.id.clone(), scopes: vec![] },
        requested_capabilities: vec![],
    };
    // A critical template: the spawn itself waits for a person first.
    let SpawnResult::Parked { agent_id, approval_id, .. } = orch.spawn(&op, req).await.unwrap() else { panic!("park") };
    orch.decide(&op, approval_id, true).await.unwrap();

    let tool = |n: &str| ToolName::new(n).unwrap();
    let cfg = GatewayConfig {
        bind: "127.0.0.1:0".into(),
        database_url_file: "/dev/null".into(),
        templates_dir: "/dev/null".into(),
        agent_namespace: "agents-exec".into(),
        token_audience: "tool-gateway".into(),
        guard: Some(guard),
        llm: Some(
            serde_yaml_ng::from_str::<LlmConfig>(&format!(
                "url: {llm_url}\nmodels: [small]\ndefault_model: small\nmax_tokens: 100\nset_fields: {{ client_id: agents-gateway }}\nheaders: {{ x-llm-source: agents }}\n"
            ))
            .unwrap(),
        ),
        budgets: Budgets { default_tokens: budget, per_template: BTreeMap::new() },
        tools: [(tool("echo"), ToolBackend::Echo), (tool("lookup"), ToolBackend::Echo), (tool("pay"), ToolBackend::Echo)].into(),
        stall_after_secs: 60,
    };
    let key = std::env::temp_dir().join(format!("gw-key-{name}"));
    std::fs::write(&key, "UPSTREAM-KEY\n").unwrap();
    let mut cfg = cfg;
    if let Some(l) = cfg.llm.as_mut() {
        l.api_key_file = Some(key);
    }
    let agent = AgentId::new(agent_id.clone()).unwrap();
    let verifier =
        Verifier::Fixed([("agent-token".to_owned(), object_name(&agent)), ("stranger".to_owned(), "not-an-agent".to_owned())].into());
    let gw = Arc::new(Gateway::new(Store::connect(&db_url).await.unwrap(), templates, verifier, cfg).unwrap());
    let app = router(gw.clone());
    Some(World { orch, gw, app, op, agent: agent_id, fakes, db_url })
}

async fn call(app: &axum::Router, token: Option<&str>, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut b = if body.is_some() { Request::post(path) } else { Request::get(path) };
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    let b = b.header("content-type", "application/json");
    let r = app.clone().oneshot(b.body(body.map_or_else(Body::empty, |v| Body::from(v.to_string()))).unwrap()).await.unwrap();
    let s = r.status();
    let bytes = r.into_body().collect().await.unwrap().to_bytes();
    (s, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

async fn tool_call(w: &World, tool: &str, args: Value) -> (StatusCode, Value) {
    call(&w.app, Some("agent-token"), &format!("/v1/tools/{tool}"), Some(json!({ "arguments": args }))).await
}

#[tokio::test]
async fn only_running_agents_with_a_valid_token_get_in() {
    let Some(w) = world(10_000).await else { return };
    assert_eq!(call(&w.app, None, "/v1/heartbeat", Some(json!({}))).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&w.app, Some("nope"), "/v1/heartbeat", Some(json!({}))).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&w.app, Some("stranger"), "/v1/heartbeat", Some(json!({}))).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(call(&w.app, Some("agent-token"), "/v1/heartbeat", Some(json!({}))).await.0, StatusCode::OK);
    let (s, t) = call(&w.app, Some("agent-token"), "/v1/task", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(t["task"]["question"], "what is 2+2");
    assert_eq!(t["tools"].as_array().unwrap().len(), 4);
    // A kill takes effect on the very next call.
    w.orch.kill(&w.op, &w.agent).await.unwrap();
    assert_eq!(call(&w.app, Some("agent-token"), "/v1/heartbeat", Some(json!({}))).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn tools_are_bounded_by_the_template_and_config() {
    let Some(w) = world(10_000).await else { return };
    let (s, v) = tool_call(&w, "echo", json!({"text": "hi"})).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["output"]["text"], "hi");
    // Not in the template.
    assert_eq!(tool_call(&w, "shell", json!({})).await.0, StatusCode::FORBIDDEN);
    // In the template but no backend: fail closed.
    assert_eq!(tool_call(&w, "orphan", json!({})).await.0, StatusCode::FORBIDDEN);
    // Arguments must be an object.
    assert_eq!(tool_call(&w, "echo", json!("rm -rf /")).await.0, StatusCode::BAD_REQUEST);
    let calls = w.gw.store.recent_tool_calls(&w.agent, 10).await.unwrap();
    let outcomes: Vec<_> = calls.iter().rev().map(|c| c.outcome.as_str()).collect();
    assert_eq!(outcomes, ["allow", "deny:l1", "deny:l1", "deny:l1"]);
    let u = w.gw.store.agent(&w.agent).await.unwrap().unwrap().usage;
    assert_eq!((u.tool_calls, u.tool_denies), (4, 3), "the agent list shows calls and denies");
    agents_core::audit::verify(&w.gw.store.audit_all().await.unwrap()).unwrap();
}

#[tokio::test]
async fn high_tools_need_the_judge() {
    let Some(w) = world(10_000).await else { return };
    assert_eq!(tool_call(&w, "lookup", json!({"id": 1})).await.0, StatusCode::OK);
    *w.fakes.verdict.lock().unwrap() = "deny".into();
    let (s, v) = tool_call(&w, "lookup", json!({"id": 2})).await;
    assert_eq!(s, StatusCode::FORBIDDEN);
    assert!(v["reason"].as_str().unwrap().contains("judge says deny"));
    // Low tools don't ask the judge at all.
    assert_eq!(tool_call(&w, "echo", json!({})).await.0, StatusCode::OK);
}

#[tokio::test]
async fn critical_tools_wait_for_a_person_and_the_approval_is_single_use() {
    let Some(w) = world(10_000).await else { return };
    let args = json!({"amount": 12, "to": "acct-1"});
    let (s, v) = tool_call(&w, "pay", args.clone()).await;
    assert_eq!(s, StatusCode::ACCEPTED, "{v}");
    let id = v["approval_id"].as_i64().unwrap();
    let use_it = |a: Value| call(&w.app, Some("agent-token"), "/v1/tools/pay", Some(json!({ "arguments": a, "approval_id": id })));
    // Not yet approved.
    assert_eq!(use_it(args.clone()).await.0, StatusCode::FORBIDDEN);
    assert_eq!(call(&w.app, Some("agent-token"), &format!("/v1/approvals/{id}"), None).await.1["decision"], Value::Null);
    w.orch.decide(&w.op, id, true).await.unwrap();
    assert_eq!(call(&w.app, Some("agent-token"), &format!("/v1/approvals/{id}"), None).await.1["decision"], "approved");
    // Other arguments than the approved ones: refused.
    assert_eq!(use_it(json!({"amount": 9999, "to": "acct-evil"})).await.0, StatusCode::FORBIDDEN);
    assert_eq!(use_it(args.clone()).await.0, StatusCode::OK);
    // Once.
    assert_eq!(use_it(args).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn model_calls_carry_the_gateway_key_never_the_agents() {
    let Some(w) = world(10_000).await else { return };
    let (s, v) = call(&w.app, Some("agent-token"), "/v1/llm", Some(json!({"messages": [{"role": "user", "content": "hi"}]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["content"], "hello");
    let seen = w.fakes.llm_seen.lock().unwrap().clone();
    let (auth, body) = seen.first().unwrap();
    assert_eq!(auth.as_deref(), Some("Bearer UPSTREAM-KEY"));
    assert_eq!(body["client_id"], "agents-gateway");
    assert_eq!(body["model"], "small");
    // Fields and models outside the allowlist never reach the upstream.
    assert_eq!(
        call(&w.app, Some("agent-token"), "/v1/llm", Some(json!({"messages": [], "client_id": "x"}))).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        call(&w.app, Some("agent-token"), "/v1/llm", Some(json!({"messages": [], "model": "huge"}))).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(w.fakes.llm_seen.lock().unwrap().len(), 1);
    // Actual usage is charged, not the reservation.
    assert_eq!(w.gw.store.tokens_used(&w.agent).await.unwrap(), 50);
    let u = w.gw.store.agent(&w.agent).await.unwrap().unwrap().usage;
    assert_eq!((u.llm_calls, u.llm_tokens), (1, 50));
}

#[tokio::test]
async fn an_exhausted_budget_refuses_calls_but_leaves_the_agent_running() {
    let Some(w) = world(200).await else { return };
    let ask = || call(&w.app, Some("agent-token"), "/v1/llm", Some(json!({"messages": [{"role": "user", "content": "hi"}]})));
    assert_eq!(ask().await.0, StatusCode::OK);
    assert_eq!(ask().await.0, StatusCode::OK);
    assert_eq!(ask().await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(w.gw.store.agent(&w.agent).await.unwrap().unwrap().status, "running");
    let events: Vec<_> = w.gw.store.audit_all().await.unwrap().into_iter().map(|e| e.event).collect();
    assert!(events.contains(&"llm.budget_exhausted".to_owned()));
    // Other work still goes through.
    assert_eq!(tool_call(&w, "echo", json!({})).await.0, StatusCode::OK);
}

#[tokio::test]
async fn result_finishes_the_run_once() {
    let Some(w) = world(10_000).await else { return };
    let (s, _) = call(&w.app, Some("agent-token"), "/v1/result", Some(json!({"result": {"answer": 4}}))).await;
    assert_eq!(s, StatusCode::OK);
    let row = w.gw.store.agent(&w.agent).await.unwrap().unwrap();
    assert_eq!(row.status, "done");
    assert_eq!(w.gw.store.result(&w.agent).await.unwrap(), Some(json!({"answer": 4})));
    // Done agents get nothing more.
    assert_eq!(call(&w.app, Some("agent-token"), "/v1/result", Some(json!({"result": 5}))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(tool_call(&w, "echo", json!({})).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn stalls_alert_once_and_clear_on_the_next_call() {
    let Some(w) = world(10_000).await else { return };
    let owner = sqlx::PgPool::connect(&w.db_url).await.unwrap();
    sqlx::query("UPDATE agents SET last_heartbeat = now() - interval '2 hours'").execute(&owner).await.unwrap();
    assert_eq!(w.gw.check_stalls().await.unwrap(), 1);
    assert_eq!(w.gw.check_stalls().await.unwrap(), 0, "one alert per stall");
    assert!(w.gw.store.agent(&w.agent).await.unwrap().unwrap().stalled);
    // The alert never touches the agent.
    assert_eq!(w.gw.store.agent(&w.agent).await.unwrap().unwrap().status, "running");
    assert_eq!(call(&w.app, Some("agent-token"), "/v1/heartbeat", Some(json!({}))).await.0, StatusCode::OK);
    let events: Vec<_> = w.gw.store.audit_all().await.unwrap().into_iter().map(|e| e.event).collect();
    assert!(events.contains(&"agent.stalled".to_owned()));
    assert!(events.contains(&"agent.stall_cleared".to_owned()));
}
