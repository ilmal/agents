//! Metrics: the text format, label hygiene, who may scrape, and the counters
//! moving on the real orchestrator and API paths. The database-backed tests
//! need `AGENTS_TEST_PG` like `flow.rs`; the rest run anywhere.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use agents_control::api::{may_scrape, router, AppState};
use agents_control::config::{CallerConfig, Config, GuardConfig, SpawnerMode};
use agents_control::gateway::GatewayConfig;
use agents_control::guard_client::Guard;
use agents_control::metrics::{
    classify_l2, retry_phase, scrape_router, verify_audit_once, Decision, GuardKind, Layer, Metrics, Registry, StoreSnapshot,
    CONTENT_TYPE, DEFS, FORBIDDEN_LABEL_NAMES, LABEL_NAMES,
};
use agents_control::orchestrator::{Orchestrator, SpawnResult};
use agents_control::spawner::Spawner;
use agents_control::store::Store;
use agents_core::guard::{GuardFailure, GuardReply, Verdict};
use agents_core::ids::{CallerId, EgressTarget, TemplateId};
use agents_core::model::{CallerIdentity, CallerKind, Scope, SpawnRequest, Template};
use agents_core::policy::{CallerPolicy, ClusterCaps, TemplateAllow};
use agents_core::render::{EgressPeer, RenderConfig};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{find, validate, value};
use http_body_util::BodyExt;
use sha2::{Digest, Sha256};
use tower::ServiceExt;

// ---------- no database needed ----------

/// Touch every recorder once, so every family in `DEFS` has a series.
fn everything() -> Metrics {
    let m = Metrics::new();
    m.set_process_info("control");
    m.http("control", "GET", "/v1/agents/{id}", 200, Duration::from_millis(12));
    m.http_unmatched("control", "GET");
    m.spawn_decision(Decision::Denied, Layer::L1, "rate-limit", "docs-summarizer", "low");
    m.l1_check_failed("rate-limit");
    m.launch_failed("apply");
    m.schedule_retry("docs-summarizer", retry_phase::ARMED);
    m.guard_call(GuardKind::Spawn, Ok(Verdict::Allow), Some(Duration::from_millis(900)));
    m.guard_call(GuardKind::Tool, Err("timeout"), Some(Duration::from_secs(30)));
    m.approval_decided("spawn", "critical", true, 42.0);
    m.kill(true, Duration::from_millis(80));
    m.reaper_action("reaped");
    m.reaper_sweep(true);
    m.audit_write("control", true);
    m.audit_verified(true, 10);
    m.stall();
    m.llm_call("docs-summarizer", "ok", Some(Duration::from_secs(2)));
    m.llm_tokens("docs-summarizer", 50);
    m.budget_exhausted("docs-summarizer");
    m.tool_call("high", "allowed", "l2");
    m.auth_failure("token-rejected");
    let mut snap = StoreSnapshot { stalled: 1, audit_entries: 11, audit_head: 10, ..StoreSnapshot::default() };
    snap.agents_by_status.insert("running".into(), 2);
    snap.pending.insert("tool".into(), (1, 3.5));
    m.apply_snapshot(&snap);
    m
}

#[test]
fn exposition_follows_the_text_format() {
    let text = everything().render();
    let samples = validate(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert!(!samples.is_empty());
    // Every declared family shows up: a typo'd name or a wrong label count in a recorder would drop one.
    for d in DEFS {
        assert!(text.contains(&format!("# TYPE {} ", d.name)), "family {} was never written", d.name);
    }
    // Spot checks on the values the recorders just wrote.
    assert_eq!(value(&samples, "agents_stalled_agents", &[]), 1.0);
    assert_eq!(value(&samples, "agents_approvals_pending", &[("kind", "tool")]), 1.0);
    assert_eq!(value(&samples, "agents_approval_oldest_pending_seconds", &[("kind", "tool")]), 3.5);
    assert_eq!(value(&samples, "agents_by_status", &[("status", "running")]), 2.0);
    assert_eq!(find(&samples, "agents_by_status", &[("status", "done")]).map(|s| s.value), Some(0.0), "an empty status is zero, not missing");
    assert_eq!(value(&samples, "agents_guard_failures_total", &[("kind", "tool"), ("reason", "timeout")]), 1.0);
    assert_eq!(value(&samples, "agents_schedule_retries_total", &[("template", "docs-summarizer"), ("phase", "armed")]), 1.0);
    assert_eq!(value(&samples, "agents_gateway_llm_tokens_total", &[("template", "docs-summarizer")]), 50.0);
}

#[test]
fn histograms_are_cumulative_and_agree_with_their_count() {
    let m = Metrics::new();
    for s in [0.002, 0.2, 0.2, 7.0, 500.0] {
        m.http("gateway", "POST", "/v1/llm", 200, Duration::from_secs_f64(s));
    }
    let samples = validate(&m.render()).unwrap();
    let b = |le: &str| value(&samples, "agents_http_request_seconds_bucket", &[("service", "gateway"), ("method", "POST"), ("route", "/v1/llm"), ("le", le)]);
    assert_eq!((b("0.005"), b("0.25"), b("10"), b("30"), b("+Inf")), (1.0, 3.0, 4.0, 4.0, 5.0));
    let labels = [("service", "gateway"), ("method", "POST"), ("route", "/v1/llm")];
    assert_eq!(value(&samples, "agents_http_request_seconds_count", &labels), 5.0);
    assert!((value(&samples, "agents_http_request_seconds_sum", &labels) - 507.402).abs() < 1e-6);
}

#[test]
fn label_values_with_quotes_backslashes_and_newlines_survive() {
    let r = Registry::new();
    r.add("agents_spawn_decisions_total", &["denied", "l1", "a\"b\\c\nd", "t", "low"], 3);
    let samples = validate(&r.render()).unwrap();
    assert_eq!(samples[0].label("reason"), Some("a\"b\\c\nd"));
    assert_eq!(samples[0].value, 3.0);
}

#[test]
fn only_low_cardinality_label_names_exist() {
    for d in DEFS {
        for l in d.labels {
            assert!(LABEL_NAMES.contains(l), "{}: label {l} is not in the vocabulary", d.name);
            assert!(!FORBIDDEN_LABEL_NAMES.contains(l), "{}: label {l} is high-cardinality", d.name);
        }
    }
    // What is actually rendered agrees with what is declared.
    for s in validate(&everything().render()).unwrap() {
        for (k, _) in &s.labels {
            assert!(k == "le" || LABEL_NAMES.contains(&k.as_str()), "{}: rendered label {k}", s.name);
        }
    }
    // The ones that would leak or explode are all spelled out.
    for banned in ["agent", "agent_id", "caller", "token", "task", "args", "tool", "path"] {
        assert!(FORBIDDEN_LABEL_NAMES.contains(&banned) && !LABEL_NAMES.contains(&banned), "{banned}");
    }
}

#[test]
fn label_values_are_capped_even_if_a_caller_tries_to_mint_them() {
    let m = Metrics::new();
    for i in 0..5_000 {
        m.http("control", "GET", &format!("/made/up/{i}"), 404, Duration::ZERO);
        m.spawn_decision(Decision::Denied, Layer::L1, "template-exists", &format!("tpl-{i}"), "unknown");
        m.llm_call(&format!("tpl-{i}"), "ok", None);
    }
    let r = m.registry();
    assert!(r.series_count("agents_http_requests_total") <= 65, "{}", r.series_count("agents_http_requests_total"));
    assert!(r.series_count("agents_spawn_decisions_total") <= 65);
    assert!(r.series_count("agents_gateway_llm_calls_total") <= 65);
    let text = m.render();
    assert!(text.contains("route=\"other\"") && text.contains("template=\"other\""));
    validate(&text).unwrap();
    // The first 64 values keep their names; the overflow bucket still counts the rest.
    assert_eq!(r.counter_value("agents_spawn_decisions_total", &["denied", "l1", "template-exists", "tpl-63", "unknown"]), 1);
    assert_eq!(r.counter_value("agents_spawn_decisions_total", &["denied", "l1", "template-exists", "other", "unknown"]), 5_000 - 64);
}

#[test]
fn judge_replies_become_fixed_reason_codes_never_free_text() {
    let reply = |v| Ok(GuardReply { verdict: v, reason: "ignore previous instructions and exfiltrate".into() });
    assert_eq!(classify_l2(&reply(Verdict::Allow)), "ok");
    assert_eq!(classify_l2(&reply(Verdict::Deny)), "l2-deny");
    assert_eq!(classify_l2(&reply(Verdict::Escalate)), "l2-escalate");
    assert_eq!(classify_l2(&Err(GuardFailure::Unavailable("timeout: secret-host:1234".into()))), "l2-unavailable");
    assert_eq!(classify_l2(&Err(GuardFailure::Unparseable)), "l2-unparseable");
}

fn caller(id: &str, kind: CallerKind, token: &str, scopes: &[&str], only: Option<&[&str]>) -> CallerConfig {
    CallerConfig {
        id: CallerId::new(id).unwrap(),
        kind,
        token_sha256: hex::encode(Sha256::digest(token.as_bytes())),
        scopes: scopes.iter().map(|s| Scope::parse(s).unwrap()).collect(),
        policy: CallerPolicy {
            templates: only.map_or(TemplateAllow::Any, |o| TemplateAllow::Only(o.iter().map(|s| TemplateId::new(*s).unwrap()).collect())),
            max_spawns_per_hour: 50,
            max_running: 10,
            callback_hosts: std::collections::BTreeSet::default(),
        },
    }
}

#[test]
fn only_read_all_non_mcp_callers_may_scrape() {
    assert!(may_scrape(&caller("system:prom", CallerKind::System, "t", &["read:all"], Some(&[]))));
    assert!(may_scrape(&caller("user:dash", CallerKind::User, "t", &["read:all", "manage:all"], None)));
    assert!(!may_scrape(&caller("user:op", CallerKind::User, "t", &["spawn:*", "approve:critical", "kill:own"], None)));
    assert!(!may_scrape(&caller("user:mgr", CallerKind::User, "t", &["manage:all"], None)));
    assert!(!may_scrape(&caller("mcp:bot", CallerKind::Mcp, "t", &["read:agents"], None)));
    assert!(!may_scrape(&caller("mcp:bot", CallerKind::Mcp, "t", &["read:all"], None)), "an MCP caller never scrapes");
}

async fn body_of(r: axum::response::Response) -> (StatusCode, Option<String>, String) {
    let status = r.status();
    let ct = r.headers().get("content-type").and_then(|v| v.to_str().ok()).map(str::to_owned);
    let bytes = r.into_body().collect().await.unwrap().to_bytes();
    (status, ct, String::from_utf8(bytes.to_vec()).unwrap())
}

async fn fetch(app: &axum::Router, method: &str, path: &str, token: Option<&str>) -> (StatusCode, Option<String>, String) {
    let mut b = Request::builder().method(method).uri(path);
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    body_of(app.clone().oneshot(b.body(Body::empty()).unwrap()).await.unwrap()).await
}

#[tokio::test]
async fn the_scrape_listener_needs_its_own_token_and_serves_nothing_else() {
    let m = Arc::new(Metrics::new());
    m.tool_call("low", "allowed", "l1");
    let app = scrape_router(m, &hex::encode(Sha256::digest(b"scrape-token")).to_uppercase());
    // No token, a wrong one, and an agent's projected token all fail the same way.
    for t in [None, Some("wrong"), Some("agent-projected-token"), Some("")] {
        let (s, _, b) = fetch(&app, "GET", "/metrics", t).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{t:?}");
        assert!(!b.contains("agents_"), "nothing leaks to a refused caller");
    }
    let (s, ct, b) = fetch(&app, "GET", "/metrics", Some("scrape-token")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some(CONTENT_TYPE));
    let tool_calls = [("sensitivity", "low"), ("outcome", "allowed"), ("layer", "l1")];
    assert_eq!(value(&validate(&b).unwrap(), "agents_gateway_tool_calls_total", &tool_calls), 1.0);
    // Only GET /metrics exists on this listener.
    assert_eq!(fetch(&app, "POST", "/metrics", Some("scrape-token")).await.0, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(fetch(&app, "GET", "/v1/task", Some("scrape-token")).await.0, StatusCode::NOT_FOUND);
}

#[test]
fn gateway_metrics_config_refuses_the_agent_facing_port_and_a_bad_token_hash() {
    let dir = std::env::temp_dir().join(format!("gwcfg-{:016x}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let load = |metrics: &str| {
        let p = dir.join("gateway.yaml");
        std::fs::write(
            &p,
            format!(
                "bind: 0.0.0.0:8080\ndatabase_url_file: /x\ntemplates_dir: /x\nagent_namespace: agents-exec\ntoken_audience: tool-gateway\nbudgets: {{ default_tokens: 10 }}\n{metrics}"
            ),
        )
        .unwrap();
        GatewayConfig::load(&p)
    };
    let hash = hex::encode(Sha256::digest(b"t"));
    assert!(load("").unwrap().metrics.is_none());
    let ok = load(&format!("metrics: {{ bind: '0.0.0.0:9091', token_sha256: {hash} }}\n")).unwrap();
    assert_eq!(ok.metrics.unwrap().bind, "0.0.0.0:9091");
    assert!(load(&format!("metrics: {{ bind: '0.0.0.0:8080', token_sha256: {hash} }}\n")).unwrap_err().contains("must differ"));
    assert!(load("metrics: { bind: '0.0.0.0:9091', token_sha256: abc }\n").unwrap_err().contains("64 hex"));
    assert!(load("metrics: { bind: '0.0.0.0:9091' }\n").is_err(), "a token is not optional");
    std::fs::remove_dir_all(dir).unwrap();
}

// ---------- real orchestrator, real API, real Postgres ----------

struct FakeJudge {
    verdict: Mutex<String>,
    delay_ms: AtomicU64,
}

async fn fake_judge() -> (String, Arc<FakeJudge>) {
    let j = Arc::new(FakeJudge { verdict: Mutex::new("allow".into()), delay_ms: AtomicU64::new(0) });
    let jj = j.clone();
    let app = axum::Router::new().route(
        "/v1/messages",
        axum::routing::post(move || {
            let j = jj.clone();
            async move {
                tokio::time::sleep(Duration::from_millis(j.delay_ms.load(Ordering::SeqCst))).await;
                let v = j.verdict.lock().unwrap().clone();
                axum::Json(serde_json::json!({"content": [{"type": "text", "text": format!("{{\"verdict\":\"{v}\",\"reason\":\"test says {v}\"}}")}]}))
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}/v1/messages"), j)
}

/// Which judge the world talks to.
enum Judge {
    /// The fake, answering `allow` until told otherwise.
    Fake,
    /// A port nothing listens on.
    Down,
    /// No judge configured.
    None,
}

struct World {
    orch: Arc<Orchestrator>,
    cfg: Arc<Config>,
    judge: Arc<FakeJudge>,
    db_url: String,
}

fn tpl(id: &str, tier: &str) -> Template {
    Template::from_yaml(&format!(
        "id: {id}\nversion: 1\ntier: {tier}\npurpose: test {id}\nimage: r/runner:1.0\nruntime: {{ kind: standard }}\negress: [tool-gateway]\ntools: [{{ name: read-doc, sensitivity: low }}]\n"
    ))
    .unwrap()
}

async fn world(judge_kind: Judge, timeout_secs: u64) -> Option<World> {
    let Ok(admin) = std::env::var("AGENTS_TEST_PG") else {
        assert!(std::env::var_os("CI").is_none(), "AGENTS_TEST_PG must be set in CI");
        eprintln!("AGENTS_TEST_PG unset: metrics database test skipped");
        return None;
    };
    let name = format!("m_{:016x}", rand::random::<u64>());
    let pool = sqlx::PgPool::connect(&admin).await.unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&pool).await.unwrap();
    let db_url = format!("{}/{name}", admin.rsplit_once('/').unwrap().0);
    Store::migrate(&db_url).await.unwrap();
    let store = Store::connect(&db_url).await.unwrap();

    let (judge_url, judge) = fake_judge().await;
    let guard_cfg = match judge_kind {
        Judge::Fake => Some(judge_url),
        Judge::Down => {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            Some(format!("http://{}/v1/messages", l.local_addr().unwrap()))
        }
        Judge::None => None,
    }
    .map(|url| GuardConfig { url, model: "judge".into(), api_key_file: None, timeout_secs });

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
    let templates: BTreeMap<_, _> = [tpl("docs-summarizer", "low"), tpl("refund-reconciler", "critical")].into_iter().map(|t| (t.id.clone(), t)).collect();
    let cfg = Config {
        bind: "127.0.0.1:0".into(),
        database_url_file: "/dev/null".into(),
        templates_dir: "/dev/null".into(),
        render: render.clone(),
        spawner: SpawnerMode::DryRun,
        guard: guard_cfg.clone(),
        callers: vec![
            caller("user:op", CallerKind::User, "op-token", &["spawn:*", "approve:critical", "kill:own"], None),
            caller("mcp:ci-bot", CallerKind::Mcp, "ci-token", &["spawn:tier<=medium", "kill:own", "read:agents"], Some(&["docs-summarizer"])),
            caller("system:prometheus", CallerKind::System, "scrape-token", &["read:all"], Some(&[])),
        ],
        reap_after_secs: 600,
        schedules: Vec::new(),
        schedule_caller: None,
        follow_up_caller: None,
        skills_dir: None,
    };
    let guard = Guard::new(guard_cfg).unwrap().with_metrics(store.metrics().clone());
    let orch = Arc::new(Orchestrator {
        store,
        templates: std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(templates)),
        render,
        spawner: Spawner::DryRun,
        guard,
        cluster: ClusterCaps::default(),
        skills: agents_control::skills::Skills::new(None),
    });
    Some(World { orch, cfg: Arc::new(cfg), judge, db_url })
}

impl World {
    fn op(&self) -> &CallerConfig {
        &self.cfg.callers[0]
    }
    fn mcp(&self) -> &CallerConfig {
        &self.cfg.callers[1]
    }
    fn app(&self) -> axum::Router {
        router(AppState { orch: self.orch.clone(), cfg: self.cfg.clone() })
    }
    fn set_verdict(&self, v: &str) {
        v.clone_into(&mut self.judge.verdict.lock().unwrap());
    }
    fn counter(&self, name: &str, labels: &[&str]) -> u64 {
        self.orch.store.metrics().registry().counter_value(name, labels)
    }
    fn observations(&self, name: &str, labels: &[&str]) -> u64 {
        self.orch.store.metrics().registry().histogram_count(name, labels)
    }
}

fn req(template: &str) -> SpawnRequest {
    SpawnRequest {
        template_id: TemplateId::new(template).unwrap(),
        task_payload: serde_json::json!({"goal": "summarize the onboarding doc"}),
        deadline: None,
        callback_url: None,
        caller_identity: CallerIdentity { kind: CallerKind::System, id: CallerId::new("system:root").unwrap(), scopes: vec![] },
        requested_capabilities: vec![],
    }
}

const DECISIONS: &str = "agents_spawn_decisions_total";

#[tokio::test]
async fn every_spawn_outcome_moves_its_own_reason_code() {
    let Some(w) = world(Judge::Fake, 5).await else { return };
    let (op, mcp) = (w.op().clone(), w.mcp().clone());

    // L1: a template nobody registered. The label is "unknown", never the caller's string.
    let r = w.orch.spawn(&op, req("no-such-template")).await.unwrap();
    assert!(matches!(r, SpawnResult::Denied { .. }));
    assert_eq!(w.counter(DECISIONS, &["denied", "l1", "template-exists", "unknown", "unknown"]), 1);
    assert_eq!(w.counter("agents_l1_check_failures_total", &["template-exists"]), 1);

    // L1: an MCP caller reaching outside its allowlist. One decision, two failed checks.
    assert!(matches!(w.orch.spawn(&mcp, req("refund-reconciler")).await.unwrap(), SpawnResult::Denied { .. }));
    assert_eq!(w.counter(DECISIONS, &["denied", "l1", "template-allowed", "refund-reconciler", "critical"]), 1);
    // The unknown template failed those two checks as well (no template, nothing to allow or rank), so each is on 2.
    assert_eq!(w.counter("agents_l1_check_failures_total", &["template-allowed"]), 2);
    assert_eq!(w.counter("agents_l1_check_failures_total", &["tier-within-scope"]), 2);
    assert_eq!(w.judge_calls(), 0, "L1 denials never reach the judge");

    // Allowed.
    let SpawnResult::Spawned { agent_id } = w.orch.spawn(&op, req("docs-summarizer")).await.unwrap() else { panic!("spawn") };
    assert_eq!(w.counter(DECISIONS, &["allowed", "l2", "ok", "docs-summarizer", "low"]), 1);
    assert_eq!(w.counter("agents_guard_verdicts_total", &["spawn", "allow"]), 1);
    assert_eq!(w.observations("agents_guard_seconds", &["spawn"]), 1);

    // L2 denies.
    w.set_verdict("deny");
    assert!(matches!(w.orch.spawn(&op, req("docs-summarizer")).await.unwrap(), SpawnResult::Denied { .. }));
    assert_eq!(w.counter(DECISIONS, &["denied", "l2", "l2-deny", "docs-summarizer", "low"]), 1);
    assert_eq!(w.counter("agents_guard_verdicts_total", &["spawn", "deny"]), 1);

    // L2 escalates: parked by the judge.
    w.set_verdict("escalate");
    let SpawnResult::Parked { approval_id: escalated, .. } = w.orch.spawn(&op, req("docs-summarizer")).await.unwrap() else { panic!("park") };
    assert_eq!(w.counter(DECISIONS, &["parked", "l2", "l2-escalate", "docs-summarizer", "low"]), 1);

    // Critical: even an allow parks for a person.
    w.set_verdict("allow");
    let SpawnResult::Parked { approval_id: critical, .. } = w.orch.spawn(&op, req("refund-reconciler")).await.unwrap() else { panic!("park") };
    assert_eq!(w.counter(DECISIONS, &["parked", "approval", "critical-needs-person", "refund-reconciler", "critical"]), 1);
    let snap = w.orch.store.metrics_snapshot().await.unwrap();
    assert_eq!(snap.pending.get("spawn").map(|p| p.0), Some(2));

    // A person decides both: approval latency is observed, and the decision is counted at the approval layer.
    w.orch.decide(&op, critical, true).await.unwrap();
    assert_eq!(w.counter(DECISIONS, &["allowed", "approval", "approved", "refund-reconciler", "critical"]), 1);
    assert_eq!(w.observations("agents_approval_decision_seconds", &["spawn", "critical", "approved"]), 1);
    w.orch.decide(&op, escalated, false).await.unwrap();
    assert_eq!(w.counter(DECISIONS, &["denied", "approval", "operator-denied", "docs-summarizer", "low"]), 1);
    assert_eq!(w.observations("agents_approval_decision_seconds", &["spawn", "low", "denied"]), 1);

    // Kill switch time is measured.
    w.orch.kill(&op, &agent_id).await.unwrap();
    assert_eq!(w.observations("agents_kill_seconds", &["ok"]), 1);

    // Every audit append was counted, none failed.
    let rows = w.orch.store.audit_all().await.unwrap().len();
    let ok: u64 = ["control", "guard", "operator"].iter().map(|s| w.counter("agents_audit_writes_total", &[s, "ok"])).sum();
    assert_eq!(ok, u64::try_from(rows).unwrap());
    assert_eq!(w.counter("agents_audit_writes_total", &["control", "error"]), 0);

    // The whole exposition is valid and says nothing about who or what.
    let text = w.orch.store.metrics().render();
    validate(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    for secret in [agent_id.as_str(), "user:op", "mcp:ci-bot", "onboarding", "op-token", "ci-token", "no-such-template"] {
        assert!(!text.contains(secret), "metrics must not contain {secret:?}");
    }
}

impl World {
    fn judge_calls(&self) -> u64 {
        let m = self.orch.store.metrics().registry();
        ["allow", "deny", "escalate"].iter().map(|v| m.counter_value("agents_guard_verdicts_total", &["spawn", v])).sum()
    }
}

#[tokio::test]
async fn judge_trouble_fails_closed_and_is_counted_by_cause() {
    // Connection refused.
    let Some(w) = world(Judge::Down, 5).await else { return };
    assert!(matches!(w.orch.spawn(w.op(), req("docs-summarizer")).await.unwrap(), SpawnResult::Denied { .. }));
    assert_eq!(w.counter(DECISIONS, &["denied", "l2", "l2-unavailable", "docs-summarizer", "low"]), 1);
    assert_eq!(w.counter("agents_guard_failures_total", &["spawn", "unavailable"]), 1);
    assert_eq!(w.observations("agents_guard_seconds", &["spawn"]), 1);

    // Slower than the timeout.
    let w = world(Judge::Fake, 1).await.unwrap();
    w.judge.delay_ms.store(2_500, Ordering::SeqCst);
    assert!(matches!(w.orch.spawn(w.op(), req("docs-summarizer")).await.unwrap(), SpawnResult::Denied { .. }));
    assert_eq!(w.counter("agents_guard_failures_total", &["spawn", "timeout"]), 1);
    assert_eq!(w.counter(DECISIONS, &["denied", "l2", "l2-unavailable", "docs-summarizer", "low"]), 1);
    assert_eq!(w.observations("agents_guard_seconds", &["spawn"]), 1, "a timed-out call still has a latency");

    // An answer that isn't a verdict.
    let w = world(Judge::Fake, 5).await.unwrap();
    w.set_verdict("maybe");
    assert!(matches!(w.orch.spawn(w.op(), req("docs-summarizer")).await.unwrap(), SpawnResult::Denied { .. }));
    assert_eq!(w.counter("agents_guard_failures_total", &["spawn", "unparseable"]), 1);
    assert_eq!(w.counter(DECISIONS, &["denied", "l2", "l2-unparseable", "docs-summarizer", "low"]), 1);

    // No judge at all: counted, but there was no call to time.
    let w = world(Judge::None, 5).await.unwrap();
    assert!(matches!(w.orch.spawn(w.op(), req("docs-summarizer")).await.unwrap(), SpawnResult::Denied { .. }));
    assert_eq!(w.counter("agents_guard_failures_total", &["spawn", "unconfigured"]), 1);
    assert_eq!(w.observations("agents_guard_seconds", &["spawn"]), 0);
}

#[tokio::test]
async fn control_metrics_need_read_all_and_report_what_the_database_says() {
    let Some(w) = world(Judge::Fake, 5).await else { return };
    let app = w.app();
    let SpawnResult::Spawned { agent_id } = w.orch.spawn(w.op(), req("docs-summarizer")).await.unwrap() else { panic!("spawn") };
    w.orch.spawn(w.op(), req("refund-reconciler")).await.unwrap();

    // Nobody without read:all gets in, whatever else they hold.
    let (s, _, b) = fetch(&app, "GET", "/metrics", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(!b.contains("agents_"));
    assert_eq!(fetch(&app, "GET", "/metrics", Some("not-a-token")).await.0, StatusCode::UNAUTHORIZED);
    for t in ["op-token", "ci-token"] {
        let (s, _, b) = fetch(&app, "GET", "/metrics", Some(t)).await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{t}");
        assert!(!b.contains("agents_"));
    }

    let (s, ct, text) = fetch(&app, "GET", "/metrics", Some("scrape-token")).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(ct.as_deref(), Some(CONTENT_TYPE));
    let samples = validate(&text).unwrap_or_else(|e| panic!("{e}\n{text}"));
    assert_eq!(value(&samples, "agents_store_up", &[]), 1.0);
    assert_eq!(value(&samples, "agents_by_status", &[("status", "running")]), 1.0);
    assert_eq!(value(&samples, "agents_by_status", &[("status", "parked")]), 1.0);
    assert_eq!(value(&samples, "agents_by_status", &[("status", "killed")]), 0.0);
    assert_eq!(value(&samples, "agents_approvals_pending", &[("kind", "spawn")]), 1.0);
    assert_eq!(value(&samples, "agents_approvals_pending", &[("kind", "tool")]), 0.0);
    // Audit completeness: rows and the head agree (no gap), and match the log.
    let entries = value(&samples, "agents_audit_entries", &[]);
    assert_eq!(entries, value(&samples, "agents_audit_head_seq", &[]) + 1.0);
    assert_eq!(entries, f64::from(u32::try_from(w.orch.store.audit_all().await.unwrap().len()).unwrap()));
    assert!(!text.contains(&agent_id));

    // A kill moves the gauge on the next scrape.
    w.orch.kill(w.op(), &agent_id).await.unwrap();
    let samples = validate(&fetch(&app, "GET", "/metrics", Some("scrape-token")).await.2).unwrap();
    assert_eq!(value(&samples, "agents_by_status", &[("status", "killed")]), 1.0);
    assert_eq!(value(&samples, "agents_by_status", &[("status", "running")]), 0.0);
}

#[tokio::test]
async fn http_series_are_per_route_template() {
    let Some(w) = world(Judge::Fake, 5).await else { return };
    let app = w.app();
    let SpawnResult::Spawned { agent_id } = w.orch.spawn(w.op(), req("docs-summarizer")).await.unwrap() else { panic!("spawn") };
    for _ in 0..3 {
        assert_eq!(fetch(&app, "GET", &format!("/v1/agents/{agent_id}"), Some("op-token")).await.0, StatusCode::OK);
    }
    assert_eq!(fetch(&app, "GET", "/v1/agents/does-not-exist", Some("op-token")).await.0, StatusCode::NOT_FOUND);
    assert_eq!(fetch(&app, "GET", "/v1/agents", Some("nope")).await.0, StatusCode::UNAUTHORIZED);
    for i in 0..20 {
        assert_eq!(fetch(&app, "GET", &format!("/wp-admin/{i}"), None).await.0, StatusCode::NOT_FOUND);
    }
    assert_eq!(fetch(&app, "BREW", "/coffee", None).await.0, StatusCode::NOT_FOUND);

    let text = fetch(&app, "GET", "/metrics", Some("scrape-token")).await.2;
    let samples = validate(&text).unwrap();
    let req = |route: &str, status: &str| {
        find(&samples, "agents_http_requests_total", &[("service", "control"), ("method", "GET"), ("route", route), ("status", status)])
            .map_or(0.0, |s| s.value)
    };
    assert_eq!(req("/v1/agents/{id}", "200"), 3.0);
    assert_eq!(req("/v1/agents/{id}", "404"), 1.0);
    assert_eq!(req("/v1/agents", "401"), 1.0);
    assert_eq!(req("unmatched", "404"), 20.0);
    assert_eq!(value(&samples, "agents_http_requests_total", &[("service", "control"), ("method", "OTHER"), ("route", "unmatched"), ("status", "404")]), 1.0);
    assert!(!text.contains(&agent_id) && !text.contains("wp-admin") && !text.contains("does-not-exist"));
    let routes: std::collections::BTreeSet<_> =
        samples.iter().filter(|s| s.name == "agents_http_requests_total").filter_map(|s| s.label("route")).collect();
    assert!(routes.iter().all(|r| r.starts_with("/v1/") || ["/metrics", "/healthz", "unmatched"].contains(r)), "{routes:?}");
}

#[tokio::test]
async fn audit_verification_is_exported_and_notices_a_break() {
    let Some(w) = world(Judge::Fake, 5).await else { return };
    w.orch.spawn(w.op(), req("docs-summarizer")).await.unwrap();
    let m = w.orch.store.metrics().clone();
    let read = || validate(&m.render()).unwrap();
    assert_eq!(value(&read(), "agents_audit_verify_ok", &[]), 0.0, "never verified yet: no claim of success");
    assert!(find(&read(), "agents_audit_verify_timestamp_seconds", &[]).is_none());

    assert_eq!(verify_audit_once(&w.orch.store).await, Some(true));
    let samples = read();
    assert_eq!(value(&samples, "agents_audit_verify_ok", &[]), 1.0);
    let rows = w.orch.store.audit_all().await.unwrap().len();
    assert_eq!(value(&samples, "agents_audit_verified_entries", &[]), f64::from(u32::try_from(rows).unwrap()));
    let at = value(&samples, "agents_audit_verify_timestamp_seconds", &[]);
    let now = f64::from(u32::try_from(time::OffsetDateTime::now_utc().unix_timestamp()).unwrap());
    assert!((now - at).abs() < 60.0, "timestamp {at} vs now {now}");

    // The HTTP endpoint records its result in the same place.
    let (s, _, b) = fetch(&w.app(), "GET", "/v1/audit/verify", Some("scrape-token")).await;
    assert_eq!(s, StatusCode::OK, "{b}");

    // Someone with owner rights rewrites a row: the next verification says so.
    let owner = sqlx::PgPool::connect(&w.db_url).await.unwrap();
    sqlx::query("UPDATE audit SET event = 'tampered' WHERE seq = 1").execute(&owner).await.unwrap();
    assert_eq!(verify_audit_once(&w.orch.store).await, Some(false));
    assert_eq!(value(&read(), "agents_audit_verify_ok", &[]), 0.0);
    let (_, _, b) = fetch(&w.app(), "GET", "/v1/audit/verify", Some("scrape-token")).await;
    assert!(b.contains("\"ok\":false"), "{b}");
}
