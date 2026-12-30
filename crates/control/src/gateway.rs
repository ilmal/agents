//! The tool gateway: the only network destination an agent pod has.
//!
//! An agent authenticates with its projected `ServiceAccount` token (audience
//! `tool-gateway`), checked through the Kubernetes `TokenReview` API. Every
//! request then re-reads the agent's status, so a killed agent is refused at
//! once. The gateway holds the real credentials; the pod never sees them,
//! and nothing the agent sends is forwarded as a credential or a URL.
//!
//! - `POST /v1/llm`: a model call. Only known fields pass; the model is
//!   allowlisted; tokens are reserved against the agent's budget before the
//!   call. An exhausted budget refuses calls and raises an alert; it never
//!   stops the agent.
//! - `POST /v1/tools/{name}`: a tool call. The tool must be in the
//!   template; its sensitivity decides L1 only, L1 + L2, or L1 + L2 + a
//!   person. A parked call can be retried with its `approval_id` once a
//!   person approves it, with exactly the approved arguments, once.
//! - `GET /v1/approvals/{id}`: poll a parked call.
//! - `POST /v1/result`: the agent's result; moves it to `done`, once.
//! - `GET /v1/task`: the task, the template's purpose and its tools. The
//!   task never appears in the pod spec, so this is how the agent learns it.
//! - `POST /v1/heartbeat`: liveness. Every call also counts as one.
//! - `POST /v1/answer`, `GET /v1/inbox`: interactive templates only. Post
//!   the answer for one turn (the agent keeps running), then long-poll for a
//!   follow-up or an end request from the person who started it.
//!
//! Everything passes into the transcript (`messages`): what the agent sent
//! the model (only what's new; a rewritten history is stored whole and
//! flagged), the replies, every tool call with its decision and return
//! value, answers and the result. If the agent's input can't be recorded,
//! the model call doesn't happen.
//!
//! A background task raises stall alerts for agents that go quiet. Alerts
//! only: the pod is never touched.

#![allow(clippy::many_single_char_names)] // g = gateway, a = agent, b = body throughout the handlers

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use agents_core::guard::{Outcome, combine};
use agents_core::ids::{AgentId, TemplateId, ToolName};
use agents_core::model::Template;
use agents_core::render::object_name;
use axum::extract::{DefaultBodyLimit, FromRequestParts, Path as UrlPath, State};
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::GuardConfig;
use crate::guard_client::Guard;
use crate::metrics::{HttpTracker, track_http};
use crate::store::{Store, StoreError};

/// Largest request body an agent may send.
const MAX_BODY: usize = 256 * 1024;
/// Largest tool-argument object.
const MAX_ARGS: usize = 64 * 1024;
/// Largest response the gateway reads from an upstream.
const MAX_UPSTREAM: usize = 2 * 1024 * 1024;
/// How many earlier tool calls the guard sees.
const GUARD_WINDOW: i64 = 10;
/// How long a successful token review is reused.
const TOKEN_CACHE: Duration = Duration::from_secs(60);
/// Request fields an agent may set on a model call. Everything else is refused.
const LLM_FIELDS: &[&str] = &["messages", "system", "max_tokens", "temperature", "stop", "model"];

// ---------- config ----------

/// Gateway config file. Private, like the control plane's.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    /// Listen address.
    pub bind: String,
    /// Postgres URL (app role), read from this file.
    pub database_url_file: PathBuf,
    /// Same templates directory the control plane loads.
    pub templates_dir: PathBuf,
    /// Namespace agent pods run in; tokens from anywhere else are refused.
    pub agent_namespace: String,
    /// Audience the agents' projected tokens carry.
    pub token_audience: String,
    /// Judge for high and critical tool calls. Absent: those calls deny.
    #[serde(default)]
    pub guard: Option<GuardConfig>,
    /// Model upstream. Absent: model calls are refused.
    #[serde(default)]
    pub llm: Option<LlmConfig>,
    /// Token budgets.
    pub budgets: Budgets,
    /// Tool backends by name. A tool in a template with no backend here is refused.
    #[serde(default)]
    pub tools: BTreeMap<ToolName, ToolBackend>,
    /// Seconds of silence before a running agent raises a stall alert.
    #[serde(default = "default_stall")]
    pub stall_after_secs: u32,
    /// The fast classifier in front of the judge for shell commands. Absent:
    /// every shell command goes to the heavy judge.
    #[serde(default)]
    pub classifier: Option<ClassifierConfig>,
    /// A second listener for metrics. Absent: the gateway serves none.
    #[serde(default)]
    pub metrics: Option<MetricsListener>,
}

fn default_stall() -> u32 {
    900
}

/// Where the fast classifier answers.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifierConfig {
    /// Base URL of the `Laya` `/v1/decide` endpoint.
    pub url: String,
    /// Bearer key, if the endpoint wants one.
    #[serde(default)]
    pub api_key_file: Option<PathBuf>,
    /// Per-call timeout.
    #[serde(default = "default_classifier_timeout")]
    pub timeout_secs: u64,
}

fn default_classifier_timeout() -> u64 {
    5
}

/// Where and for whom the gateway's metrics are served. Never on `bind`:
/// agent pods reach that one, so this must be a port their network policy
/// does not allow, and it still needs the scrape token.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsListener {
    /// Listen address; must differ from `bind`.
    pub bind: String,
    /// SHA-256 hex of the scrape bearer token (the token itself is never stored here).
    pub token_sha256: String,
}

/// Model-token budgets per agent run.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Budgets {
    /// Default per run.
    pub default_tokens: i64,
    /// Overrides by template.
    #[serde(default)]
    pub per_template: BTreeMap<TemplateId, i64>,
}

/// How the key is presented upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyHeader {
    /// `Authorization: Bearer <key>`.
    Bearer,
    /// `x-api-key: <key>`.
    XApiKey,
}

/// The model upstream.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    /// Full URL of the upstream endpoint.
    pub url: String,
    /// File holding the upstream key.
    #[serde(default)]
    pub api_key_file: Option<PathBuf>,
    /// Headers that carry the key.
    #[serde(default = "default_key_headers")]
    pub key_headers: Vec<KeyHeader>,
    /// Fixed extra headers (e.g. a source tag the upstream requires).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Fields forced into every request body, overriding the agent's.
    #[serde(default)]
    pub set_fields: serde_json::Map<String, Value>,
    /// Models an agent may ask for. Empty: the `model` field is refused.
    #[serde(default)]
    pub models: Vec<String>,
    /// Model used when the agent names none.
    #[serde(default)]
    pub default_model: Option<String>,
    /// Ceiling on `max_tokens` per call; also the default.
    #[serde(default = "default_max_tokens")]
    pub max_tokens: i64,
    /// Per-call timeout.
    #[serde(default = "default_llm_timeout")]
    pub timeout_secs: u64,
}

fn default_key_headers() -> Vec<KeyHeader> {
    vec![KeyHeader::Bearer]
}
fn default_max_tokens() -> i64 {
    4096
}
fn default_llm_timeout() -> u64 {
    120
}

/// Where a tool's calls go.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ToolBackend {
    /// Built in: returns the arguments. For demos and tests.
    Echo,
    /// POST `{agent_id, template_id, tool, arguments}` to a service.
    Http {
        /// Service URL.
        url: String,
        /// File with a key sent as `Authorization: Bearer`.
        #[serde(default)]
        api_key_file: Option<PathBuf>,
        /// Per-call timeout.
        #[serde(default = "default_tool_timeout")]
        timeout_secs: u64,
    },
    /// Ask the read-only observer one named check. `arguments` is `{check}`;
    /// the observer decides what checks exist, never the agent.
    Observer {
        /// Observer Service URL, e.g. `http://observer.agents-observer.svc:8080/v1/check`.
        url: String,
        /// File with the key sent as `Authorization: Bearer`.
        api_key_file: PathBuf,
        /// Per-call timeout.
        #[serde(default = "default_tool_timeout")]
        timeout_secs: u64,
    },
    /// Answer from a local, read-only snapshot of the skill-usage log.
    /// `arguments` is optional `{limit}`; it can only read, never write.
    SkillUsage {
        /// File holding the exported usage lines (mounted from a `ConfigMap`).
        file: PathBuf,
    },
    /// Run a shell command through the workstation service, which is the only
    /// pod with a shell and internet egress. `arguments` is `{command}`.
    Workstation {
        /// Service URL, e.g. `http://workstation.agents-workstation.svc:8080/v1/run`.
        url: String,
        /// File with the key sent as `Authorization: Bearer`.
        api_key_file: PathBuf,
        /// Per-call timeout; the workstation enforces its own as well.
        #[serde(default = "default_tool_timeout")]
        timeout_secs: u64,
    },
}

/// Hex SHA-256 of some bytes.
fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    Sha256::digest(bytes).iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn default_tool_timeout() -> u64 {
    30
}

impl GatewayConfig {
    /// Read and parse.
    pub fn load(path: &Path) -> Result<Self, String> {
        let src = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let cfg: Self = serde_yaml_ng::from_str(&src).map_err(|e| format!("{}: {e}", path.display()))?;
        if cfg.budgets.default_tokens <= 0 {
            return Err("budgets.default_tokens must be positive".into());
        }
        if let Some(m) = &cfg.metrics {
            if m.token_sha256.len() != 64 || !m.token_sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("metrics.token_sha256 must be 64 hex characters".into());
            }
            if m.bind == cfg.bind {
                return Err("metrics.bind must differ from bind: agents reach bind".into());
            }
        }
        Ok(cfg)
    }
}

// ---------- identity ----------

/// Checks an agent's bearer token and names the agent object it belongs to.
pub enum Verifier {
    /// `TokenReview` against the cluster.
    Kube {
        /// Client with `create tokenreviews`.
        client: kube::Client,
        /// Expected audience.
        audience: String,
        /// Expected namespace.
        namespace: String,
        /// sha256(token) → (object name, checked at).
        cache: Mutex<HashMap<[u8; 32], (String, Instant)>>,
    },
    /// Fixed map of token → object name. Only constructible in code, for
    /// tests; config can't select it.
    Fixed(BTreeMap<String, String>),
}

impl Verifier {
    /// Connect with in-cluster credentials.
    pub async fn kube(audience: String, namespace: String) -> Result<Self, kube::Error> {
        Ok(Self::Kube { client: kube::Client::try_default().await?, audience, namespace, cache: Mutex::new(HashMap::new()) })
    }

    /// The agent object name the token belongs to, or `None`.
    async fn object_for(&self, token: &str) -> Option<String> {
        match self {
            Self::Fixed(m) => m.get(token).cloned(),
            Self::Kube { client, audience, namespace, cache } => {
                let key: [u8; 32] = Sha256::digest(token.as_bytes()).into();
                if let Ok(c) = cache.lock()
                    && let Some((name, at)) = c.get(&key)
                    && at.elapsed() < TOKEN_CACHE
                {
                    return Some(name.clone());
                }
                let name = review(client, token, audience, namespace).await?;
                if let Ok(mut c) = cache.lock() {
                    c.retain(|_, (_, at)| at.elapsed() < TOKEN_CACHE);
                    c.insert(key, (name.clone(), Instant::now()));
                }
                Some(name)
            }
        }
    }
}

async fn review(client: &kube::Client, token: &str, audience: &str, namespace: &str) -> Option<String> {
    use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewSpec};
    let api: kube::Api<TokenReview> = kube::Api::all(client.clone());
    let tr = TokenReview {
        spec: TokenReviewSpec { token: Some(token.to_owned()), audiences: Some(vec![audience.to_owned()]) },
        ..TokenReview::default()
    };
    let out = match api.create(&kube::api::PostParams::default(), &tr).await {
        Ok(o) => o,
        Err(e) => {
            tracing::warn!(error = %e, "token review failed");
            return None;
        }
    };
    let st = out.status?;
    if st.authenticated != Some(true) || !st.audiences.unwrap_or_default().iter().any(|a| a == audience) {
        return None;
    }
    let user = st.user?;
    let name = user.username?.strip_prefix(&format!("system:serviceaccount:{namespace}:"))?.to_owned();
    // Bound tokens name their pod; it must be the agent's own pod.
    let pod = user.extra.unwrap_or_default().remove("authentication.kubernetes.io/pod-name").unwrap_or_default();
    (pod.len() == 1 && pod.first() == Some(&name)).then_some(name)
}

// ---------- state ----------

/// Shared gateway state.
pub struct Gateway {
    /// Database (app role).
    pub store: Store,
    /// Template registry, hot-reloaded from the mounted `ConfigMap`.
    pub templates: std::sync::Arc<arc_swap::ArcSwap<BTreeMap<TemplateId, Template>>>,
    /// Judge.
    pub guard: Guard,
    /// Token checker.
    pub verifier: Verifier,
    /// Config.
    pub cfg: GatewayConfig,
    /// Upstream model key, read at startup.
    pub llm_key: Option<String>,
    /// Tool keys by tool, read at startup.
    pub tool_keys: BTreeMap<ToolName, String>,
    /// Outbound HTTP.
    pub http: reqwest::Client,
    /// The fast classifier, when configured.
    pub classifier: Option<crate::classifier::ClassifierClient>,
}

impl Gateway {
    /// Build from config; reads key files.
    pub fn new(store: Store, templates: std::sync::Arc<arc_swap::ArcSwap<BTreeMap<TemplateId, Template>>>, verifier: Verifier, cfg: GatewayConfig) -> std::io::Result<Self> {
        let read = |p: &Path| std::fs::read_to_string(p).map(|s| s.trim().to_owned());
        let llm_key = cfg.llm.as_ref().and_then(|l| l.api_key_file.as_deref()).map(read).transpose()?;
        let mut tool_keys = BTreeMap::new();
        for (name, b) in &cfg.tools {
            match b {
                ToolBackend::Http { api_key_file: Some(p), .. } | ToolBackend::Workstation { api_key_file: p, .. } | ToolBackend::Observer { api_key_file: p, .. } => {
                    tool_keys.insert(name.clone(), read(p)?);
                }
                ToolBackend::Http { api_key_file: None, .. } | ToolBackend::Echo | ToolBackend::SkillUsage { .. } => {}
            }
        }
        let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().map_err(std::io::Error::other)?;
        let guard = Guard::new(cfg.guard.clone())?.with_metrics(store.metrics().clone());
        let classifier = match &cfg.classifier {
            Some(c) => {
                let key = c.api_key_file.as_deref().map(read).transpose()?;
                Some(crate::classifier::ClassifierClient::new(&c.url, key, std::time::Duration::from_secs(c.timeout_secs))?)
            }
            None => None,
        };
        Ok(Self { store, templates, guard, verifier, cfg, llm_key, tool_keys, http, classifier })
    }

    /// One pass of stall detection. Alerts only.
    pub async fn check_stalls(&self) -> Result<usize, StoreError> {
        let stalled = self.store.flag_stalled(self.cfg.stall_after_secs).await?;
        for (id, last) in &stalled {
            self.store.metrics().stall();
            tracing::warn!(alert = "agent.stalled", agent = %id, silent_secs = self.cfg.stall_after_secs, "agent stalled: no calls or heartbeats");
            self.store
                .audit(
                    "gateway",
                    Some(id),
                    "agent.stalled",
                    json!({ "after_secs": self.cfg.stall_after_secs, "last_heartbeat": last.map(time::OffsetDateTime::unix_timestamp) }),
                )
                .await?;
        }
        Ok(stalled.len())
    }
}

// ---------- auth ----------

/// An authenticated, running agent.
pub struct AgentCtx {
    id: String,
    template: Template,
    task: Value,
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

impl FromRequestParts<Arc<Gateway>> for AgentCtx {
    type Rejection = Response;

    #[allow(clippy::unused_async_trait_impl)] // the trait's signature is async
    async fn from_request_parts(parts: &mut Parts, g: &Arc<Gateway>) -> Result<Self, Self::Rejection> {
        let refuse = |why: &'static str, code: StatusCode, msg: &str| {
            g.store.metrics().auth_failure(why);
            err(code, msg)
        };
        let token = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| refuse("missing-token", StatusCode::UNAUTHORIZED, "missing bearer token"))?;
        let object = g.verifier.object_for(token).await.ok_or_else(|| refuse("token-rejected", StatusCode::UNAUTHORIZED, "token not accepted"))?;
        // Resolve by matching the stored agent's object name, not by trusting a parse.
        let id = object.strip_prefix("agent-").and_then(|s| AgentId::new(s).ok()).filter(|a| object_name(a) == object);
        let id = id.ok_or_else(|| refuse("not-an-agent", StatusCode::UNAUTHORIZED, "token is not an agent's"))?;
        let unavailable = |e: StoreError| {
            tracing::error!(error = %e, "store");
            err(StatusCode::SERVICE_UNAVAILABLE, "store unavailable")
        };
        // Every request re-reads status: a kill takes effect at once.
        let row = g
            .store
            .agent(id.as_str())
            .await
            .map_err(unavailable)?
            .ok_or_else(|| refuse("unknown-agent", StatusCode::FORBIDDEN, "unknown agent"))?;
        if row.status != "running" {
            return Err(refuse("not-running", StatusCode::FORBIDDEN, "agent is not running"));
        }
        let reg = g.templates.load();
        let template = TemplateId::new(row.template_id.clone())
            .ok()
            .and_then(|t| reg.get(&t))
            .filter(|t| i64::from(t.version) == i64::from(row.template_version))
            .cloned()
            .ok_or_else(|| refuse("template-changed", StatusCode::FORBIDDEN, "template changed since spawn"))?;
        // A refused model call must not count as a heartbeat: a runner sleeping
        // on the budget wall retries /v1/llm every five minutes and would
        // otherwise look alive forever, so the stall alert could never fire.
        // The llm handler heartbeats once the call is admitted.
        if parts.uri.path() != "/v1/llm" && g.store.heartbeat(&row.id).await.map_err(unavailable)? {
            let _ = g.store.audit("gateway", Some(&row.id), "agent.stall_cleared", json!({})).await;
        }
        let task = row.request.get("task_payload").cloned().unwrap_or(Value::Null);
        Ok(Self { id: row.id, template, task })
    }
}

// ---------- routes ----------

/// Build the router.
pub fn router(g: Arc<Gateway>) -> Router {
    let tracker = HttpTracker { metrics: g.store.metrics().clone(), service: "gateway" };
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/v1/heartbeat", post(heartbeat))
        .route("/v1/task", get(task))
        .route("/v1/llm", post(llm))
        .route("/v1/tools/{name}", post(tool))
        .route("/v1/approvals/{id}", get(approval))
        .route("/v1/result", post(result))
        .route("/v1/answer", post(answer))
        .route("/v1/inbox", get(inbox))
        .route_layer(axum::middleware::from_fn_with_state(tracker, track_http))
        .fallback(unmatched)
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(g)
}

// There is deliberately no /metrics here: this router is what agent pods reach.
// Metrics are served by `crate::metrics::scrape_router` on a separate listener.
async fn unmatched(State(g): State<Arc<Gateway>>, req: axum::extract::Request) -> StatusCode {
    g.store.metrics().http_unmatched("gateway", req.method().as_str());
    StatusCode::NOT_FOUND
}

fn store_err(e: &StoreError) -> Response {
    tracing::error!(error = %e, "store");
    err(StatusCode::SERVICE_UNAVAILABLE, "store unavailable")
}

async fn heartbeat(_a: AgentCtx) -> Response {
    Json(json!({ "ok": true })).into_response()
}

async fn task(a: AgentCtx) -> Response {
    let tools: Vec<Value> = a
        .template
        .tools
        .iter()
        .map(|t| json!({ "name": t.name, "sensitivity": t.sensitivity, "arguments": t.arguments }))
        .collect();
    Json(json!({
        "agent_id": a.id,
        "template": a.template.id,
        "purpose": a.template.purpose,
        "task": a.task,
        "tools": tools,
        "interactive": a.template.interactive,
        "max_tokens": a.task.get("max_tokens").and_then(Value::as_u64),
    }))
    .into_response()
}

/// Rank the skill-usage snapshot. Lines are `time<TAB>host<TAB>skill` or
/// `time<TAB>host<TAB>session<TAB>verb<TAB>skill`; each line counts once.
fn skill_usage(file: &std::path::Path, args: &Value) -> Result<Value, String> {
    const MAX_LIMIT: usize = 50;
    let limit = args.get("limit").and_then(Value::as_u64).map_or(10, |n| usize::try_from(n).unwrap_or(10).clamp(1, MAX_LIMIT));
    let text = std::fs::read_to_string(file).map_err(|e| format!("usage snapshot unreadable: {e}"))?;
    let mut counts: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for line in text.lines() {
        let mut fields = line.split('\t').filter(|f| !f.trim().is_empty());
        let Some(_time) = fields.next() else { continue };
        let Some(_host) = fields.next() else { continue };
        // The skill is the last field; collect once rather than call last().
        let Some(skill) = fields.collect::<Vec<_>>().last().map(|f| f.trim()) else { continue };
        if crate::skills_snapshot::plausible(skill) {
            *counts.entry(skill.to_owned()).or_default() += 1;
        }
    }
    let mut ranked: Vec<(String, u64)> = counts.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let total: u64 = ranked.iter().map(|(_, n)| n).sum();
    let top: Vec<Value> = ranked.iter().take(limit).map(|(s, n)| json!({ "skill": s, "uses": n })).collect();
    Ok(json!({ "total_uses": total, "distinct_skills": ranked.len(), "top": top }))
}

async fn read_capped(resp: reqwest::Response) -> Result<Vec<u8>, String> {
    let mut resp = resp;
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if out.len() + chunk.len() > MAX_UPSTREAM {
            return Err("upstream response too large".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Tokens a call reported, under the names common APIs use.
fn tokens_used(v: &Value) -> Option<i64> {
    let u = v.get("usage")?;
    let n = |k: &str| u.get(k).and_then(Value::as_i64);
    match (n("input_tokens").or_else(|| n("prompt_tokens")), n("output_tokens").or_else(|| n("completion_tokens"))) {
        (Some(i), Some(o)) => Some(i.saturating_add(o)),
        _ => n("total_tokens"),
    }
}

/// Build the upstream body from the agent's: only known fields, the model
/// allowlisted, `max_tokens` capped, forced fields last.
fn llm_body(cfg: &LlmConfig, body: &Value) -> Result<(Value, i64), String> {
    let obj = body.as_object().ok_or("body must be a JSON object")?;
    if let Some(k) = obj.keys().find(|k| !LLM_FIELDS.contains(&k.as_str())) {
        return Err(format!("field `{k}` is not allowed"));
    }
    let mut out = obj.clone();
    match obj.get("model") {
        Some(Value::String(m)) if cfg.models.iter().any(|x| x == m) => {}
        Some(_) => return Err("model is not allowed".into()),
        None => {
            if let Some(d) = &cfg.default_model {
                out.insert("model".into(), Value::String(d.clone()));
            }
        }
    }
    let max = match obj.get("max_tokens") {
        None => cfg.max_tokens,
        Some(v) => v.as_i64().filter(|n| *n > 0 && *n <= cfg.max_tokens).ok_or("max_tokens out of range")?,
    };
    out.insert("max_tokens".into(), json!(max));
    for (k, v) in &cfg.set_fields {
        out.insert(k.clone(), v.clone());
    }
    Ok((Value::Object(out), max))
}

#[allow(clippy::too_many_lines)] // one linear decision path; splitting hides the order of checks
async fn llm(State(g): State<Arc<Gateway>>, a: AgentCtx, body: Result<Json<Value>, axum::extract::rejection::JsonRejection>) -> Response {
    let body = match body {
        Ok(Json(b)) => b,
        Err(e) => {
            // An oversized body used to arrive as a bare 413 with no JSON body,
            // which the runner logged as `413: null` — undiagnosable. Say what
            // happened and how big the limit is.
            let status = e.status();
            let detail = if status == StatusCode::PAYLOAD_TOO_LARGE {
                format!("request body is over the gateway's {MAX_BODY}-byte limit; shorten the transcript")
            } else {
                e.body_text()
            };
            let _ = g.store.audit("gateway", Some(&a.id), "llm.refused", json!({ "reason": detail })).await;
            return err(status, &detail);
        }
    };
    let Some(cfg) = g.cfg.llm.as_ref() else {
        return err(StatusCode::SERVICE_UNAVAILABLE, "no model upstream configured");
    };
    let (out, max) = match llm_body(cfg, &body) {
        Ok(x) => x,
        Err(m) => {
            let _ = g.store.audit("gateway", Some(&a.id), "llm.refused", json!({ "reason": m })).await;
            g.store.metrics().llm_call(a.template.id.as_str(), "refused", None);
            return err(StatusCode::BAD_REQUEST, &m);
        }
    };
    // Reserve the worst case: the input (≈ bytes / 4) plus the full output.
    let input_estimate = i64::try_from(out.to_string().len() / 4).unwrap_or(i64::MAX);
    let reserve = input_estimate.saturating_add(max);
    let budget = g.cfg.budgets.per_template.get(&a.template.id).copied().unwrap_or(g.cfg.budgets.default_tokens);
    match g.store.reserve_tokens(&a.id, reserve, budget).await {
        Ok(true) => match g.store.heartbeat(&a.id).await {
            Ok(cleared) => {
                if cleared {
                    let _ = g.store.audit("gateway", Some(&a.id), "agent.stall_cleared", json!({})).await;
                }
            }
            Err(e) => return store_err(&e),
        },
        Ok(false) => {
            let used = g.store.tokens_used(&a.id).await.unwrap_or_default();
            tracing::warn!(alert = "llm.budget_exhausted", agent = %a.id, used, budget, "model budget exhausted; call refused, agent left running");
            let _ = g
                .store
                .audit("gateway", Some(&a.id), "llm.budget_exhausted", json!({ "used": used, "budget": budget, "asked": reserve }))
                .await;
            g.store.metrics().budget_exhausted(a.template.id.as_str());
            g.store.metrics().llm_call(a.template.id.as_str(), "budget_exhausted", None);
            return err(StatusCode::TOO_MANY_REQUESTS, "model token budget exhausted");
        }
        Err(e) => return store_err(&e),
    }
    // The transcript is complete or the call doesn't happen.
    let mut history: Vec<Value> = Vec::new();
    if let Some(sys) = out.get("system") {
        history.push(json!({ "role": "system", "content": sys }));
    }
    history.extend(out.get("messages").and_then(Value::as_array).cloned().unwrap_or_default());
    if let Err(e) = g.store.record_llm_input(&a.id, &history).await {
        let _ = g.store.settle_tokens(&a.id, reserve, 0).await;
        return store_err(&e);
    }
    // A fresh request: nothing from the agent's headers goes upstream.
    let mut rq = g.http.post(&cfg.url).timeout(Duration::from_secs(cfg.timeout_secs)).json(&out);
    for (k, v) in &cfg.headers {
        rq = rq.header(k, v);
    }
    if let Some(key) = &g.llm_key {
        for h in &cfg.key_headers {
            rq = match h {
                KeyHeader::Bearer => rq.bearer_auth(key),
                KeyHeader::XApiKey => rq.header("x-api-key", key),
            };
        }
    }
    let started = Instant::now();
    let sent = rq.send().await;
    let (status, raw) = match sent {
        Ok(r) => {
            let s = r.status();
            match read_capped(r).await {
                Ok(b) => (s, b),
                Err(m) => (StatusCode::BAD_GATEWAY, m.into_bytes()),
            }
        }
        Err(e) => (StatusCode::BAD_GATEWAY, e.to_string().into_bytes()),
    };
    let parsed: Option<Value> = serde_json::from_slice(&raw).ok();
    // Unreported usage is charged at the reservation: fail toward the budget.
    let used = if status.is_success() { parsed.as_ref().and_then(tokens_used).unwrap_or(reserve) } else { 0 };
    if let Err(e) = g.store.settle_tokens(&a.id, reserve, used).await {
        return store_err(&e);
    }
    let m = g.store.metrics();
    m.llm_call(a.template.id.as_str(), if status.is_success() && parsed.is_some() { "ok" } else { "error" }, Some(started.elapsed()));
    m.llm_tokens(a.template.id.as_str(), used);
    let reply = match (status.is_success(), &parsed) {
        (true, Some(v)) => v.clone(),
        _ => json!({ "error": format!("upstream answered {}", status.as_u16()) }),
    };
    let _ = g.store.add_message(&a.id, "assistant", "llm_out", &reply).await;
    let _ = g.store.audit("gateway", Some(&a.id), "llm.call", json!({ "status": status.as_u16(), "tokens": used })).await;
    match (status.is_success(), parsed) {
        (true, Some(v)) => Json(v).into_response(),
        (true, None) => err(StatusCode::BAD_GATEWAY, "upstream reply was not JSON"),
        (false, _) => err(StatusCode::BAD_GATEWAY, &format!("upstream answered {}", status.as_u16())),
    }
}

/// A tool call.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToolBody {
    arguments: Value,
    #[serde(default)]
    approval_id: Option<i64>,
}

#[allow(clippy::too_many_lines)] // one linear decision path; splitting hides the order of checks
async fn tool(State(g): State<Arc<Gateway>>, a: AgentCtx, UrlPath(name): UrlPath<String>, Json(b): Json<ToolBody>) -> Response {
    let deny = |outcome: &'static str, code: StatusCode, reason: String, args: Value| {
        let g = g.clone();
        let (id, name) = (a.id.clone(), name.clone());
        let layer = match outcome {
            "deny:l2" => "l2",
            "deny:approval" => "approval",
            _ => "l1",
        };
        g.store.metrics().tool_call(sensitivity_of(&a.template, &name), "denied", layer);
        async move {
            let _ = g.store.record_tool_call(&id, &name, &args, outcome, None).await;
            let _ = g.store.audit("gateway", Some(&id), "tool.deny", json!({ "tool": name, "layer": outcome, "reason": reason })).await;
            (code, Json(json!({ "result": "denied", "reason": reason }))).into_response()
        }
    };
    // L1: the tool is in the template, has a backend, and the arguments are a bounded object.
    let grant = ToolName::new(name.clone()).ok().and_then(|t| a.template.tools.iter().find(|x| x.name == t).cloned());
    let Some(grant) = grant else {
        return deny("deny:l1", StatusCode::FORBIDDEN, "tool is not in this agent's template".into(), b.arguments).await;
    };
    let Some(backend) = g.cfg.tools.get(&grant.name).cloned() else {
        return deny("deny:l1", StatusCode::FORBIDDEN, "tool has no backend configured".into(), b.arguments).await;
    };
    if !b.arguments.is_object() || b.arguments.to_string().len() > MAX_ARGS {
        return deny("deny:l1", StatusCode::BAD_REQUEST, "arguments must be an object of at most 64 KB".into(), b.arguments).await;
    }

    if let Some(approval) = b.approval_id {
        return match g.store.consume_tool_approval(approval, &a.id, &name, &b.arguments).await {
            Ok(true) => {
                let _ = g.store.audit("gateway", Some(&a.id), "tool.approved_use", json!({ "tool": name, "approval": approval })).await;
                execute(&g, &a, &name, &backend, b.arguments, Some(approval)).await
            }
            Ok(false) => {
                deny(
                    "deny:approval",
                    StatusCode::FORBIDDEN,
                    "approval is not approved, already used, or for other arguments".into(),
                    b.arguments,
                )
                .await
            }
            Err(e) => store_err(&e),
        };
    }

    // The ladder for shell commands: deterministic exact-safe, then the fast
    // classifier, then the heavy judge. A command can only be cleared at the
    // first two steps when it is exact-safe or the classifier is very sure and
    // the command is not on a sensitive path; everything else reaches the judge
    // below, and a critical tool still parks for a person.
    let level = grant.sensitivity;
    if name == "shell" {
        let command = b.arguments.get("command").and_then(Value::as_str).unwrap_or_default();
        let exact = agents_core::safe_cmd::definitely_safe(command);
        let sensitive = crate::classifier::is_sensitive(command);
        let classified = match &g.classifier {
            Some(c) if !exact => Some(c.classify(command).await),
            _ => None,
        };
        let ladder = agents_core::guard::decide(true, exact, !sensitive, classified.as_ref());
        let stage = match &ladder {
            agents_core::guard::LadderOutcome::Run => "exact" ,
            _ => "judge",
        };
        let _ = g.store.audit(
            "guard",
            Some(&a.id),
            "tool.ladder",
            json!({
                "tool": name,
                "exact_safe": exact,
                "sensitive": sensitive,
                "stage": stage,
                "outcome": match &ladder {
                    agents_core::guard::LadderOutcome::Run => "run",
                    agents_core::guard::LadderOutcome::AskHeavy => "judge",
                    agents_core::guard::LadderOutcome::Deny { .. } => "deny",
                },
            }),
        )
        .await;
        match ladder {
            agents_core::guard::LadderOutcome::Deny { reason } => return deny("deny:l1", StatusCode::FORBIDDEN, reason, b.arguments).await,
            // Clear: the classifier (or the exact list) decided. Critical still parks below.
            agents_core::guard::LadderOutcome::Run => {
                if level.needs_human() {
                    let id = match g.store.insert_approval(&a.id, "tool", Some(&name), &b.arguments, level.as_str(), "critical: cleared by the fast path, still needs a person").await {
                        Ok(id) => id,
                        Err(e) => return store_err(&e),
                    };
                    let _ = g.store.record_tool_call(&a.id, &name, &b.arguments, "park", Some(id)).await;
                    let _ = g.store.audit("gateway", Some(&a.id), "tool.park", json!({ "tool": name, "approval": id, "reason": "critical" })).await;
                    g.store.metrics().tool_call(level.as_str(), "parked", "approval");
                    return (StatusCode::ACCEPTED, Json(json!({ "result": "parked", "approval_id": id, "reason": "critical: needs a person" }))).into_response();
                }
                return execute(&g, &a, &name, &backend, b.arguments, None).await;
            }
            agents_core::guard::LadderOutcome::AskHeavy => {}
        }
    }
    let l2 = if level.needs_semantic_check() {
        let recent = match g.store.recent_tool_calls(&a.id, GUARD_WINDOW).await {
            Ok(r) => r.into_iter().map(|c| serde_json::to_value(c).unwrap_or_default()).collect::<Vec<_>>(),
            Err(e) => return store_err(&e),
        };
        let r = g.guard.judge_tool(&a.template, &a.task, &name, &b.arguments, &recent).await;
        let _ = g
            .store
            .audit(
                "guard",
                Some(&a.id),
                "tool.l2",
                match &r {
                    Ok(x) => json!({ "tool": name, "verdict": x.verdict, "reason": x.reason }),
                    Err(e) => json!({ "tool": name, "failure": e.to_string() }),
                },
            )
            .await;
        Some(r)
    } else {
        None
    };
    match combine(true, level, l2) {
        Outcome::Deny { reason } => deny("deny:l2", StatusCode::FORBIDDEN, reason, b.arguments).await,
        Outcome::Park { reason } => {
            let id = match g.store.insert_approval(&a.id, "tool", Some(&name), &b.arguments, level.as_str(), &reason).await {
                Ok(id) => id,
                Err(e) => return store_err(&e),
            };
            let _ = g.store.record_tool_call(&a.id, &name, &b.arguments, "park", Some(id)).await;
            let _ = g.store.audit("gateway", Some(&a.id), "tool.park", json!({ "tool": name, "approval": id, "reason": reason })).await;
            g.store.metrics().tool_call(level.as_str(), "parked", if level.needs_human() { "approval" } else { "l2" });
            (StatusCode::ACCEPTED, Json(json!({ "result": "parked", "approval_id": id, "reason": reason }))).into_response()
        }
        Outcome::Allow => execute(&g, &a, &name, &backend, b.arguments, None).await,
    }
}

async fn execute(g: &Arc<Gateway>, a: &AgentCtx, name: &str, backend: &ToolBackend, args: Value, approval: Option<i64>) -> Response {
    let out: Result<Value, String> = match backend {
        ToolBackend::Echo => Ok(args.clone()),
        ToolBackend::SkillUsage { file } => skill_usage(file, &args),
        ToolBackend::Observer { url, timeout_secs, .. } => {
            let mut rq = g
                .http
                .post(url)
                .timeout(Duration::from_secs(*timeout_secs))
                .json(&json!({ "agent_id": a.id, "template_id": a.template.id, "tool": name, "arguments": args }));
            if let Some(k) = ToolName::new(name).ok().and_then(|t| g.tool_keys.get(&t)) {
                rq = rq.bearer_auth(k);
            }
            match rq.send().await {
                Ok(r) if r.status().is_success() => read_capped(r).await.and_then(|b| serde_json::from_slice(&b).map_err(|_| "observer reply was not JSON".into())),
                Ok(r) => {
                    let status = r.status().as_u16();
                    let detail = read_capped(r).await.unwrap_or_default();
                    Err(format!("observer refused the check ({status}): {}", String::from_utf8_lossy(&detail).chars().take(300).collect::<String>()))
                }
                Err(e) => Err(e.to_string()),
            }
        }
        ToolBackend::Workstation { url, timeout_secs, .. } => {
            let mut rq = g
                .http
                .post(url)
                .timeout(Duration::from_secs(*timeout_secs))
                .json(&json!({ "agent_id": a.id, "template_id": a.template.id, "tool": name, "arguments": args }));
            if let Some(k) = ToolName::new(name).ok().and_then(|t| g.tool_keys.get(&t)) {
                rq = rq.bearer_auth(k);
            }
            match rq.send().await {
                Ok(r) if r.status().is_success() => read_capped(r).await.and_then(|b| serde_json::from_slice(&b).map_err(|_| "workstation reply was not JSON".into())),
                Ok(r) => {
                    let status = r.status().as_u16();
                    let detail = read_capped(r).await.unwrap_or_default();
                    Err(format!("workstation refused the call ({status}): {}", String::from_utf8_lossy(&detail).chars().take(300).collect::<String>()))
                }
                Err(e) => Err(e.to_string()),
            }
        }
        ToolBackend::Http { url, timeout_secs, .. } => {
            let mut rq = g
                .http
                .post(url)
                .timeout(Duration::from_secs(*timeout_secs))
                .json(&json!({ "agent_id": a.id, "template_id": a.template.id, "tool": name, "arguments": args }));
            if let Some(k) = ToolName::new(name).ok().and_then(|t| g.tool_keys.get(&t)) {
                rq = rq.bearer_auth(k);
            }
            match rq.send().await {
                Ok(r) if r.status().is_success() => {
                    read_capped(r).await.and_then(|b| serde_json::from_slice(&b).map_err(|_| "backend reply was not JSON".into()))
                }
                // A refusal has to reach the model as an explanation it can act
                // on: "backend answered 400" tells it nothing and it will retry
                // the same call.
                Ok(r) => {
                    let status = r.status().as_u16();
                    let detail = read_capped(r).await.unwrap_or_default();
                    let detail: serde_json::Value = serde_json::from_slice(&detail).unwrap_or_else(|_| {
                        serde_json::Value::String(String::from_utf8_lossy(&detail).chars().take(300).collect())
                    });
                    Err(format!("tool backend refused the call ({status}): {detail}"))
                }
                Err(e) => Err(e.to_string()),
            }
        }
    };
    let outcome = if out.is_ok() { "allow" } else { "error" };
    let sensitivity = sensitivity_of(&a.template, name);
    let layer = match (out.is_ok(), approval, sensitivity) {
        (false, ..) => "backend",
        (true, Some(_), _) => "approval",
        (true, None, "high" | "critical") => "l2",
        (true, None, _) => "l1",
    };
    g.store.metrics().tool_call(sensitivity, if out.is_ok() { "allowed" } else { "error" }, layer);
    let _ = g.store.record_tool_call(&a.id, name, &args, outcome, approval).await;
    // The audit names the tool, the outcome, whether a person decided, and a
    // hash of the arguments: the chain stays verifiable without copying what
    // may be the agent's data into it.
    let args_sha = sha256_hex(&serde_json::to_vec(&args).unwrap_or_default());
    let _ = g
        .store
        .audit("gateway", Some(&a.id), "tool.call", json!({
            "tool": name,
            "ok": out.is_ok(),
            "approval": approval,
            "error": out.as_ref().err().map(|e| e.chars().take(200).collect::<String>()),
            "args_sha256": args_sha,
        }))
        .await;
    let returned = match &out {
        Ok(v) => json!({ "tool": name, "output": v }),
        Err(m) => json!({ "tool": name, "error": m }),
    };
    let _ = g.store.add_message(&a.id, "tool", "tool_result", &returned).await;
    match out {
        Ok(v) => Json(json!({ "result": "ok", "output": v })).into_response(),
        Err(m) => err(StatusCode::BAD_GATEWAY, &m),
    }
}

/// The tool's level in the agent's template, or `unknown`: a made-up tool
/// name from an agent never becomes a metric label.
fn sensitivity_of(t: &Template, name: &str) -> &'static str {
    t.tools.iter().find(|x| x.name.as_str() == name).map_or("unknown", |x| x.sensitivity.as_str())
}

async fn approval(State(g): State<Arc<Gateway>>, a: AgentCtx, UrlPath(id): UrlPath<i64>) -> Response {
    match g.store.approval_for(id, &a.id).await {
        Ok(Some(r)) => Json(json!({ "approval_id": r.id, "tool": r.tool, "decision": r.decision })).into_response(),
        Ok(None) => err(StatusCode::NOT_FOUND, "not found"),
        Err(e) => store_err(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultBody {
    result: Value,
}

async fn result(State(g): State<Arc<Gateway>>, a: AgentCtx, Json(b): Json<ResultBody>) -> Response {
    let text = b.result.to_string();
    match g.store.finish(&a.id, &b.result).await {
        Ok(true) => {
            let _ = g.store.add_message(&a.id, "assistant", "result", &b.result).await;
            let _ = g
                .store
                .audit(
                    "gateway",
                    Some(&a.id),
                    "agent.result",
                    json!({ "bytes": text.len(), "sha256": hex::encode(Sha256::digest(text.as_bytes())) }),
                )
                .await;
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => err(StatusCode::CONFLICT, "result already recorded"),
        Err(e) => store_err(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnswerBody {
    answer: Value,
}

/// An interactive agent's answer for one turn. The agent keeps running;
/// `result` shows the latest answer until the session ends.
async fn answer(State(g): State<Arc<Gateway>>, a: AgentCtx, Json(b): Json<AnswerBody>) -> Response {
    if !a.template.interactive {
        return err(StatusCode::CONFLICT, "not an interactive template; post /v1/result");
    }
    match g.store.set_answer(&a.id, &b.answer).await {
        Ok(true) => {
            let _ = g.store.add_message(&a.id, "assistant", "answer", &b.answer).await;
            Json(json!({ "ok": true })).into_response()
        }
        Ok(false) => err(StatusCode::CONFLICT, "agent is not running"),
        Err(e) => store_err(&e),
    }
}

#[derive(Deserialize)]
struct InboxQuery {
    #[serde(default)]
    after: i64,
    #[serde(default)]
    wait: u64,
}

/// Longest an inbox poll is held open.
const INBOX_MAX_WAIT: u64 = 25;

/// Messages from people for an interactive agent (`operator`, `end`) after
/// `after`, waiting up to `wait` seconds (max 25) for one to arrive. Each
/// poll counts as a heartbeat, so a session waiting for input never stalls.
async fn inbox(State(g): State<Arc<Gateway>>, a: AgentCtx, axum::extract::Query(q): axum::extract::Query<InboxQuery>) -> Response {
    if !a.template.interactive {
        return err(StatusCode::CONFLICT, "not an interactive template");
    }
    let deadline = Instant::now() + Duration::from_secs(q.wait.min(INBOX_MAX_WAIT));
    loop {
        match g.store.messages(&a.id, q.after, 50, Some(&["operator", "end"])).await {
            Ok(v) if !v.is_empty() || Instant::now() >= deadline => return Json(json!({ "messages": v })).into_response(),
            Ok(_) => tokio::time::sleep(Duration::from_millis(500)).await,
            Err(e) => return store_err(&e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> LlmConfig {
        serde_yaml_ng::from_str(
            "url: http://u\nmodels: [small]\ndefault_model: small\nmax_tokens: 1000\nset_fields: { client_id: agents }\n",
        )
        .unwrap()
    }

    #[test]
    fn llm_body_keeps_known_fields_and_forces_the_rest() {
        let (b, max) = llm_body(&cfg(), &json!({"messages": [{"role": "user", "content": "hi"}]})).unwrap();
        assert_eq!(b["model"], "small");
        assert_eq!(b["client_id"], "agents");
        assert_eq!(max, 1000);
    }

    #[test]
    fn llm_body_refuses_what_it_does_not_know() {
        assert!(llm_body(&cfg(), &json!({"messages": [], "client_id": "evil"})).is_err());
        assert!(llm_body(&cfg(), &json!({"messages": [], "model": "huge"})).is_err());
        assert!(llm_body(&cfg(), &json!({"messages": [], "max_tokens": 5000})).is_err());
        assert!(llm_body(&cfg(), &json!({"messages": [], "max_tokens": 0})).is_err());
        assert!(llm_body(&cfg(), &json!([1, 2])).is_err());
    }

    #[test]
    fn usage_is_read_under_either_naming() {
        assert_eq!(tokens_used(&json!({"usage": {"input_tokens": 3, "output_tokens": 4}})), Some(7));
        assert_eq!(tokens_used(&json!({"usage": {"prompt_tokens": 3, "completion_tokens": 5}})), Some(8));
        assert_eq!(tokens_used(&json!({"usage": {"total_tokens": 9}})), Some(9));
        assert_eq!(tokens_used(&json!({})), None);
    }
}
