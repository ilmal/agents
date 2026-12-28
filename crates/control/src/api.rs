//! JSON API. Every route except `/healthz` needs a bearer token; the
//! caller's identity and scopes come from the token, never from the body.

use std::sync::Arc;

use agents_core::audit;
use agents_core::ids::TemplateId;
use agents_core::model::{Capability, CallerIdentity, CallerKind, SpawnRequest};
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::config::{CallerConfig, Config};
use crate::metrics::{exposition, track_http, HttpTracker};
use crate::orchestrator::{Orchestrator, OrchestratorError};

/// App state.
#[derive(Clone)]
pub struct AppState {
    /// Orchestrator.
    pub orch: Arc<Orchestrator>,
    /// Config (callers).
    pub cfg: Arc<Config>,
}

/// The authenticated caller.
pub struct Caller(pub CallerConfig);

impl FromRequestParts<AppState> for Caller {
    type Rejection = Response;

    #[allow(clippy::unused_async_trait_impl)] // the trait's signature is async
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        let token = parts
            .headers
            .get(axum::http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "missing bearer token"))?;
        state
            .cfg
            .caller_for_token(token)
            .cloned()
            .map(Caller)
            .ok_or_else(|| err(StatusCode::UNAUTHORIZED, "unknown token"))
    }
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({ "error": msg }))).into_response()
}

impl IntoResponse for OrchestratorError {
    fn into_response(self) -> Response {
        match &self {
            Self::NotFound => err(StatusCode::NOT_FOUND, "not found"),
            Self::Forbidden(m) => err(StatusCode::FORBIDDEN, m),
            Self::Conflict(m) => err(StatusCode::CONFLICT, m),
            Self::Store(e) => {
                tracing::error!(error = %e, "store");
                err(StatusCode::SERVICE_UNAVAILABLE, "store unavailable")
            }
        }
    }
}

/// Build the router.
pub fn router(state: AppState) -> Router {
    let tracker = HttpTracker { metrics: state.orch.store.metrics().clone(), service: "control" };
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/metrics", get(metrics))
        .route("/v1/templates", get(templates))
        .route("/v1/spawn", post(spawn))
        .route("/v1/agents", get(agents))
        .route("/v1/agents/{id}", get(agent))
        .route("/v1/agents/{id}/kill", post(kill))
        .route("/v1/agents/{id}/messages", get(messages).post(post_message))
        .route("/v1/agents/{id}/end", post(end))
        .route("/v1/approvals", get(approvals))
        .route("/v1/approvals/{id}", post(decide))
        .route("/v1/audit", get(audit_page))
        .route("/v1/audit/verify", get(audit_verify))
        .route_layer(axum::middleware::from_fn_with_state(tracker, track_http))
        .fallback(unmatched)
        .with_state(state)
}

async fn unmatched(State(s): State<AppState>, req: axum::extract::Request) -> StatusCode {
    s.orch.store.metrics().http_unmatched("control", req.method().as_str());
    StatusCode::NOT_FOUND
}

/// Whether a caller may read the metrics: `read:all`, and never an MCP caller.
#[must_use]
pub fn may_scrape(c: &CallerConfig) -> bool {
    c.kind != CallerKind::Mcp && c.scopes.contains(&agents_core::model::Scope::ReadAll)
}

/// Prometheus scrape: the in-process counters plus what the database says now.
async fn metrics(State(s): State<AppState>, Caller(c): Caller) -> Response {
    if !may_scrape(&c) {
        return OrchestratorError::Forbidden("metrics need read:all").into_response();
    }
    let m = s.orch.store.metrics();
    match s.orch.store.metrics_snapshot().await {
        Ok(snap) => m.apply_snapshot(&snap),
        Err(e) => {
            tracing::warn!(error = %e, "metrics snapshot");
            m.store_down();
        }
    }
    exposition(m.render())
}

async fn templates(State(s): State<AppState>, Caller(c): Caller) -> Response {
    let reg = s.orch.templates.load();
    let visible: Vec<_> = reg
        .values()
        .filter(|t| match &c.policy.templates {
            agents_core::policy::TemplateAllow::Any => c.kind != CallerKind::Mcp,
            agents_core::policy::TemplateAllow::Only(set) => set.contains(&t.id),
        })
        .collect();
    Json(visible).into_response()
}

/// Spawn body. No identity field: identity comes from the token.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpawnBody {
    template_id: TemplateId,
    task_payload: serde_json::Value,
    #[serde(default)]
    deadline: Option<String>,
    #[serde(default)]
    callback_url: Option<String>,
    #[serde(default)]
    requested_capabilities: Vec<Capability>,
}

async fn spawn(State(s): State<AppState>, Caller(c): Caller, body: Result<Json<SpawnBody>, axum::extract::rejection::JsonRejection>) -> Response {
    let Ok(Json(b)) = body else {
        return err(StatusCode::BAD_REQUEST, "body must be a spawn request");
    };
    let req = SpawnRequest {
        template_id: b.template_id,
        task_payload: b.task_payload,
        deadline: b.deadline,
        callback_url: b.callback_url,
        caller_identity: CallerIdentity { kind: c.kind, id: c.id.clone(), scopes: vec![] },
        requested_capabilities: b.requested_capabilities,
    };
    match s.orch.spawn(&c, req).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn agents(State(s): State<AppState>, Caller(c): Caller) -> Response {
    let filter = (!Orchestrator::sees_all(&c)).then(|| c.id.as_str().to_owned());
    match s.orch.store.agents(filter.as_deref(), 500).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => OrchestratorError::from(e).into_response(),
    }
}

async fn agent(State(s): State<AppState>, Caller(c): Caller, Path(id): Path<String>) -> Response {
    let row = match s.orch.store.agent(&id).await {
        Ok(Some(r)) if Orchestrator::sees_all(&c) || r.caller == c.id.as_str() => r,
        Ok(_) => return OrchestratorError::NotFound.into_response(),
        Err(e) => return OrchestratorError::from(e).into_response(),
    };
    let trail = s.orch.store.audit_page(-1, 1000, Some(&id)).await.unwrap_or_default();
    let result = s.orch.store.result(&id).await.unwrap_or_default();
    let interactive = s.orch.interactive(&row);
    Json(json!({ "agent": row, "audit": trail, "result": result, "interactive": interactive })).into_response()
}

#[derive(Deserialize)]
struct MessagesQuery {
    #[serde(default)]
    after: i64,
    #[serde(default)]
    limit: Option<i64>,
}

/// The transcript, oldest first; page with `after` = the last `seq` seen.
async fn messages(State(s): State<AppState>, Caller(c): Caller, Path(id): Path<String>, Query(q): Query<MessagesQuery>) -> Response {
    match s.orch.store.agent(&id).await {
        Ok(Some(r)) if Orchestrator::sees_all(&c) || r.caller == c.id.as_str() => {}
        Ok(_) => return OrchestratorError::NotFound.into_response(),
        Err(e) => return OrchestratorError::from(e).into_response(),
    }
    let limit = q.limit.unwrap_or(200).clamp(1, 500);
    match s.orch.store.messages(&id, q.after, limit, None).await {
        Ok(v) => {
            let next = (i64::try_from(v.len()).unwrap_or(0) == limit).then(|| v.last().map(|m| m.seq)).flatten();
            Json(json!({ "messages": v, "next": next })).into_response()
        }
        Err(e) => OrchestratorError::from(e).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MessageBody {
    content: String,
}

async fn post_message(State(s): State<AppState>, Caller(c): Caller, Path(id): Path<String>, Json(b): Json<MessageBody>) -> Response {
    match s.orch.post_message(&c, &id, &b.content).await {
        Ok(seq) => (StatusCode::ACCEPTED, Json(json!({ "seq": seq }))).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn end(State(s): State<AppState>, Caller(c): Caller, Path(id): Path<String>) -> Response {
    match s.orch.request_end(&c, &id).await {
        Ok(seq) => (StatusCode::ACCEPTED, Json(json!({ "seq": seq }))).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn kill(State(s): State<AppState>, Caller(c): Caller, Path(id): Path<String>) -> Response {
    match s.orch.kill(&c, &id).await {
        Ok(()) => Json(json!({ "killed": id })).into_response(),
        Err(e) => e.into_response(),
    }
}

async fn approvals(State(s): State<AppState>, Caller(c): Caller) -> Response {
    if !(Orchestrator::sees_all(&c)
        || c.scopes
            .iter()
            .any(|x| matches!(x, agents_core::model::Scope::ApproveUpTo(_))))
    {
        return OrchestratorError::Forbidden("needs an approve scope or read:all").into_response();
    }
    match s.orch.store.open_approvals().await {
        Ok(v) => Json(v).into_response(),
        Err(e) => OrchestratorError::from(e).into_response(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DecideBody {
    approve: bool,
}

async fn decide(State(s): State<AppState>, Caller(c): Caller, Path(id): Path<i64>, Json(b): Json<DecideBody>) -> Response {
    match s.orch.decide(&c, id, b.approve).await {
        Ok(r) => Json(json!({ "approval": id, "result": r })).into_response(),
        Err(e) => e.into_response(),
    }
}

#[derive(Deserialize)]
struct AuditQuery {
    #[serde(default = "minus_one")]
    after: i64,
    /// Newest-first tail: return rows with `seq` below this (or the newest
    /// page when absent), oldest first. Used by the dashboard, which cannot
    /// start from seq 0 once the log is longer than one page.
    #[serde(default)]
    before: Option<i64>,
    #[serde(default = "page")]
    limit: i64,
}
fn minus_one() -> i64 {
    -1
}
fn page() -> i64 {
    200
}

async fn audit_page(State(s): State<AppState>, Caller(c): Caller, Query(q): Query<AuditQuery>) -> Response {
    if !Orchestrator::sees_all(&c) {
        return OrchestratorError::Forbidden("audit log is for operators").into_response();
    }
    let limit = q.limit.clamp(1, 1000);
    let result = if q.before.is_some() || q.after < 0 {
        s.orch.store.audit_tail(q.before, limit).await
    } else {
        s.orch.store.audit_page(q.after, limit, None).await
    };
    match result {
        Ok(v) => Json(v).into_response(),
        Err(e) => OrchestratorError::from(e).into_response(),
    }
}

async fn audit_verify(State(s): State<AppState>, Caller(c): Caller) -> Response {
    if !Orchestrator::sees_all(&c) {
        return OrchestratorError::Forbidden("audit log is for operators").into_response();
    }
    match s.orch.store.audit_all().await {
        Ok(v) => {
            let head = v.last().map(|e| e.hash.clone());
            let verdict = audit::verify(&v);
            s.orch.store.metrics().audit_verified(verdict.is_ok(), v.len());
            match verdict {
                Ok(()) => Json(json!({ "ok": true, "entries": v.len(), "head": head })).into_response(),
                Err(e) => Json(json!({ "ok": false, "error": e.to_string() })).into_response(),
            }
        }
        Err(e) => OrchestratorError::from(e).into_response(),
    }
}
