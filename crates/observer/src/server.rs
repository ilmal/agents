//! The HTTP surface: one POST behind a bearer token, one open health check.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;

use crate::Settings;
use crate::checks;

/// Longest request body accepted.
pub const MAX_REQUEST_BODY: usize = 2 * 1024;

struct App {
    settings: Settings,
    kube: kube::Client,
    http: reqwest::Client,
    /// Serialises checks: the service is small and each check may be slow.
    gate: tokio::sync::Semaphore,
}

/// Build the router.
pub fn app(settings: Settings, kube: kube::Client) -> Router {
    let http = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap_or_default();
    let app = App { settings, kube, http, gate: tokio::sync::Semaphore::new(4) };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/check", post(check))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY))
        .with_state(Arc::new(app))
}

async fn healthz() -> &'static str {
    "ok"
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    #[serde(default)]
    #[allow(dead_code)]
    agent_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    template_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    tool: Option<String>,
    arguments: serde_json::Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckArgs {
    check: String,
}

async fn check(State(app): State<Arc<App>>, headers: HeaderMap, Json(body): Json<Envelope>) -> Response {
    let presented = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    if !app.settings.authorised(presented) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response();
    }
    let Ok(args) = serde_json::from_value::<CheckArgs>(body.arguments.clone()) else {
        return bad("expected {\"check\": \"<name>\"}; a check name, never a URL or a command");
    };
    let Some(cfg) = app.settings.checks.get(&args.check) else {
        let known: Vec<&str> = app.settings.checks.keys().map(String::as_str).collect();
        return bad(&format!("no check named {:?}; known: {}", args.check, known.join(", ")));
    };
    let Ok(_permit) = app.gate.try_acquire() else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "busy", "kind": "busy" }))).into_response();
    };
    tracing::info!(check = %args.check, agent = body.agent_id.as_deref().unwrap_or("-"), "check");
    match checks::run(cfg, &app.kube, &app.http).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => {
            tracing::warn!(check = %args.check, error = %e, "check failed");
            (StatusCode::BAD_GATEWAY, Json(json!({ "error": e, "kind": "check_failed" }))).into_response()
        }
    }
}

fn bad(message: &str) -> Response {
    tracing::info!(message, "request refused");
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message, "kind": "invalid_arguments" }))).into_response()
}
