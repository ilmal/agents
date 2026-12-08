//! The HTTP surface: one POST behind a bearer token, one open health check.

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

use crate::run::{Limits, run};

/// Longest request body accepted.
pub const MAX_REQUEST_BODY: usize = 16 * 1024;
/// Commands allowed to run at once, process-wide.
const MAX_IN_FLIGHT: usize = 2;
const MAX_COMMAND_CHARS: usize = 8192;

/// What the service needs to start.
pub struct Settings {
    /// `sha256(token)`, compared in constant time.
    token_sha256: [u8; 32],
    /// Ceilings a request may tighten but never raise.
    limits: Limits,
}

impl Settings {
    /// Build from the raw bearer token and the service-wide ceilings.
    pub fn new(token: &str, limits: Limits) -> Result<Self, String> {
        let token = token.trim();
        if token.len() < 16 {
            return Err("the workstation token is shorter than 16 bytes".into());
        }
        let token_sha256: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        Ok(Self { token_sha256, limits })
    }

    fn authorised(&self, headers: &HeaderMap) -> bool {
        let presented = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        let Some(presented) = presented else { return false };
        let digest: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        self.token_sha256.ct_eq(&digest).into()
    }
}

struct App {
    settings: Settings,
    in_flight: Semaphore,
}

/// Build the router.
pub fn app(settings: Settings) -> Router {
    let app = App { settings, in_flight: Semaphore::new(MAX_IN_FLIGHT) };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/run", post(run_command))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY))
        .with_state(Arc::new(app))
}

async fn healthz() -> &'static str {
    "ok"
}

/// The tool call as the gateway frames it; only `arguments` is read.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    #[serde(default)]
    agent_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    template_id: Option<String>,
    #[serde(default)]
    tool: Option<String>,
    arguments: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunArgs {
    command: String,
    /// The caller may ask for less time or less output, never more.
    #[serde(default)]
    timeout_secs: Option<u64>,
}

fn bad_request(message: &str) -> Response {
    tracing::info!(message, "request refused");
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message, "kind": "invalid_arguments" }))).into_response()
}

async fn run_command(State(app): State<Arc<App>>, headers: HeaderMap, Json(body): Json<Envelope>) -> Response {
    if !app.settings.authorised(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response();
    }
    let command = body.arguments.get("command").and_then(Value::as_str).unwrap_or_default();
    if command.trim().is_empty() || command.chars().count() > MAX_COMMAND_CHARS {
        return bad_request("expected {\"command\": \"...\"} of at most 8192 characters");
    }
    let Ok(args) = serde_json::from_value::<RunArgs>(body.arguments.clone()) else {
        return bad_request("expected only {\"command\": ..., \"timeout_secs\": ...}");
    };
    let limits = Limits {
        max_seconds: args.timeout_secs.map_or(app.settings.limits.max_seconds, |s| s.min(app.settings.limits.max_seconds)),
        max_output_bytes: app.settings.limits.max_output_bytes,
    };
    let Ok(_permit) = app.in_flight.try_acquire() else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "busy", "kind": "busy" }))).into_response();
    };
    tracing::info!(
        agent = body.agent_id.as_deref().unwrap_or("-"),
        tool = body.tool.as_deref().unwrap_or("shell"),
        seconds = limits.max_seconds,
        command,
        "run"
    );
    match Box::pin(run(&args.command, limits)).await {
        Ok(out) => {
            tracing::info!(
                status = out.status,
                stdout_bytes = out.stdout.len(),
                stderr_bytes = out.stderr.len(),
                truncated = out.truncated,
                timed_out = out.timed_out,
                "done"
            );
            Json(out.to_json()).into_response()
        }
        Err(e) => {
            tracing::warn!(error = %e, "could not start the command");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string(), "kind": "start_failed" }))).into_response()
        }
    }
}
