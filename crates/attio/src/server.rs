//! The HTTP surface: three POSTs behind a bearer token, one open health check.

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

use crate::attio::Client;
use crate::error::AttioError;

/// Longest request body accepted on any route: arguments here are tiny.
pub const MAX_REQUEST_BODY: usize = 8 * 1024;
/// Calls allowed to run at once, process-wide.
const MAX_IN_FLIGHT: usize = 4;

/// What the service needs to start. The token is the sha256 of the bearer key
/// the gateway must present; the client is absent until an Attio API key is
/// mounted, and then every call answers "not configured" rather than guessing.
pub struct Settings {
    /// `sha256(token)`, compared in constant time.
    token_sha256: [u8; 32],
    /// The Attio client holding the API key, once one is configured.
    client: Option<Client>,
}

impl Settings {
    /// Build from the gateway token and an optional Attio API key.
    ///
    /// # Errors
    /// When the token is too short, the key is present but too short, or the
    /// client cannot be built.
    pub fn new(token: &str, attio_key: Option<&str>) -> Result<Self, String> {
        let token = token.trim();
        if token.len() < 16 {
            return Err("the attio token is shorter than 16 bytes".into());
        }
        let client = match attio_key.map(str::trim).filter(|k| !k.is_empty()) {
            Some(key) => {
                if key.len() < 16 {
                    return Err("the attio api key is shorter than 16 bytes".into());
                }
                Some(Client::new(key).map_err(|e| e.to_string())?)
            }
            None => None,
        };
        let token_sha256: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        Ok(Self { token_sha256, client })
    }

    fn authorised(&self, headers: &HeaderMap) -> bool {
        let presented = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
        let Some(presented) = presented else { return false };
        let digest: [u8; 32] = Sha256::digest(presented.as_bytes()).into();
        self.token_sha256.ct_eq(&digest).into()
    }
}

/// Fail-closed answer when no Attio API key is mounted.
fn not_configured() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({ "error": "attio is not configured: no API key is mounted in the attio service", "kind": "unconfigured" })),
    )
        .into_response()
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
        .route("/v1/meetings", post(meetings))
        .route("/v1/transcript", post(transcript))
        .route("/v1/notes", post(notes))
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
    #[allow(dead_code)]
    agent_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    template_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    tool: Option<String>,
    arguments: Value,
    #[serde(flatten)]
    #[allow(dead_code)]
    extra: serde_json::Map<String, Value>,
}

/// Ids and object slugs the agent may send: short, and nothing that could
/// change the URL's structure (no `/`, no query or fragment syntax, no
/// percent escapes).
fn valid_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 80 && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn bad_request(message: &str) -> Response {
    // A refusal the caller cannot see is a dead end for whoever debugs it.
    tracing::info!(message, "request refused");
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message, "kind": "invalid_arguments" }))).into_response()
}

fn upstream(e: &AttioError) -> Response {
    let (status, body) = e.response();
    (status, Json(json!({ "error": body, "kind": "upstream" }))).into_response()
}

async fn guard(State(app): State<Arc<App>>, headers: HeaderMap) -> Result<(), Response> {
    if !app.settings.authorised(&headers) {
        return Err((StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response());
    }
    let Ok(Ok(_permit)) = tokio::time::timeout(std::time::Duration::from_secs(30), app.in_flight.acquire()).await else {
        return Err((StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "busy", "kind": "busy" }))).into_response());
    };
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MeetingsArgs {
    /// How far back to look, in days.
    days: u32,
    /// Most meetings returned, 1-50.
    #[serde(default = "default_meeting_limit")]
    limit: u32,
}

fn default_meeting_limit() -> u32 {
    20
}

async fn meetings(State(app): State<Arc<App>>, headers: HeaderMap, Json(body): Json<Envelope>) -> Response {
    if let Err(r) = guard(State(app.clone()), headers).await {
        return r;
    }
    let Ok(args) = serde_json::from_value::<MeetingsArgs>(body.arguments) else {
        return bad_request("expected {\"days\": 1-31, \"limit\": 1-50}");
    };
    if !(1..=31).contains(&args.days) {
        return bad_request("days must be 1-31");
    }
    let Some(client) = &app.settings.client else { return not_configured() };
    tracing::info!(days = args.days, limit = args.limit, "meetings");
    match client.meetings(args.days, args.limit).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => upstream(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TranscriptArgs {
    /// The meeting whose call recordings to read.
    meeting_id: String,
    /// Most characters of transcript kept per recording.
    #[serde(default = "default_max_chars")]
    max_chars: u32,
}

fn default_max_chars() -> u32 {
    30_000
}

async fn transcript(State(app): State<Arc<App>>, headers: HeaderMap, Json(body): Json<Envelope>) -> Response {
    if let Err(r) = guard(State(app.clone()), headers).await {
        return r;
    }
    let Ok(args) = serde_json::from_value::<TranscriptArgs>(body.arguments) else {
        return bad_request("expected {\"meeting_id\": \"...\", \"max_chars\": up to 60000}");
    };
    if !valid_id(&args.meeting_id) {
        return bad_request("meeting_id must be 1-80 chars of [a-zA-Z0-9._-]");
    }
    let max_chars = usize::try_from(args.max_chars.clamp(200, 60_000)).unwrap_or(30_000);
    let Some(client) = &app.settings.client else { return not_configured() };
    tracing::info!(meeting_id = %args.meeting_id, max_chars, "transcript");
    match client.transcript(&args.meeting_id, max_chars).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => upstream(&e),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotesArgs {
    /// The object the noted record belongs to (e.g. `meetings`, `people`).
    parent_object: String,
    /// The record the notes are on.
    parent_record_id: String,
    /// Most notes returned, 1-20.
    #[serde(default = "default_notes_limit")]
    limit: u32,
}

fn default_notes_limit() -> u32 {
    10
}

async fn notes(State(app): State<Arc<App>>, headers: HeaderMap, Json(body): Json<Envelope>) -> Response {
    if let Err(r) = guard(State(app.clone()), headers).await {
        return r;
    }
    let Ok(args) = serde_json::from_value::<NotesArgs>(body.arguments) else {
        return bad_request("expected {\"parent_object\": \"...\", \"parent_record_id\": \"...\", \"limit\": 1-20}");
    };
    if !valid_id(&args.parent_object) || !valid_id(&args.parent_record_id) {
        return bad_request("parent_object and parent_record_id must be 1-80 chars of [a-zA-Z0-9._-]");
    }
    if args.limit == 0 || args.limit > 20 {
        return bad_request("limit must be 1-20");
    }
    let Some(client) = &app.settings.client else { return not_configured() };
    tracing::info!(parent_object = %args.parent_object, parent_record_id = %args.parent_record_id, "notes");
    match client.notes(&args.parent_object, &args.parent_record_id, args.limit).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => upstream(&e),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]
mod tests {
    use super::*;
    use axum::body::Body;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn app_for(token: &str) -> Router {
        let key = "sk_test_0123456789abcdef0123456789abcdef";
        app(Settings::new(token, Some(key)).unwrap()).with_state(())
    }

    async fn call(app: Router, path: &str, token: &str, body: &str) -> (StatusCode, Value) {
        let rq = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("Authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        let resp = app.oneshot(rq).await.unwrap();
        let status = resp.status();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, v)
    }

    #[tokio::test]
    async fn wrong_token_is_unauthorized() {
        let app = app_for("gateway-token-0123456789abcdef");
        let (status, _) = call(app, "/v1/meetings", "wrong-token-0123456789abcdef", r#"{"arguments":{"days":7}}"#).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn argument_injection_via_ids_is_refused() {
        let app = app_for("gateway-token-0123456789abcdef");
        for bad in ["../../other", "a?x=1", "a&b", "a%2Fb", "", "a b"] {
            let (status, v) = call(
                app.clone(),
                "/v1/transcript",
                "gateway-token-0123456789abcdef",
                &format!(r#"{{"arguments":{{"meeting_id":"{bad}"}}}}"#),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "id {bad:?} passed: {v}");
        }
    }

    #[tokio::test]
    async fn out_of_range_args_are_refused() {
        let app = app_for("gateway-token-0123456789abcdef");
        let (status, _) = call(app.clone(), "/v1/meetings", "gateway-token-0123456789abcdef", r#"{"arguments":{"days":400}}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = call(app, "/v1/meetings", "gateway-token-0123456789abcdef", r#"{"arguments":{"days":7,"extra":1}}"#).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn settings_reject_short_secrets() {
        assert!(Settings::new("short", Some("sk_test_0123456789abcdef0123456789abcdef")).is_err());
        assert!(Settings::new("gateway-token-0123456789abcdef", Some("short")).is_err());
        // No key is a valid state: the service starts and every call answers unconfigured.
        assert!(Settings::new("gateway-token-0123456789abcdef", None).is_ok());
    }
}
