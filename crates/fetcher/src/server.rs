//! The HTTP surface: two POSTs behind a bearer token, one open health check.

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

use crate::error::FetchError;
use crate::fetch::{Fetcher, MAX_DURATION};
use crate::net::Policy;
use crate::search::Search;

/// Longest request body accepted on any route.
pub const MAX_REQUEST_BODY: usize = 8 * 1024;
/// Fetches and searches allowed to run at once, process-wide.
const MAX_IN_FLIGHT: usize = 8;

const MAX_QUERY_CHARS: usize = 400;

/// What the service needs to start. The token is the sha256 of the bearer key.
pub struct Settings {
    /// `sha256(token)`, compared in constant time.
    token_sha256: [u8; 32],
    /// `SearXNG` base URL, if search is wired.
    search: Option<Search>,
}

impl Settings {
    /// Build from the raw token and an optional `SearXNG` base URL.
    pub fn new(token: &str, search_url: Option<String>) -> Result<Self, String> {
        let token = token.trim();
        if token.len() < 16 {
            return Err("the fetcher token is shorter than 16 bytes".into());
        }
        let token_sha256: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let search = Search::new(search_url).map_err(|e| e.to_string())?;
        Ok(Self { token_sha256, search })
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
    fetcher: Fetcher,
    in_flight: Semaphore,
}

/// Build the router.
pub fn app(settings: Settings) -> Router {
    let app = App { settings, fetcher: Fetcher::new(Policy::default()), in_flight: Semaphore::new(MAX_IN_FLIGHT) };
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/fetch", post(fetch))
        .route("/v1/search", post(search))
        .layer(axum::extract::DefaultBodyLimit::max(MAX_REQUEST_BODY))
        .with_state(Arc::new(app))
}

async fn healthz() -> &'static str {
    "ok"
}

/// At most `n` characters, for a log or an error message.
fn clip(v: &serde_json::Value) -> String {
    v.to_string().chars().take(200).collect()
}

fn err(e: &FetchError) -> Response {
    (e.status(), Json(json!({ "error": e.to_string(), "kind": e.kind() }))).into_response()
}

fn bad_request(kind: &'static str, message: &str) -> Response {
    // A refusal the caller cannot see is a dead end for whoever debugs it.
    tracing::info!(kind, message, "request refused");
    (StatusCode::BAD_REQUEST, Json(json!({ "error": message, "kind": kind }))).into_response()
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FetchArgs {
    url: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SearchArgs {
    query: String,
    #[serde(default = "default_limit")]
    limit: u32,
}

fn default_limit() -> u32 {
    5
}

async fn fetch(State(app): State<Arc<App>>, headers: HeaderMap, Json(body): Json<Envelope>) -> Response {
    if !app.settings.authorised(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response();
    }
    let Ok(args) = serde_json::from_value::<FetchArgs>(body.arguments.clone()) else {
        return bad_request("invalid_arguments", &format!("expected {{\"url\": ...}}; got {}", clip(&body.arguments)));
    };
    let Ok(Ok(_permit)) = tokio::time::timeout(MAX_DURATION, app.in_flight.acquire()).await else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "busy", "kind": "busy" }))).into_response();
    };
    tracing::info!(url = %args.url, "fetch");
    match app.fetcher.fetch(&args.url).await {
        Ok(f) => Json(json!({
            "final_url": f.final_url,
            "status": f.status,
            "content_type": f.content_type,
            "truncated": f.truncated,
            "text": f.text,
        }))
        .into_response(),
        Err(e) => {
            tracing::info!(kind = e.kind(), "fetch refused or failed");
            err(&e)
        }
    }
}

async fn search(State(app): State<Arc<App>>, headers: HeaderMap, Json(body): Json<Envelope>) -> Response {
    if !app.settings.authorised(&headers) {
        return (StatusCode::UNAUTHORIZED, Json(json!({ "error": "unauthorized" }))).into_response();
    }
    let args: SearchArgs = match serde_json::from_value(body.arguments) {
        Ok(a) => a,
        Err(e) => return bad_request("invalid_arguments", &format!("expected {{\"query\": ..., \"limit\": 1-10}}; {e}")),
    };
    let query = args.query.trim();
    if query.is_empty() || query.chars().count() > MAX_QUERY_CHARS {
        return bad_request("invalid_arguments", "the query is empty or too long");
    }
    let Some(search) = &app.settings.search else {
        return err(&FetchError::SearchUnavailable);
    };
    let limit = usize::try_from(args.limit.clamp(1, 10)).unwrap_or(1);
    let Ok(Ok(_permit)) = tokio::time::timeout(MAX_DURATION, app.in_flight.acquire()).await else {
        return (StatusCode::SERVICE_UNAVAILABLE, Json(json!({ "error": "busy", "kind": "busy" }))).into_response();
    };
    tracing::info!(query, limit, "search");
    match search.search(query, limit).await {
        Ok(results) => {
            tracing::info!(hits = results.len(), "search done");
            Json(json!({ "results": results })).into_response()
        }
        Err(e) => {
            tracing::info!(kind = e.kind(), "search failed");
            err(&e)
        }
    }
}
