//! The service contract: auth, argument validation, the output caps, and the
//! fact that a request can only tighten the limits.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use agents_workstation::{Limits, MAX_REQUEST_BODY, Settings, app};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

fn settings() -> Settings {
    Settings::new("a-token-long-enough-to-pass", Limits { max_seconds: 5, max_output_bytes: 4096 }).expect("settings")
}

async fn call(path: &str, token: Option<&str>, body: &Value) -> (StatusCode, Value) {
    let mut rq = Request::post(path).header("content-type", "application/json");
    if let Some(t) = token {
        rq = rq.header("authorization", format!("Bearer {t}"));
    }
    let res = app(settings()).oneshot(rq.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let v = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, v)
}

#[tokio::test]
async fn healthz_is_open_and_the_run_needs_the_token() {
    let res = app(settings()).oneshot(Request::get("/healthz").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    for token in [None, Some("wrong"), Some("")] {
        let (s, _) = call("/v1/run", token, &json!({ "arguments": { "command": "true" } })).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{token:?}");
    }
}

#[tokio::test]
async fn a_command_runs_and_its_output_comes_back() {
    let (s, body) = call("/v1/run", Some("a-token-long-enough-to-pass"), &json!({ "arguments": { "command": "echo hello; echo err >&2; exit 3" } })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["stdout"], "hello\n");
    assert_eq!(body["stderr"], "err\n");
    assert_eq!(body["status"], 3);
    assert_eq!(body["timed_out"], false);
    assert_eq!(body["truncated"], false);
}

#[tokio::test]
async fn a_command_that_runs_too_long_is_cut() {
    let (s, body) = call("/v1/run", Some("a-token-long-enough-to-pass"), &json!({ "arguments": { "command": "sleep 30", "timeout_secs": 1 } })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["timed_out"], true);
    assert_eq!(body["status"], Value::Null);
}

#[tokio::test]
async fn a_request_can_lower_the_time_limit_but_not_raise_it() {
    // The service ceiling is 5 s; asking for 999 must not extend it.
    let (s, body) = call("/v1/run", Some("a-token-long-enough-to-pass"), &json!({ "arguments": { "command": "sleep 30", "timeout_secs": 999 } })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["timed_out"], true);
}

#[tokio::test]
async fn output_is_capped_and_the_cut_is_reported() {
    let (s, body) = call("/v1/run", Some("a-token-long-enough-to-pass"), &json!({ "arguments": { "command": "head -c 100000 /dev/zero | tr '\\0' a" } })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["truncated"], true);
    assert!(body["stdout"].as_str().unwrap().len() <= 4096);
}

#[tokio::test]
async fn bad_arguments_are_refused_with_the_shape() {
    let t = Some("a-token-long-enough-to-pass");
    // A body that is not the envelope at all is rejected by the extractor (422);
    // a body with the envelope but a bad `command` is refused here (400).
    let (s, _) = call("/v1/run", t, &json!({})).await;
    assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    for bad in [json!({ "arguments": {} }), json!({ "arguments": { "command": "   " } }), json!({ "arguments": { "command": "true", "extra": 1 } })] {
        let (s, body) = call("/v1/run", t, &bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
        assert!(body["error"].as_str().unwrap().contains("command") || body["error"].as_str().unwrap().contains("expected"), "{body}");
    }
}

#[tokio::test]
async fn an_oversize_body_is_refused() {
    let big = "x".repeat(MAX_REQUEST_BODY + 10);
    let rq = Request::post("/v1/run")
        .header("content-type", "application/json")
        .header("authorization", "Bearer a-token-long-enough-to-pass")
        .body(Body::from(json!({ "arguments": { "command": big } }).to_string()))
        .unwrap();
    let res = app(settings()).oneshot(rq).await.unwrap();
    assert!(matches!(res.status(), StatusCode::PAYLOAD_TOO_LARGE | StatusCode::BAD_REQUEST));
}

#[tokio::test]
async fn no_stdin_is_attached_so_a_reading_command_gets_eof() {
    let (s, body) = call("/v1/run", Some("a-token-long-enough-to-pass"), &json!({ "arguments": { "command": "cat; echo done" } })).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(body["stdout"], "done\n");
}
