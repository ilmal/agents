//! The observer's contract: auth, and that only configured check names are
//! reachable (never a URL or a command from the caller).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use std::collections::BTreeMap;

use agents_observer::{CheckConfig, Settings, app};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

fn settings() -> Settings {
    let mut checks = BTreeMap::new();
    checks.insert("health".to_owned(), CheckConfig::HttpProbe { url: "http://127.0.0.1:9/".into(), expect: 200, timeout_secs: 1 });
    Settings::new("an-observer-token-long-enough", checks).expect("settings")
}

async fn call(token: Option<&str>, body: &Value) -> (StatusCode, Value) {
    let mut rq = Request::post("/v1/check").header("content-type", "application/json");
    if let Some(t) = token {
        rq = rq.header("authorization", format!("Bearer {t}"));
    }
    // A client that cannot reach a cluster is fine: the config checks run first.
    let kube = kube::Client::try_from(kube::Config::new("http://127.0.0.1:9".parse().unwrap())).unwrap();
    let res = app(settings(), kube).oneshot(rq.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[tokio::test]
async fn healthz_is_open_but_check_needs_the_token() {
    let kube = kube::Client::try_from(kube::Config::new("http://127.0.0.1:9".parse().unwrap())).unwrap();
    let res = app(settings(), kube).oneshot(Request::get("/healthz").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    for t in [None, Some("wrong")] {
        assert_eq!(call(t, &json!({ "arguments": { "check": "health" } })).await.0, StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn an_unknown_check_name_is_refused_and_lists_what_exists() {
    let (s, body) = call(Some("an-observer-token-long-enough"), &json!({ "arguments": { "check": "definitely-not-a-check" } })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let msg = body["error"].as_str().unwrap();
    assert!(msg.contains("health"), "{msg}");
}

#[tokio::test]
async fn a_url_or_command_in_place_of_a_check_name_is_refused() {
    for bad in [json!({ "arguments": { "check": "http://evil.example" } }), json!({ "arguments": { "check": "ls -la" } }), json!({ "arguments": {} })] {
        let (s, _) = call(Some("an-observer-token-long-enough"), &bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn a_configured_http_probe_runs_even_when_the_target_is_down() {
    // The probe target is unreachable; the check still returns data, not an error.
    let (s, body) = call(Some("an-observer-token-long-enough"), &json!({ "arguments": { "check": "health" } })).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["ok"], false);
}
