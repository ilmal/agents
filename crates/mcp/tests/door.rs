//! The door end to end, in process: the real router in front of a stub
//! control plane that records everything it is asked.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing, missing_docs)]

use std::convert::Infallible;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use agents_core::net::Networks;
use agents_mcp::{app, Settings, MAX_BODY_BYTES};
use axum::body::{Body, Bytes};
use axum::extract::connect_info::MockConnectInfo;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use http_body::{Frame, SizeHint};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const GOOD_TOKEN: &str = "good-token-123";
/// Inside the allowed network.
const INSIDE: &str = "198.51.100.7";
/// Outside it.
const OUTSIDE: &str = "203.0.113.9";
/// A trusted reverse proxy.
const PROXY: &str = "192.0.2.1";

#[derive(Debug, Clone)]
struct Seen {
    method: String,
    uri: String,
    authorization: Option<Vec<u8>>,
    header_names: Vec<String>,
    body: Vec<u8>,
}

#[derive(Default)]
struct Stub {
    seen: Mutex<Vec<Seen>>,
}

fn json_reply(status: u16, body: &Value) -> Response {
    (StatusCode::from_u16(status).unwrap(), [("content-type", "application/json")], body.to_string()).into_response()
}

async fn stub(State(s): State<Arc<Stub>>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let body = body.collect().await.unwrap().to_bytes().to_vec();
    let authorization = parts.headers.get("authorization").map(|v| v.as_bytes().to_vec());
    s.seen.lock().unwrap().push(Seen {
        method: parts.method.to_string(),
        uri: parts.uri.to_string(),
        authorization: authorization.clone(),
        header_names: parts.headers.keys().map(|k| k.as_str().to_owned()).collect(),
        body: body.clone(),
    });
    if authorization.as_deref() != Some(format!("Bearer {GOOD_TOKEN}").as_bytes()) {
        return json_reply(401, &json!({ "error": "unknown token" }));
    }
    let path = parts.uri.path().to_owned();
    match (parts.method.as_str(), path.as_str()) {
        ("GET", "/v1/templates") => json_reply(200, &json!([{ "id": "demo-echo", "tier": "low" }])),
        ("POST", "/v1/spawn") => {
            let b: Value = serde_json::from_slice(&body).unwrap();
            match b["template_id"].as_str().unwrap() {
                "denied-tpl" => json_reply(200, &json!({ "result": "denied", "reason": "L1: tier-within-scope", "checks": null })),
                "parked-tpl" => {
                    json_reply(200, &json!({ "result": "parked", "agent_id": "a-0000beef", "approval_id": 3, "reason": "critical tier" }))
                }
                "boom-tpl" => (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response(),
                "huge-tpl" => (StatusCode::OK, "x".repeat(2 * 1024 * 1024)).into_response(),
                _ => json_reply(200, &json!({ "result": "spawned", "agent_id": "a-0000abcd" })),
            }
        }
        ("GET", "/v1/agents") => json_reply(200, &json!([{ "id": "a-0000abcd", "status": "running", "caller": "mcp:test" }])),
        ("GET", "/v1/agents/a-404") => json_reply(404, &json!({ "error": "not found" })),
        ("GET", p) if p.starts_with("/v1/agents/") => json_reply(
            200,
            &json!({
                "agent": { "id": "a-0000abcd", "status": "done", "finished_at": "2026-12-06T10:00:00Z", "request": { "task_payload": { "goal": "g" } } },
                "audit": [{ "event": "spawn.l2" }],
                "result": { "answer": 42 },
                "interactive": false
            }),
        ),
        ("POST", p) if p.ends_with("/kill") => json_reply(200, &json!({ "killed": p.trim_start_matches("/v1/agents/").trim_end_matches("/kill") })),
        _ => json_reply(599, &json!({ "error": "the stub has no such route" })),
    }
}

struct Door {
    app: Router,
    stub: Arc<Stub>,
}

async fn start_stub() -> (String, Arc<Stub>) {
    let state = Arc::new(Stub::default());
    let router = Router::new().fallback(stub).with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    (format!("http://{addr}"), state)
}

async fn door_for(networks: Networks, origins: &[&str]) -> Door {
    let (control_url, stub) = start_stub().await;
    let settings = Settings { control_url, networks, allowed_origins: origins.iter().map(|s| (*s).to_owned()).collect() };
    Door { app: app(settings).unwrap(), stub }
}

async fn door() -> Door {
    door_for(Networks::parse("198.51.100.0/24", "192.0.2.1/32").unwrap(), &[]).await
}

impl Door {
    async fn send(&self, peer: &str, req: Request) -> (StatusCode, HeaderMap, Vec<u8>) {
        let ip: std::net::IpAddr = peer.parse().unwrap();
        let peer = std::net::SocketAddr::new(ip, 4000);
        let res = self.app.clone().layer(MockConnectInfo(peer)).oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        (status, headers, res.into_body().collect().await.unwrap().to_bytes().to_vec())
    }

    /// A JSON-RPC call from an allowed peer; returns the HTTP status and the JSON answer.
    async fn rpc(&self, token: &str, body: &Value) -> (StatusCode, Value) {
        let (status, _, bytes) = self.send(INSIDE, post(Some(token), body.to_string())).await;
        let json = if bytes.is_empty() { Value::Null } else { serde_json::from_slice(&bytes).unwrap() };
        (status, json)
    }

    async fn tool(&self, token: &str, name: &str, arguments: &Value) -> (bool, String) {
        let (status, v) = self.rpc(token, &call(name, arguments)).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let result = &v["result"];
        (result["isError"].as_bool().unwrap(), result["content"][0]["text"].as_str().unwrap().to_owned())
    }

    fn seen(&self) -> Vec<Seen> {
        self.stub.seen.lock().unwrap().clone()
    }
}

fn post(token: Option<&str>, body: impl Into<Body>) -> Request {
    let mut b = Request::post("/mcp").header("content-type", "application/json");
    if let Some(t) = token {
        b = b.header("authorization", format!("Bearer {t}"));
    }
    b.body(body.into()).unwrap()
}

fn call(name: &str, arguments: &Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": arguments } })
}

fn rpc_error(v: &Value) -> i64 {
    v["error"]["code"].as_i64().unwrap_or_else(|| panic!("not an error: {v}"))
}

const SIX: [&str; 6] = ["list_templates", "spawn_agent", "get_agent", "list_agents", "get_result", "kill_agent"];

#[tokio::test]
async fn initialize_negotiates_and_advertises_tools_only() {
    let d = door().await;
    let init = |version: &str| json!({ "jsonrpc": "2.0", "id": "i", "method": "initialize", "params": { "protocolVersion": version, "capabilities": {}, "clientInfo": { "name": "t", "version": "1" } } });
    let (status, v) = d.rpc(GOOD_TOKEN, &init("2025-06-18")).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(v["id"], "i");
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(v["result"]["serverInfo"]["name"], "agents-mcp");
    assert_eq!(v["result"]["capabilities"], json!({ "tools": { "listChanged": false } }));
    assert!(v["result"]["instructions"].as_str().unwrap().contains("untrusted"));
    let (_, v) = d.rpc(GOOD_TOKEN, &init("2025-03-26")).await;
    assert_eq!(v["result"]["protocolVersion"], "2025-03-26");
    // A version we do not speak is answered with the newest one we do.
    let (_, v) = d.rpc(GOOD_TOKEN, &init("2099-01-01")).await;
    assert_eq!(v["result"]["protocolVersion"], "2025-06-18");
    let (_, v) = d.rpc(GOOD_TOKEN, &json!({ "jsonrpc": "2.0", "id": 2, "method": "initialize", "params": {} })).await;
    assert_eq!(rpc_error(&v), -32602);
    assert!(d.seen().is_empty(), "the handshake must not touch control");
}

#[tokio::test]
async fn notifications_are_acknowledged_and_ping_answers() {
    let d = door().await;
    let (status, _, body) = d
        .send(INSIDE, post(Some(GOOD_TOKEN), json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }).to_string()))
        .await;
    assert_eq!((status, body.len()), (StatusCode::ACCEPTED, 0));
    let (status, v) = d.rpc(GOOD_TOKEN, &json!({ "jsonrpc": "2.0", "id": 9, "method": "ping" })).await;
    assert_eq!((status, v), (StatusCode::OK, json!({ "jsonrpc": "2.0", "id": 9, "result": {} })));
    let (status, v) = d.rpc(GOOD_TOKEN, &json!({ "jsonrpc": "2.0", "id": 9, "method": "resources/list" })).await;
    assert_eq!((status, rpc_error(&v)), (StatusCode::OK, -32601));
    assert!(d.seen().is_empty());
}

#[tokio::test]
async fn tools_list_is_exactly_the_six_and_none_other() {
    let d = door().await;
    let (_, v) = d.rpc(GOOD_TOKEN, &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })).await;
    let tools = v["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, SIX);
    for t in tools {
        assert_eq!(t["inputSchema"]["type"], "object");
        assert_eq!(t["inputSchema"]["additionalProperties"], false, "{}", t["name"]);
        assert!(t["description"].as_str().unwrap().len() > 20);
    }
    assert!(d.seen().is_empty());
}

#[tokio::test]
async fn happy_path_each_tool_makes_exactly_its_one_call() {
    let d = door().await;
    let (err, text) = d.tool(GOOD_TOKEN, "list_templates", &json!({})).await;
    assert!(!err);
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), json!([{ "id": "demo-echo", "tier": "low" }]));

    let (err, text) = d
        .tool(GOOD_TOKEN, "spawn_agent", &json!({ "template_id": "demo-echo", "task_payload": { "goal": "g" }, "requested_capabilities": ["code-exec"] }))
        .await;
    assert!(!err);
    assert_eq!(text, r#"{"agent_id":"a-0000abcd","result":"spawned"}"#);

    let (err, text) = d.tool(GOOD_TOKEN, "list_agents", &json!({})).await;
    assert!(!err && text.contains("a-0000abcd"));
    let (err, text) = d.tool(GOOD_TOKEN, "get_agent", &json!({ "id": "a-0000abcd" })).await;
    assert!(!err);
    assert!(text.contains("spawn.l2") && text.contains("\"answer\":42"));
    let (err, text) = d.tool(GOOD_TOKEN, "get_result", &json!({ "id": "a-0000abcd" })).await;
    assert!(!err);
    let narrowed: Value = serde_json::from_str(&text).unwrap();
    assert_eq!((narrowed["status"].as_str(), narrowed["result"]["answer"].as_i64()), (Some("done"), Some(42)));
    assert!(!text.contains("spawn.l2") && !text.contains("task_payload"), "get_result must not carry the audit trail or request");
    let (err, text) = d.tool(GOOD_TOKEN, "kill_agent", &json!({ "id": "a-0000abcd" })).await;
    assert!(!err);
    assert_eq!(text, r#"{"killed":"a-0000abcd"}"#);

    let calls: Vec<(String, String)> = d.seen().iter().map(|s| (s.method.clone(), s.uri.clone())).collect();
    let expect = [
        ("GET", "/v1/templates"),
        ("POST", "/v1/spawn"),
        ("GET", "/v1/agents"),
        ("GET", "/v1/agents/a-0000abcd"),
        ("GET", "/v1/agents/a-0000abcd"),
        ("POST", "/v1/agents/a-0000abcd/kill"),
    ];
    assert_eq!(calls, expect.map(|(m, p)| (m.to_owned(), p.to_owned())));
    let spawn: Value = serde_json::from_slice(&d.seen()[1].body).unwrap();
    assert_eq!(spawn, json!({ "template_id": "demo-echo", "task_payload": { "goal": "g" }, "requested_capabilities": ["code-exec"] }));
}

#[tokio::test]
async fn a_denied_or_parked_spawn_is_an_error_result_with_controls_words() {
    let d = door().await;
    let (err, text) = d.tool(GOOD_TOKEN, "spawn_agent", &json!({ "template_id": "denied-tpl", "task_payload": {} })).await;
    assert!(err);
    assert_eq!(text, r#"{"checks":null,"reason":"L1: tier-within-scope","result":"denied"}"#);
    let (err, text) = d.tool(GOOD_TOKEN, "spawn_agent", &json!({ "template_id": "parked-tpl", "task_payload": {} })).await;
    assert!(err);
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!((v["result"].as_str(), v["approval_id"].as_i64(), v["reason"].as_str()), (Some("parked"), Some(3), Some("critical tier")));
    let (err, text) = d.tool(GOOD_TOKEN, "spawn_agent", &json!({ "template_id": "boom-tpl", "task_payload": {} })).await;
    assert!(err);
    assert_eq!(text, "control answered HTTP 500: boom");
}

#[tokio::test]
async fn the_bearer_token_is_forwarded_verbatim_and_nothing_else_is() {
    let d = door().await;
    let token = "Zz9_-.~+/=token";
    let req = Request::post("/mcp")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {token}"))
        .header("x-forwarded-for", "10.9.9.9")
        .header("cookie", "a=b")
        .header("x-extra", "1")
        .body(Body::from(call("list_agents", &json!({})).to_string()))
        .unwrap();
    let (status, _, _) = d.send(INSIDE, req).await;
    assert_eq!(status, StatusCode::OK);
    let (_, text) = d.tool(GOOD_TOKEN, "list_agents", &json!({})).await;
    assert!(text.contains("a-0000abcd"));
    let seen = d.seen();
    assert_eq!(seen[0].authorization.as_deref(), Some(format!("Bearer {token}").as_bytes()));
    assert_eq!(seen[1].authorization.as_deref(), Some(format!("Bearer {GOOD_TOKEN}").as_bytes()));
    for s in &seen {
        for name in &s.header_names {
            assert!(!matches!(name.as_str(), "x-forwarded-for" | "cookie" | "x-extra" | "origin"), "leaked header {name}");
        }
    }
}

#[tokio::test]
async fn control_rejecting_the_token_is_relayed_not_papered_over() {
    let d = door().await;
    let (err, text) = d.tool("stale-token", "list_agents", &json!({})).await;
    assert!(err);
    assert_eq!(text, r#"control answered HTTP 401: {"error":"unknown token"}"#);
}

#[tokio::test]
async fn a_request_without_a_bearer_token_never_reaches_control() {
    let d = door().await;
    for (label, req) in [
        ("none", post(None, call("list_agents", &json!({})).to_string())),
        (
            "basic",
            Request::post("/mcp")
                .header("content-type", "application/json")
                .header("authorization", "Basic dXNlcjpwdw==")
                .body(Body::from(call("list_agents", &json!({})).to_string()))
                .unwrap(),
        ),
        (
            "two",
            Request::post("/mcp")
                .header("content-type", "application/json")
                .header("authorization", "Bearer a")
                .header("authorization", "Bearer b")
                .body(Body::from(call("list_agents", &json!({})).to_string()))
                .unwrap(),
        ),
        ("empty", post(Some(""), call("list_agents", &json!({})).to_string())),
    ] {
        let (status, headers, _) = d.send(INSIDE, req).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{label}");
        assert_eq!(headers["www-authenticate"], "Bearer");
    }
    assert!(d.seen().is_empty());
}

#[tokio::test]
async fn tools_that_must_not_exist_are_absent_and_refused() {
    let d = door().await;
    let hidden = [
        "list_approvals",
        "get_approvals",
        "approve",
        "deny",
        "decide",
        "decide_approval",
        "approve_spawn",
        "get_audit",
        "audit",
        "audit_verify",
        "verify_audit",
        "get_messages",
        "get_transcript",
        "transcript",
        "post_message",
        "send_message",
        "message_agent",
        "end_agent",
        "end_session",
        "manage",
        "manage_agent",
        "manage_all",
        "kill_all",
        "list_all_agents",
        "call_api",
        "request",
        "http",
        "proxy",
        "passthrough",
        "exec",
        "List_Agents",
        "list_agents ",
        "",
        "../approvals",
        "/v1/approvals",
    ];
    let (_, v) = d.rpc(GOOD_TOKEN, &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" })).await;
    let listed: Vec<&str> = v["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    for name in hidden {
        assert!(!listed.contains(&name), "{name} is listed");
        let (status, v) = d.rpc(GOOD_TOKEN, &call(name, &json!({}))).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(rpc_error(&v), -32602, "{name:?} must be refused as an unknown tool: {v}");
    }
    let (_, v) = d
        .rpc(GOOD_TOKEN, &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "arguments": {} } }))
        .await;
    assert_eq!(rpc_error(&v), -32602);
    assert!(d.seen().is_empty(), "a refused tool must never reach control: {:?}", d.seen());
}

#[tokio::test]
async fn unknown_argument_fields_are_rejected_before_control_is_asked() {
    let d = door().await;
    let bad = [
        ("spawn_agent", json!({ "template_id": "demo-echo", "task_payload": {}, "callback_url": "https://example.invalid" })),
        ("spawn_agent", json!({ "template_id": "demo-echo", "task_payload": {}, "deadline": "1h" })),
        ("spawn_agent", json!({ "template_id": "demo-echo", "task_payload": {}, "caller_identity": { "id": "user:operator" } })),
        ("list_templates", json!({ "all": true })),
        ("list_agents", json!({ "limit": 1000 })),
        ("list_agents", json!({ "caller": "user:operator" })),
        ("get_agent", json!({ "id": "a-0000abcd", "audit": true })),
        ("get_result", json!({ "id": "a-0000abcd", "full": true })),
        ("kill_agent", json!({ "id": "a-0000abcd", "force": true })),
    ];
    for (tool, args) in bad {
        let (err, text) = d.tool(GOOD_TOKEN, tool, &args).await;
        assert!(err, "{tool} {args}");
        assert!(text.starts_with("invalid arguments") && text.contains("unknown field"), "{tool}: {text}");
    }
    assert!(d.seen().is_empty());
}

#[tokio::test]
async fn malformed_arguments_are_errors_and_never_steer_a_path() {
    let d = door().await;
    for args in [
        json!({}),
        json!({ "id": "../approvals" }),
        json!({ "id": "a-1/kill" }),
        json!({ "id": "a-1?x=1" }),
        json!({ "id": "A-1" }),
        json!({ "id": 5 }),
        json!({ "id": null }),
        json!({ "id": "a".repeat(41) }),
    ] {
        for tool in ["get_agent", "get_result", "kill_agent"] {
            let (err, _) = d.tool(GOOD_TOKEN, tool, &args).await;
            assert!(err, "{tool} {args}");
        }
    }
    for args in [
        json!({}),
        json!({ "template_id": "demo-echo" }),
        json!({ "template_id": "Demo Echo", "task_payload": {} }),
        json!({ "template_id": "demo-echo", "task_payload": "string" }),
        json!({ "template_id": "demo-echo", "task_payload": {}, "requested_capabilities": ["root"] }),
    ] {
        let (err, _) = d.tool(GOOD_TOKEN, "spawn_agent", &args).await;
        assert!(err, "{args}");
    }
    let (_, v) = d.rpc(GOOD_TOKEN, &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "get_agent", "arguments": "a-1" } })).await;
    assert_eq!(rpc_error(&v), -32602);
    assert!(d.seen().is_empty());
}

#[tokio::test]
async fn missing_arguments_are_treated_as_empty() {
    let d = door().await;
    let (_, v) = d.rpc(GOOD_TOKEN, &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "list_agents" } })).await;
    assert_eq!(v["result"]["isError"], false);
    let (_, v) = d.rpc(GOOD_TOKEN, &json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "list_agents", "arguments": null } })).await;
    assert_eq!(v["result"]["isError"], false);
    assert_eq!(d.seen().len(), 2);
}

/// A request body that records whether anyone ever read it.
struct Tripwire(Arc<AtomicBool>);

impl http_body::Body for Tripwire {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        self.0.store(true, Ordering::SeqCst);
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#)))))
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

#[tokio::test]
async fn a_peer_outside_the_network_gets_an_empty_404_and_its_body_is_never_read() {
    let d = door().await;
    let read = Arc::new(AtomicBool::new(false));
    let req = Request::post("/mcp")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {GOOD_TOKEN}"))
        .body(Body::new(Tripwire(read.clone())))
        .unwrap();
    let (status, _, body) = d.send(OUTSIDE, req).await;
    assert_eq!((status, body.len()), (StatusCode::NOT_FOUND, 0));
    assert!(!read.load(Ordering::SeqCst), "the body was read before the network check");
    // The same body from inside the network is read: the tripwire works.
    let req = Request::post("/mcp")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {GOOD_TOKEN}"))
        .body(Body::new(Tripwire(read.clone())))
        .unwrap();
    let (status, _, _) = d.send(INSIDE, req).await;
    assert_ne!(status, StatusCode::NOT_FOUND);
    assert!(read.load(Ordering::SeqCst));
}

#[tokio::test]
async fn outside_the_network_every_path_and_method_looks_the_same() {
    let d = door().await;
    for (method, path) in [("POST", "/mcp"), ("GET", "/mcp"), ("DELETE", "/mcp"), ("GET", "/"), ("GET", "/nope"), ("POST", "/healthz/"), ("GET", "//healthz")] {
        let req = Request::builder().method(method).uri(path).header("authorization", format!("Bearer {GOOD_TOKEN}")).body(Body::empty()).unwrap();
        let (status, _, body) = d.send(OUTSIDE, req).await;
        assert_eq!((status, body.len()), (StatusCode::NOT_FOUND, 0), "{method} {path}");
    }
    // Oversize and Origin-bearing requests from outside are 404 too, not 413 or 403.
    let req = Request::post("/mcp").header("origin", "https://evil.invalid").body(Body::from(vec![b'x'; MAX_BODY_BYTES + 1])).unwrap();
    assert_eq!(d.send(OUTSIDE, req).await.0, StatusCode::NOT_FOUND);
    assert!(d.seen().is_empty());
}

#[tokio::test]
async fn healthz_is_open_to_everyone() {
    let d = door().await;
    for peer in [OUTSIDE, INSIDE] {
        let (status, _, body) = d.send(peer, Request::get("/healthz").body(Body::empty()).unwrap()).await;
        assert_eq!((status, body.as_slice()), (StatusCode::OK, b"ok".as_slice()));
    }
    assert!(d.seen().is_empty());
}

#[tokio::test]
async fn with_no_networks_configured_nobody_gets_in() {
    let d = door_for(Networks::default(), &[]).await;
    for peer in [INSIDE, OUTSIDE, "127.0.0.1", "10.0.0.1", "::1"] {
        let (status, _, _) = d.send(peer, post(Some(GOOD_TOKEN), call("list_agents", &json!({})).to_string())).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{peer}");
    }
    let (status, _, _) = d
        .send(PROXY, Request::post("/mcp").header("x-forwarded-for", INSIDE).body(Body::from("{}")).unwrap())
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(d.seen().is_empty());
}

fn with_xff(xff: &str) -> Request {
    Request::post("/mcp")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {GOOD_TOKEN}"))
        .header("x-forwarded-for", xff)
        .body(Body::from(call("list_agents", &json!({})).to_string()))
        .unwrap()
}

#[tokio::test]
async fn a_spoofed_forwarded_for_from_an_untrusted_peer_is_ignored() {
    let d = door().await;
    let (status, _, body) = d.send(OUTSIDE, with_xff(INSIDE)).await;
    assert_eq!((status, body.len()), (StatusCode::NOT_FOUND, 0));
    let (status, _, _) = d.send("192.0.2.2", with_xff(INSIDE)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "a neighbour of the proxy is not the proxy");
    assert!(d.seen().is_empty());
}

#[tokio::test]
async fn a_trusted_proxy_vouches_for_the_rightmost_entry_only() {
    let d = door().await;
    let (status, _, _) = d.send(PROXY, with_xff(INSIDE)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(d.seen().len(), 1);
    // The proxy says the client is outside: refused, whatever the client claimed on the left.
    let (status, _, _) = d.send(PROXY, with_xff(&format!("{INSIDE}, {OUTSIDE}"))).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = d.send(PROXY, with_xff(&format!("{OUTSIDE}, {INSIDE}"))).await;
    assert_eq!(status, StatusCode::OK);
    // A proxy that sends nothing usable is just the proxy, which is not in the allowed network.
    let (status, _, _) = d.send(PROXY, post(Some(GOOD_TOKEN), call("list_agents", &json!({})).to_string())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = d.send(PROXY, with_xff("not-an-ip")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(d.seen().len(), 2);
}

/// One chunk, with no declared length.
struct Undeclared(Option<Bytes>);

impl http_body::Body for Undeclared {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        Poll::Ready(self.0.take().map(|b| Ok(Frame::data(b))))
    }
}

#[tokio::test]
async fn an_oversize_body_is_rejected_and_never_forwarded() {
    let d = door().await;
    let big = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "spawn_agent", "arguments": {
        "template_id": "demo-echo", "task_payload": { "blob": "x".repeat(MAX_BODY_BYTES) } } } });
    let (status, _, _) = d.send(INSIDE, post(Some(GOOD_TOKEN), big.to_string())).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // The same without a declared length, as a chunked upload would arrive.
    let req = Request::post("/mcp")
        .header("content-type", "application/json")
        .header("authorization", format!("Bearer {GOOD_TOKEN}"))
        .body(Body::new(Undeclared(Some(Bytes::from(vec![b'x'; MAX_BODY_BYTES + 1])))))
        .unwrap();
    let (status, _, _) = d.send(INSIDE, req).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(d.seen().is_empty());
    // A body of exactly the limit is still read.
    let mut ok = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string();
    ok.push_str(&" ".repeat(MAX_BODY_BYTES - ok.len()));
    assert_eq!(ok.len(), MAX_BODY_BYTES);
    assert_eq!(d.send(INSIDE, post(Some(GOOD_TOKEN), ok)).await.0, StatusCode::OK);
}

#[tokio::test]
async fn only_post_with_json_is_accepted_on_mcp() {
    let d = door().await;
    for method in ["GET", "DELETE", "PUT", "PATCH"] {
        let req = Request::builder().method(method).uri("/mcp").header("authorization", format!("Bearer {GOOD_TOKEN}")).body(Body::empty()).unwrap();
        let (status, headers, _) = d.send(INSIDE, req).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        assert_eq!(headers["allow"], "POST");
    }
    let req = Request::post("/mcp")
        .header("content-type", "text/plain")
        .header("authorization", format!("Bearer {GOOD_TOKEN}"))
        .body(Body::from(call("list_agents", &json!({})).to_string()))
        .unwrap();
    assert_eq!(d.send(INSIDE, req).await.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let req = Request::post("/mcp")
        .header("content-type", "Application/JSON; charset=utf-8")
        .header("authorization", format!("Bearer {GOOD_TOKEN}"))
        .body(Body::from(json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string()))
        .unwrap();
    assert_eq!(d.send(INSIDE, req).await.0, StatusCode::OK);
    let (status, _, _) = d.send(INSIDE, Request::get("/nope").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(d.seen().is_empty());
}

#[tokio::test]
async fn broken_or_unsupported_messages_get_a_json_rpc_error_and_no_forwarding() {
    let d = door().await;
    let (status, v) = d.rpc(GOOD_TOKEN, &json!("x")).await;
    assert_eq!((status, rpc_error(&v)), (StatusCode::BAD_REQUEST, -32600));
    let (status, _, body) = d.send(INSIDE, post(Some(GOOD_TOKEN), "{not json")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(serde_json::from_slice::<Value>(&body).unwrap()["error"]["code"], -32700);
    // Batches are not supported: an array of calls must not be run.
    let batch = json!([call("kill_agent", &json!({ "id": "a-0000abcd" })), call("list_agents", &json!({}))]);
    let (status, v) = d.rpc(GOOD_TOKEN, &batch).await;
    assert_eq!((status, rpc_error(&v)), (StatusCode::BAD_REQUEST, -32600));
    // A JSON-RPC answer from the client is acknowledged and ignored.
    let answer = json!({ "jsonrpc": "2.0", "id": 1, "result": {} }).to_string();
    let (status, _, body) = d.send(INSIDE, post(Some(GOOD_TOKEN), answer)).await;
    assert_eq!((status, body.len()), (StatusCode::ACCEPTED, 0));
    // The protocol-version header, when present, must be one we speak.
    let with_version = |v: &str| {
        Request::post("/mcp")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {GOOD_TOKEN}"))
            .header("mcp-protocol-version", v)
            .body(Body::from(json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string()))
            .unwrap()
    };
    assert_eq!(d.send(INSIDE, with_version("2025-06-18")).await.0, StatusCode::OK);
    assert_eq!(d.send(INSIDE, with_version("2025-03-26")).await.0, StatusCode::OK);
    assert_eq!(d.send(INSIDE, with_version("1999-01-01")).await.0, StatusCode::BAD_REQUEST);
    assert!(d.seen().is_empty());
}

#[tokio::test]
async fn browsers_are_kept_out_unless_their_origin_is_allowed() {
    let nets = || Networks::parse("198.51.100.0/24", "").unwrap();
    let ping = json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }).to_string();
    let with_origin = |o: &str| {
        Request::post("/mcp")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {GOOD_TOKEN}"))
            .header("origin", o)
            .body(Body::from(ping.clone()))
            .unwrap()
    };
    let strict = door_for(nets(), &[]).await;
    assert_eq!(strict.send(INSIDE, with_origin("https://evil.invalid")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(strict.send(INSIDE, post(Some(GOOD_TOKEN), ping.clone())).await.0, StatusCode::OK);
    let lenient = door_for(nets(), &["https://inspector.example"]).await;
    assert_eq!(lenient.send(INSIDE, with_origin("https://inspector.example")).await.0, StatusCode::OK);
    assert_eq!(lenient.send(INSIDE, with_origin("https://inspector.example.evil.invalid")).await.0, StatusCode::FORBIDDEN);
    assert_eq!(lenient.send(INSIDE, with_origin("null")).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn an_unreachable_or_oversized_control_is_an_error_result_not_a_crash() {
    let nets = Networks::parse("198.51.100.0/24", "").unwrap();
    let dead = Door {
        app: app(Settings { control_url: "http://127.0.0.1:1".into(), networks: nets, allowed_origins: vec![] }).unwrap(),
        stub: Arc::default(),
    };
    let (err, text) = dead.tool(GOOD_TOKEN, "list_agents", &json!({})).await;
    assert!(err);
    assert_eq!(text, "the control plane could not be reached");
    assert!(!text.contains("127.0.0.1"), "internal addresses stay out of tool output");

    let d = door().await;
    let (err, text) = d.tool(GOOD_TOKEN, "spawn_agent", &json!({ "template_id": "huge-tpl", "task_payload": {} })).await;
    assert!(err);
    assert_eq!(text, "the control plane's answer is larger than this door will relay");
}

#[tokio::test]
async fn a_bad_control_url_stops_startup() {
    for bad in ["", "control", "http://control/v1", "http://u:p@control"] {
        let r = app(Settings { control_url: bad.into(), networks: Networks::default(), allowed_origins: vec![] });
        assert!(r.is_err(), "{bad:?}");
    }
}
