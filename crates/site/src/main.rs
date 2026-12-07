//! `agents-site`: serves the write-up and the dashboard from `SITE_DIR`
//! (default `site/`) on `BIND` (default `0.0.0.0:8080`), with strict
//! security headers. No cookies, no state.
//!
//! Which one a visitor sees depends only on where the request comes from.
//! A client inside an operator network gets the dashboard at every page
//! path; everyone else gets the write-up. There is no switch between them.
//! The networks are deployment config, never in this repo:
//!
//! - `OPERATOR_NETWORKS`: comma-separated CIDRs treated as operators
//!   (for example a VPN range). Empty or unset: nobody is.
//! - `TRUSTED_PROXIES`: comma-separated CIDRs of reverse proxies whose
//!   `X-Forwarded-For` is believed. Only the rightmost entry is used, the
//!   one the proxy itself wrote. Empty or unset: the header is ignored.
//!
//! Defaults trust nobody, so a fresh deploy shows everyone the write-up.
//! This decides which page to show; it is not the access control for real
//! data, which lives behind the control-plane API.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{ConnectInfo, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use ipnet::IpNet;
use tower_http::set_header::SetResponseHeaderLayer;

const CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data:; frame-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'none'";

/// Which networks count as operators, and which proxies to believe.
#[derive(Debug, Clone, Default)]
struct Networks {
    operators: Vec<IpNet>,
    proxies: Vec<IpNet>,
}

impl Networks {
    fn from_env() -> Result<Self, String> {
        Ok(Self { operators: cidrs("OPERATOR_NETWORKS")?, proxies: cidrs("TRUSTED_PROXIES")? })
    }

    /// The client's address: the peer, or the proxy-written
    /// `X-Forwarded-For` entry when the peer is a trusted proxy.
    fn client(&self, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
        if !contains(&self.proxies, peer) {
            return peer;
        }
        headers
            .get_all("x-forwarded-for")
            .iter()
            .next_back()
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.rsplit(',').next())
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(peer)
    }

    fn is_operator(&self, peer: IpAddr, headers: &HeaderMap) -> bool {
        contains(&self.operators, self.client(peer, headers))
    }
}

fn contains(nets: &[IpNet], ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 @ IpAddr::V4(_) => v4,
    };
    nets.iter().any(|n| n.contains(&ip))
}

fn parse_cidrs(raw: &str) -> Result<Vec<IpNet>, String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<IpNet>().map_err(|e| format!("{s}: {e}")))
        .collect()
}

fn cidrs(var: &str) -> Result<Vec<IpNet>, String> {
    parse_cidrs(&std::env::var(var).unwrap_or_default()).map_err(|e| format!("{var}: {e}"))
}

/// What one side of the split sees.
struct Side {
    home: String,
    not_found: String,
}

/// Pages, read once at startup.
struct Pages {
    operator: Side,
    public: Side,
    error: String,
}

impl Pages {
    fn load(dir: &str) -> std::io::Result<Self> {
        let read = |f: &str| std::fs::read_to_string(format!("{dir}/{f}"));
        let dashboard = read("dashboard.html")?;
        check_dashboard(&dashboard).map_err(std::io::Error::other)?;
        let index = read("index.html")?;
        let not_found = read("404.html")?;
        Ok(Self {
            operator: Side { home: with_network(&dashboard, "operator"), not_found: with_network(&not_found, "operator") },
            public: Side { home: with_network(&index, "public"), not_found: with_network(&not_found, "public") },
            error: read("error.html")?,
        })
    }

    fn side(&self, operator: bool) -> &Side {
        if operator { &self.operator } else { &self.public }
    }
}

/// Refuse to start with a dashboard that can't honour the network split:
/// it needs exactly one `<head>` to inject into, and a script that reads
/// the `agents-network` meta. A design sync that drops either would
/// otherwise show the open mock sign-in to the public.
fn check_dashboard(html: &str) -> Result<(), &'static str> {
    if html.matches("<head>").count() != 1 {
        return Err("dashboard.html must contain exactly one <head>");
    }
    if !html.contains("meta[name=agents-network]") {
        return Err("dashboard.html does not read the agents-network meta; re-apply the network gate");
    }
    Ok(())
}

/// Links that would cross to the other side, hidden per side. The pages
/// keep their design-tool markup; the server decides what is reachable.
const HIDE_OPERATOR: &str = r#"a[href^="index.html"]:not(.brand),.pg"#;
const HIDE_PUBLIC: &str = r#"a[href^="dashboard.html"],.tabsw,.dash"#;

/// Tell the page which side it is on (the dashboard's script reads the
/// meta) and hide links to the other side.
fn with_network(html: &str, network: &str) -> String {
    let hide = if network == "operator" { HIDE_OPERATOR } else { HIDE_PUBLIC };
    let head = format!("<head>\n<meta name=\"agents-network\" content=\"{network}\">\n<style>{hide}{{display:none!important}}</style>");
    html.replacen("<head>", &head, 1)
}

#[derive(Clone)]
struct AppState {
    pages: Arc<Pages>,
    nets: Arc<Networks>,
    api: Arc<Option<Api>>,
}

/// Read-only bridge to the control plane. The dashboard never sees the
/// operator token: this process holds it and re-issues requests. Only the
/// read endpoints are proxied, and only to operators.
#[derive(Clone)]
struct Api {
    base: String,
    token: String,
    http: reqwest::Client,
}

/// Paths the dashboard may read. Anything else is refused here, so a
/// mistake in the page cannot reach a write endpoint.
const PROXY_PATHS: &[&str] = &[
    "/v1/templates",
    "/v1/agents",
    "/v1/approvals",
    "/v1/audit",
    "/v1/audit/verify",
];

/// POST targets the dashboard may reach. Listed exactly, never by prefix:
/// a trailing path segment is only forwarded when it matches one of these
/// shapes, so the page cannot invent a new write endpoint.
const PROXY_POST: &[&str] = &[
    "/v1/spawn",
    "/v1/agents/{id}/kill",
    "/v1/agents/{id}/messages",
    "/v1/agents/{id}/end",
];
// Approvals are deliberately absent: approving grants access a gate already
// refused, and that decision stays with the operator via agentsctl.

/// Does `path` match a template where `{id}` stands for one path segment?
fn matches_template(template: &str, path: &str) -> bool {
    let t: Vec<&str> = template.split('/').collect();
    let p: Vec<&str> = path.split('/').collect();
    t.len() == p.len()
        && t.iter().zip(p.iter()).all(|(a, b)| {
            *a == "{id}" && !b.is_empty() && !b.contains('/') || a == b
        })
}

/// GET targets shaped like a template (the transcript of one agent).
const PROXY_GET: &[&str] = &["/v1/agents/{id}/messages"];

/// Whether this method+path pair may be forwarded. Reads and writes are
/// separate lists so a POST-only route can never be read, or vice versa.
fn route_allowed(method: &axum::http::Method, path: &str) -> bool {
    if method == axum::http::Method::GET {
        return PROXY_PATHS.contains(&path)
            || path
                .rsplit_once('/')
                .is_some_and(|(head, _)| PROXY_PATHS.contains(&head))
            || PROXY_GET.iter().any(|t| matches_template(t, path));
    }
    if method == axum::http::Method::POST {
        return PROXY_POST.iter().any(|t| matches_template(t, path));
    }
    false
}

impl Api {
    fn from_env() -> std::io::Result<Option<Self>> {
        let Ok(base) = std::env::var("CONTROL_URL") else {
            return Ok(None);
        };
        let token = match std::env::var("CONTROL_TOKEN_FILE") {
            Ok(p) => std::fs::read_to_string(p)?.trim().to_owned(),
            Err(_) => std::env::var("CONTROL_TOKEN").map_err(|_| {
                std::io::Error::other(
                    "CONTROL_URL set but neither CONTROL_TOKEN_FILE nor CONTROL_TOKEN",
                )
            })?,
        };
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()
            .map_err(std::io::Error::other)?;
        Ok(Some(Self { base, token, http }))
    }
}

/// An error the proxy itself produced, always JSON and never cached, so the
/// dashboard can tell "the control plane said no" from "the bridge failed".
fn bridge_error(status: StatusCode, msg: &'static str) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "private, no-store"),
        ],
        format!(r#"{{"error":"{msg}"}}"#),
    )
        .into_response()
}

/// A write from this page always carries this header. A browser cross-site
/// form post cannot set it, and a cross-origin `fetch` that does triggers a
/// preflight this app never answers, so a hostile page cannot drive the
/// proxy with a visitor's network position.
const WRITE_HEADER: &str = "x-agents-dashboard";

fn write_origin_ok(method: &axum::http::Method, headers: &HeaderMap) -> bool {
    if method != axum::http::Method::POST {
        return true;
    }
    if headers.get(WRITE_HEADER).and_then(|v| v.to_str().ok()) != Some("1") {
        return false;
    }
    // Belt and braces: a browser that does send Origin must send this one.
    match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
        Some(o) => o.starts_with("https://agents.") || o.starts_with("http://agents."),
        None => true,
    }
}

async fn proxy(
    State(s): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    method: axum::http::Method,
    headers: HeaderMap,
    uri: axum::http::Uri,
    body: axum::body::Bytes,
) -> Response {
    if !s.nets.is_operator(peer.ip(), &headers) {
        return (
            StatusCode::NOT_FOUND,
            [(header::CACHE_CONTROL, "private, no-store")],
            "not found",
        )
            .into_response();
    }
    let Some(api) = s.api.as_ref() else {
        return bridge_error(StatusCode::SERVICE_UNAVAILABLE, "control plane not configured");
    };
    let Some(path) = uri.path().strip_prefix("/api") else {
        return bridge_error(StatusCode::NOT_FOUND, "endpoint not proxied");
    };
    if !write_origin_ok(&method, &headers) {
        return bridge_error(StatusCode::FORBIDDEN, "write requests need the dashboard header");
    }
    if !route_allowed(&method, path) {
        return bridge_error(StatusCode::NOT_FOUND, "endpoint not proxied");
    }
    let url = match uri.query() {
        Some(q) => format!("{}{path}?{q}", api.base),
        None => format!("{}{path}", api.base),
    };
    let mut req = if method == axum::http::Method::POST {
        api.http
            .post(url)
            .header(header::CONTENT_TYPE, "application/json")
            .body(body.to_vec())
    } else {
        api.http.get(url)
    };
    req = req.bearer_auth(&api.token);
    let reply = match req.send().await {
        Ok(r) => (r.status(), r.text().await),
        Err(e) => {
            eprintln!("control plane request failed: {e}");
            return bridge_error(StatusCode::BAD_GATEWAY, "control plane unreachable");
        }
    };
    match reply {
        (status, Ok(body)) => (
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            [
                (header::CONTENT_TYPE, "application/json"),
                (header::CACHE_CONTROL, "private, no-store"),
            ],
            body,
        )
            .into_response(),
        (_, Err(e)) => {
            eprintln!("control plane reply unreadable: {e}");
            bridge_error(StatusCode::BAD_GATEWAY, "control plane reply unreadable")
        }
    }
}

async fn home(State(s): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let side = s.pages.side(s.nets.is_operator(peer.ip(), &headers));
    // Never cache: the same URL answers differently per network.
    ([(header::CACHE_CONTROL, "private, no-store")], Html(side.home.clone())).into_response()
}

async fn error_page(State(s): State<AppState>) -> Html<String> {
    Html(s.pages.error.clone())
}

async fn not_found(State(s): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let side = s.pages.side(s.nets.is_operator(peer.ip(), &headers));
    (StatusCode::NOT_FOUND, [(header::CACHE_CONTROL, "private, no-store")], Html(side.not_found.clone())).into_response()
}

fn app(pages: Pages, nets: Networks, api: Option<Api>) -> Router {
    let h = |name: header::HeaderName, v: &'static str| {
        SetResponseHeaderLayer::overriding(name, HeaderValue::from_static(v))
    };
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/", get(home))
        .route("/index.html", get(home))
        .route("/dashboard", get(home))
        .route("/dashboard.html", get(home))
        .route("/error.html", get(error_page))
        .route("/api/{*rest}", get(proxy).post(proxy))
        .fallback(not_found)
        .with_state(AppState {
            pages: Arc::new(pages),
            nets: Arc::new(nets),
            api: Arc::new(api),
        })
        .layer(h(header::CONTENT_SECURITY_POLICY, CSP))
        .layer(h(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(h(header::REFERRER_POLICY, "no-referrer"))
        .layer(h(header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"))
        .layer(h(header::HeaderName::from_static("permissions-policy"), "camera=(), microphone=(), geolocation=()"))
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let dir = std::env::var("SITE_DIR").unwrap_or_else(|_| "site".into());
    let bind = std::env::var("BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let nets = Networks::from_env().map_err(std::io::Error::other)?;
    let pages = Pages::load(&dir)?;
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    println!(
        "serving {dir} on {bind}; {} operator network(s), {} trusted proxy range(s)",
        nets.operators.len(),
        nets.proxies.len()
    );
    let api = Api::from_env()?;
    axum::serve(
        listener,
        app(pages, nets, api).into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::connect_info::MockConnectInfo;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn pages() -> Pages {
        let side = |n: &str, home: &str| Side {
            home: with_network(&format!("<html><head></head><body>{home}</body></html>"), n),
            not_found: with_network("<html><head></head><body>nope</body></html>", n),
        };
        Pages { operator: side("operator", "dash"), public: side("public", "landing"), error: "err".into() }
    }

    fn nets() -> Networks {
        Networks { operators: parse_cidrs("198.51.100.0/24").unwrap(), proxies: parse_cidrs("192.0.2.1/32").unwrap() }
    }

    /// An API bridge pointing at a dead port: the proxy must refuse or fail
    /// before it ever matters which. Used to prove the operator gate.
    fn dead_api() -> Api {
        Api {
            base: "http://127.0.0.1:1".into(),
            token: "test".into(),
            http: reqwest::Client::new(),
        }
    }

    async fn get_from(
        nets: Networks,
        peer: &str,
        path: &str,
        xff: Option<&str>,
    ) -> (StatusCode, String) {
        get_with(nets, None, peer, path, xff).await
    }

    async fn get_with(
        nets: Networks,
        api: Option<Api>,
        peer: &str,
        path: &str,
        xff: Option<&str>,
    ) -> (StatusCode, String) {
        let peer: SocketAddr = format!("{peer}:4000").parse().unwrap();
        let app = app(pages(), nets, api).layer(MockConnectInfo(peer));
        let mut rq = Request::get(path);
        if let Some(x) = xff {
            rq = rq.header("x-forwarded-for", x);
        }
        let res = app.oneshot(rq.body(Body::empty()).unwrap()).await.unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn a_write_without_the_dashboard_header_is_refused_before_the_proxy() {
        let (base, _) = stub_upstream(StatusCode::OK, "{}").await;
        let api = Api { base, token: "t".into(), http: reqwest::Client::new() };
        let peer: SocketAddr = "198.51.100.7:4000".parse().unwrap();
        for headers in [vec![], vec![("origin", "https://evil.example")]] {
            let app = app(pages(), nets(), Some(api.clone())).layer(MockConnectInfo(peer));
            let mut rq = Request::post("/api/v1/spawn").header("content-type", "application/json");
            for (k, v) in headers {
                rq = rq.header(k, v);
            }
            let res = app.oneshot(rq.body(Body::from("{}")).unwrap()).await.unwrap();
            assert_eq!(res.status(), StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn a_write_with_the_header_and_a_matching_origin_is_forwarded() {
        let (base, _) = stub_upstream(StatusCode::OK, "{}").await;
        let api = Api { base, token: "t".into(), http: reqwest::Client::new() };
        let peer: SocketAddr = "198.51.100.7:4000".parse().unwrap();
        let app = app(pages(), nets(), Some(api)).layer(MockConnectInfo(peer));
        let rq = Request::post("/api/v1/agents/a1/messages")
            .header("content-type", "application/json")
            .header("x-agents-dashboard", "1")
            .header("origin", "https://agents.example");
        let res = app.oneshot(rq.body(Body::from("{}")).unwrap()).await.unwrap();
        assert_ne!(res.status(), StatusCode::FORBIDDEN);
    }

    fn net_of(body: &str) -> &str {
        if body.contains("content=\"operator\"") {
            "operator"
        } else if body.contains("content=\"public\"") {
            "public"
        } else {
            "none"
        }
    }

    #[tokio::test]
    async fn operator_network_gets_the_dashboard() {
        let (s, b) = get_from(nets(), "198.51.100.7", "/dashboard", None).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(net_of(&b), "operator");
    }

    #[tokio::test]
    async fn each_side_sees_only_its_page_at_every_path() {
        for path in ["/", "/index.html", "/dashboard", "/dashboard.html"] {
            let (s, b) = get_from(nets(), "203.0.113.9", path, None).await;
            assert_eq!(s, StatusCode::OK);
            assert!(b.contains("landing") && !b.contains("dash<"), "{path}: {b}");
            let (_, b) = get_from(nets(), "198.51.100.7", path, None).await;
            assert!(b.contains("dash<") && !b.contains("landing"), "{path}: {b}");
        }
    }

    #[tokio::test]
    async fn links_to_the_other_side_are_hidden() {
        let (_, b) = get_from(nets(), "203.0.113.9", "/", None).await;
        assert!(b.contains(HIDE_PUBLIC));
        let (_, b) = get_from(nets(), "198.51.100.7", "/", None).await;
        assert!(b.contains(HIDE_OPERATOR));
        let (_, b) = get_from(nets(), "203.0.113.9", "/nope", None).await;
        assert!(b.contains(HIDE_PUBLIC));
    }

    #[tokio::test]
    async fn defaults_trust_nobody() {
        let (_, b) = get_from(Networks::default(), "198.51.100.7", "/dashboard", Some("198.51.100.7")).await;
        assert_eq!(net_of(&b), "public");
    }

    #[tokio::test]
    async fn forwarded_for_is_ignored_from_untrusted_peers() {
        let (_, b) = get_from(nets(), "203.0.113.9", "/dashboard", Some("198.51.100.7")).await;
        assert_eq!(net_of(&b), "public");
    }

    #[tokio::test]
    async fn trusted_proxy_forwards_the_client() {
        let (_, b) = get_from(nets(), "192.0.2.1", "/dashboard", Some("198.51.100.7")).await;
        assert_eq!(net_of(&b), "operator");
    }

    #[tokio::test]
    async fn only_the_rightmost_forwarded_entry_counts() {
        // A client-supplied prefix must not win over what the proxy appended.
        let (_, b) = get_from(nets(), "192.0.2.1", "/dashboard", Some("198.51.100.7, 203.0.113.9")).await;
        assert_eq!(net_of(&b), "public");
    }

    #[tokio::test]
    async fn trusted_proxy_without_header_is_just_the_proxy() {
        let (_, b) = get_from(nets(), "192.0.2.1", "/dashboard", None).await;
        assert_eq!(net_of(&b), "public");
    }

    #[tokio::test]
    async fn unknown_paths_404() {
        let (s, b) = get_from(nets(), "203.0.113.9", "/../../etc/passwd", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert!(b.contains("nope"));
        let (s, _) = get_from(nets(), "198.51.100.7", "/site/dashboard.html", None).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[test]
    fn dashboard_without_the_gate_refuses_to_load() {
        assert!(check_dashboard("<html><head></head><script>x</script>").is_err());
        assert!(check_dashboard("<head></head><head>meta[name=agents-network]").is_err());
        assert!(check_dashboard("<head></head>meta[name=agents-network]").is_ok());
        let real = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../site/dashboard.html")).unwrap();
        assert!(check_dashboard(&real).is_ok());
    }

    #[test]
    fn bad_cidr_is_an_error() {
        assert!(parse_cidrs("198.51.100.0/24, nonsense").is_err());
        assert_eq!(parse_cidrs("").unwrap().len(), 0);
    }

    #[test]
    fn mapped_v6_matches_v4_ranges() {
        let ip: IpAddr = "::ffff:198.51.100.7".parse().unwrap();
        assert!(contains(&nets().operators, ip));
    }

    #[tokio::test]
    async fn api_is_404_for_the_public_side() {
        // The site is internet-facing. A public viewer must never reach the
        // control plane, with or without a proxy-written header.
        let (s, _) = get_with(
            nets(),
            Some(dead_api()),
            "203.0.113.9",
            "/api/v1/audit",
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, _) = get_with(
            nets(),
            Some(dead_api()),
            "192.0.2.1",
            "/api/v1/audit",
            Some("203.0.113.9"),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn api_proxies_only_the_read_allowlist() {
        // Operator, but an endpoint outside the allowlist: refused before any
        // request is made (the dead upstream proves no call happened).
        // A kill is a legitimate write now, so it reaches the (dead) upstream;
        // a path that is not a route at all is refused before any call.
        let (s, b) = get_with(
            nets(),
            Some(dead_api()),
            "198.51.100.7",
            "/api/v1/agents/x/exec",
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert!(b.contains("not proxied"));
        let (s, _) = get_with(
            nets(),
            Some(dead_api()),
            "198.51.100.7",
            "/api/v1/spawn",
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);
    }


    #[test]
    fn write_routes_are_exact_shapes_not_prefixes() {
        let get = axum::http::Method::GET;
        let post = axum::http::Method::POST;
        // Allowed writes.
        assert!(route_allowed(&post, "/v1/spawn"));
        assert!(route_allowed(&post, "/v1/agents/a-1234/kill"));
        assert!(route_allowed(&post, "/v1/agents/a-1234/messages"));
        assert!(route_allowed(&post, "/v1/agents/a-1234/end"));
        // Approving is not the dashboard's to make.
        assert!(!route_allowed(&post, "/v1/approvals/7"));
        // Reads a transcript.
        assert!(route_allowed(&get, "/v1/agents/a-1234/messages"));
        // Invented or widened paths stay closed.
        assert!(!route_allowed(&post, "/v1/agents/a-1234/exec"));
        assert!(!route_allowed(&post, "/v1/agents/a-1234/messages/extra"));
        assert!(!route_allowed(&post, "/v1/agents//kill"));
        assert!(!route_allowed(&post, "/v1/spawn/anything"));
        assert!(!route_allowed(&post, "/v1/templates"));
        // No method escape.
        assert!(!route_allowed(&axum::http::Method::PUT, "/v1/spawn"));
        assert!(!route_allowed(&axum::http::Method::DELETE, "/v1/agents/a-1"));
    }
    #[tokio::test]
    async fn api_without_a_configured_control_plane_says_so() {
        let (s, b) = get_with(nets(), None, "198.51.100.7", "/api/v1/agents", None).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(b, r#"{"error":"control plane not configured"}"#);
    }

    #[tokio::test]
    async fn an_unreachable_control_plane_is_a_clean_502() {
        let (s, b) = get_with(nets(), Some(dead_api()), "198.51.100.7", "/api/v1/agents", None).await;
        assert_eq!(s, StatusCode::BAD_GATEWAY);
        assert_eq!(b, r#"{"error":"control plane unreachable"}"#);
    }

    /// A throwaway control plane on a local port. It records the
    /// `Authorization` header of every call and answers with a fixed reply.
    async fn stub_upstream(status: StatusCode, body: &'static str) -> (String, Arc<std::sync::Mutex<Vec<String>>>) {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let router = Router::new().route(
            "/v1/agents",
            get(move |headers: HeaderMap| {
                let log = log.clone();
                async move {
                    let auth = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
                    log.lock().unwrap().push(auth);
                    (status, body)
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        (base, seen)
    }

    #[tokio::test]
    async fn control_plane_refusals_reach_the_page_unchanged() {
        // A 401, 403 or 5xx must stay one: the dashboard shows it, not data.
        for (code, body) in [
            (StatusCode::UNAUTHORIZED, r#"{"error":"unknown token"}"#),
            (StatusCode::FORBIDDEN, r#"{"error":"audit log is for operators"}"#),
            (StatusCode::SERVICE_UNAVAILABLE, r#"{"error":"store unavailable"}"#),
        ] {
            let (base, _) = stub_upstream(code, body).await;
            let api = Api { base, token: "test".into(), http: reqwest::Client::new() };
            let (s, b) = get_with(nets(), Some(api), "198.51.100.7", "/api/v1/agents", None).await;
            assert_eq!(s, code);
            assert_eq!(b, body);
        }
    }

    #[tokio::test]
    async fn the_proxy_calls_with_its_own_token_never_the_browsers() {
        let (base, seen) = stub_upstream(StatusCode::OK, "[]").await;
        let api = Api { base, token: "site-token".into(), http: reqwest::Client::new() };
        let peer: SocketAddr = "198.51.100.7:4000".parse().unwrap();
        let app = app(pages(), nets(), Some(api)).layer(MockConnectInfo(peer));
        let rq = Request::get("/api/v1/agents").header("authorization", "Bearer browser-token").body(Body::empty()).unwrap();
        let res = app.oneshot(rq).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(*seen.lock().unwrap(), vec!["Bearer site-token".to_owned()]);
    }

    #[test]
    fn dashboard_ships_no_sample_data_and_swallows_no_errors() {
        let real = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../site/dashboard.html")).unwrap();
        for marker in ["bookshop", "Mock data", "mcp:bi-assistant", "catalog-analyst", "shop-prod", "Math.random", "000000", "alert(", "2FA"] {
            assert!(!real.contains(marker), "dashboard.html still contains {marker:?}");
        }
        // A failed request must show up as an error, never as an empty list.
        for swallow in [".catch(()=>[])", ".catch(()=>null)", ".catch(()=>{})", ".catch(()=>({}))"] {
            assert!(!real.contains(swallow), "dashboard.html swallows errors with {swallow}");
        }
    }
}
