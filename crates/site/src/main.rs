//! `agents-site`: serves the landing page, the write-up and the dashboard
//! entry from `SITE_DIR` (default `site/`) on `BIND` (default
//! `0.0.0.0:8080`), with strict security headers. No cookies, no state.
//!
//! `/dashboard` depends on where the request comes from. A client inside an
//! operator network gets the dashboard; everyone else gets the sign-in page.
//! The networks are deployment config, never in this repo:
//!
//! - `OPERATOR_NETWORKS`: comma-separated CIDRs treated as operators
//!   (for example a VPN range). Empty or unset: nobody is.
//! - `TRUSTED_PROXIES`: comma-separated CIDRs of reverse proxies whose
//!   `X-Forwarded-For` is believed. Only the rightmost entry is used, the
//!   one the proxy itself wrote. Empty or unset: the header is ignored.
//!
//! Defaults trust nobody, so a fresh deploy shows everyone the sign-in page.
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

/// Pages, read once at startup.
struct Pages {
    index: String,
    dashboard_operator: String,
    dashboard_public: String,
    not_found: String,
    error: String,
}

impl Pages {
    fn load(dir: &str) -> std::io::Result<Self> {
        let read = |f: &str| std::fs::read_to_string(format!("{dir}/{f}"));
        let dashboard = read("dashboard.html")?;
        check_dashboard(&dashboard).map_err(std::io::Error::other)?;
        Ok(Self {
            index: read("index.html")?,
            dashboard_operator: with_network(&dashboard, "operator"),
            dashboard_public: with_network(&dashboard, "public"),
            not_found: read("404.html")?,
            error: read("error.html")?,
        })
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

/// Tell the page which side it is on. The dashboard's script reads this.
fn with_network(html: &str, network: &str) -> String {
    let meta = format!("<head>\n<meta name=\"agents-network\" content=\"{network}\">");
    html.replacen("<head>", &meta, 1)
}

#[derive(Clone)]
struct AppState {
    pages: Arc<Pages>,
    nets: Arc<Networks>,
}

async fn index(State(s): State<AppState>) -> Html<String> {
    Html(s.pages.index.clone())
}

async fn dashboard(State(s): State<AppState>, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap) -> Response {
    let page = if s.nets.is_operator(peer.ip(), &headers) { &s.pages.dashboard_operator } else { &s.pages.dashboard_public };
    // Never cache: the same URL answers differently per network.
    ([(header::CACHE_CONTROL, "private, no-store")], Html(page.clone())).into_response()
}

async fn error_page(State(s): State<AppState>) -> Html<String> {
    Html(s.pages.error.clone())
}

async fn not_found(State(s): State<AppState>) -> Response {
    (StatusCode::NOT_FOUND, Html(s.pages.not_found.clone())).into_response()
}

fn app(pages: Pages, nets: Networks) -> Router {
    let h = |name: header::HeaderName, v: &'static str| SetResponseHeaderLayer::overriding(name, HeaderValue::from_static(v));
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/", get(index))
        .route("/index.html", get(index))
        .route("/dashboard", get(dashboard))
        .route("/dashboard.html", get(dashboard))
        .route("/error.html", get(error_page))
        .fallback(not_found)
        .with_state(AppState { pages: Arc::new(pages), nets: Arc::new(nets) })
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
    println!("serving {dir} on {bind}; {} operator network(s), {} trusted proxy range(s)", nets.operators.len(), nets.proxies.len());
    axum::serve(listener, app(pages, nets).into_make_service_with_connect_info::<SocketAddr>())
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
        let d = "<html><head><title>d</title></head><body>dash</body></html>";
        Pages {
            index: "landing".into(),
            dashboard_operator: with_network(d, "operator"),
            dashboard_public: with_network(d, "public"),
            not_found: "nope".into(),
            error: "err".into(),
        }
    }

    fn nets() -> Networks {
        Networks { operators: parse_cidrs("198.51.100.0/24").unwrap(), proxies: parse_cidrs("192.0.2.1/32").unwrap() }
    }

    async fn get_from(nets: Networks, peer: &str, path: &str, xff: Option<&str>) -> (StatusCode, String) {
        let peer: SocketAddr = format!("{peer}:4000").parse().unwrap();
        let app = app(pages(), nets).layer(MockConnectInfo(peer));
        let mut rq = Request::get(path);
        if let Some(x) = xff {
            rq = rq.header("x-forwarded-for", x);
        }
        let res = app.oneshot(rq.body(Body::empty()).unwrap()).await.unwrap();
        let status = res.status();
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(body.to_vec()).unwrap())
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
    async fn everyone_else_gets_sign_in() {
        let (_, b) = get_from(nets(), "203.0.113.9", "/dashboard.html", None).await;
        assert_eq!(net_of(&b), "public");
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
    async fn landing_is_public_and_unknown_paths_404() {
        assert_eq!(get_from(nets(), "203.0.113.9", "/", None).await, (StatusCode::OK, "landing".into()));
        let (s, b) = get_from(nets(), "203.0.113.9", "/../../etc/passwd", None).await;
        assert_eq!((s, b.as_str()), (StatusCode::NOT_FOUND, "nope"));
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
}
