//! One GET, from an address that was checked, with every way it could get out
//! of hand capped: redirects re-checked one hop at a time, a wall-clock
//! deadline, and a byte cap that applies after decompression, so a compressed
//! body cannot expand past it.

use std::io::Read as _;
use std::net::IpAddr;
use std::time::Duration;

use axum::http::header;

use crate::error::FetchError;
use crate::net::{Dest, Policy, Target};

/// Redirects followed before the request is abandoned.
pub(crate) const MAX_REDIRECTS: usize = 5;
/// Bytes kept from the body, measured after decompression.
pub(crate) const MAX_BODY_BYTES: usize = 1_048_576;
/// Characters kept in the text handed back, so the reply stays well inside the
/// gateway's 2 MiB upstream cap.
pub(crate) const MAX_TEXT_CHARS: usize = 200_000;
/// Whole-request deadline, redirects included.
pub(crate) const MAX_DURATION: Duration = Duration::from_secs(15);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// What a successful fetch produced. `text` is untrusted data: the caller
/// passes it on as data, and nothing here interprets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fetched {
    pub(crate) final_url: String,
    pub(crate) status: u16,
    pub(crate) content_type: String,
    pub(crate) truncated: bool,
    pub(crate) text: String,
}

/// Where host names are looked up. Production uses the process resolver; tests
/// substitute fixed answers so no test touches a real network.
enum Resolver {
    System,
    #[cfg(test)]
    Fixed(std::collections::HashMap<String, Vec<IpAddr>>),
}

impl Resolver {
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<IpAddr>, FetchError> {
        match self {
            Self::System => {
                let addrs = tokio::net::lookup_host((host, port)).await.map_err(|_| FetchError::DnsFailed)?;
                let mut out: Vec<IpAddr> = Vec::new();
                for a in addrs {
                    if !out.contains(&a.ip()) {
                        out.push(a.ip());
                    }
                }
                Ok(out)
            }
            #[cfg(test)]
            Self::Fixed(map) => map.get(host).cloned().ok_or(FetchError::DnsFailed),
        }
    }
}

/// The fetch engine. One instance per process; every call re-checks the policy.
pub(crate) struct Fetcher {
    policy: Policy,
    resolver: Resolver,
}

impl Fetcher {
    pub(crate) fn new(policy: Policy) -> Self {
        Self { policy, resolver: Resolver::System }
    }

    #[cfg(test)]
    pub(crate) fn with_dns(policy: Policy, answers: std::collections::HashMap<String, Vec<IpAddr>>) -> Self {
        Self { policy, resolver: Resolver::Fixed(answers) }
    }

    /// Fetch `raw` to text, following at most `MAX_REDIRECTS` same-policy redirects.
    pub(crate) async fn fetch(&self, raw: &str) -> Result<Fetched, FetchError> {
        let deadline = tokio::time::Instant::now() + MAX_DURATION;
        let mut target = self.policy.parse(raw)?;
        for hop in 0..=MAX_REDIRECTS {
            let response = self.one(&target, deadline).await?;
            let status = response.status();
            if !matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
                return self.body(target, response).await;
            }
            if hop == MAX_REDIRECTS {
                break;
            }
            let location = response.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).ok_or(FetchError::BadRedirect("no Location header"))?;
            let next = target.url.join(location).map_err(|_| FetchError::BadRedirect("Location is not a URL"))?;
            target = self.policy.check(next)?;
        }
        Err(FetchError::TooManyRedirects)
    }

    async fn one(&self, target: &Target, deadline: tokio::time::Instant) -> Result<reqwest::Response, FetchError> {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(FetchError::Timeout);
        }
        let (host, pinned) = match &target.dest {
            Dest::Addr(a) => (target.url.host_str().unwrap_or_default().to_owned(), self.policy.pin(target, &[*a])?),
            Dest::Name(name) => (name.clone(), self.policy.pin(target, &self.resolver.resolve(name, target.port).await?)?),
        };
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(remaining)
            .connect_timeout(remaining.min(CONNECT_TIMEOUT))
            .user_agent("agents-fetcher/0.1")
            .resolve_to_addrs(host.trim_end_matches('.'), &pinned)
            .build()
            .map_err(|_| FetchError::Internal)?;
        let sent = client.get(target.url.clone()).header(header::ACCEPT, ACCEPT).send().await;
        match sent {
            Ok(r) => Ok(r),
            Err(e) if e.is_timeout() => Err(FetchError::Timeout),
            Err(e) if e.is_connect() => Err(FetchError::Connect),
            Err(_) => Err(FetchError::Upstream("the request failed")),
        }
    }

    async fn body(&self, target: Target, mut response: reqwest::Response) -> Result<Fetched, FetchError> {
        let status = response.status().as_u16();
        let content_type = response.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default().to_owned();
        let encoding = response.headers().get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("identity");
        let gzip = match encoding.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => false,
            "gzip" | "x-gzip" => true,
            _ => return Err(FetchError::UnsupportedEncoding),
        };
        let mime = mime_type(&content_type);
        if !allowed_type(&mime) {
            return Err(FetchError::UnsupportedContentType(mime));
        }
        let mut raw = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = response.chunk().await.map_err(|_| FetchError::Upstream("the body stopped early"))? {
            let room = MAX_BODY_BYTES - raw.len();
            if chunk.len() > room {
                raw.extend_from_slice(chunk.get(..room).unwrap_or(&chunk));
                truncated = true;
                break;
            }
            raw.extend_from_slice(&chunk);
        }
        if gzip {
            let (decoded, cut) = inflate_capped(&raw)?;
            raw = decoded;
            truncated |= cut;
        }
        let decoded = String::from_utf8_lossy(&raw);
        let text = if is_html(&mime) { crate::text::html_to_text(&decoded) } else { decoded.into_owned() };
        let (text, cut) = crate::text::finish(&text, MAX_TEXT_CHARS);
        Ok(Fetched { final_url: target.url.to_string(), status, content_type: mime, truncated: truncated || cut, text })
    }
}

/// Inflate `input`, keeping at most `MAX_BODY_BYTES`. The flag says whether the
/// cap stopped it. Output is written in place as the input is consumed, so a
/// small compressed body cannot expand past the cap.
fn inflate_capped(input: &[u8]) -> Result<(Vec<u8>, bool), FetchError> {
    let mut out = Vec::new();
    let mut decoder = flate2::read::GzDecoder::new(input);
    let mut buf = [0_u8; 16 * 1024];
    loop {
        let n = decoder.read(&mut buf).map_err(|_| FetchError::Upstream("the gzip body was malformed"))?;
        if n == 0 {
            return Ok((out, false));
        }
        let room = MAX_BODY_BYTES - out.len();
        if n > room {
            out.extend_from_slice(buf.get(..room).unwrap_or(&buf));
            return Ok((out, true));
        }
        out.extend_from_slice(buf.get(..n).unwrap_or(&buf));
    }
}

const ACCEPT: &str = "text/html,application/xhtml+xml,text/plain,text/markdown,application/json,application/xml,text/xml;q=0.9,*/*;q=0.1";

fn mime_type(content_type: &str) -> String {
    content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase()
}

fn allowed_type(mime: &str) -> bool {
    matches!(mime, "text/html" | "application/xhtml+xml" | "text/plain" | "text/markdown" | "application/json")
        || mime.ends_with("+json")
        || mime.ends_with("+xml")
        || mime.ends_with("/xml")
}

fn is_html(mime: &str) -> bool {
    matches!(mime, "text/html" | "application/xhtml+xml")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::arithmetic_side_effects, missing_docs)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[test]
    fn the_allowlist_takes_the_types_a_reader_can_use() {
        for mime in ["text/html", "application/xhtml+xml", "text/plain", "text/markdown", "application/json", "application/xml", "text/xml", "application/ld+json", "application/rss+xml", "application/atom+xml"] {
            assert!(allowed_type(mime), "{mime}");
        }
        for mime in ["image/png", "application/octet-stream", "application/pdf", "text/csv", "application/zip", "font/woff2", "application/javascript", ""] {
            assert!(!allowed_type(mime), "{mime}");
        }
    }

    #[test]
    fn the_type_is_read_without_its_parameters() {
        assert_eq!(mime_type("text/html; charset=UTF-8"), "text/html");
        assert_eq!(mime_type("  Application/JSON ; x=y"), "application/json");
        assert_eq!(mime_type(""), "");
        assert!(is_html("text/html"));
        assert!(is_html("application/xhtml+xml"));
        assert!(!is_html("text/plain"));
    }

    /// A local server that answers each connection from a queue and records the
    /// request path. Bound to loopback; the policy admits it only through the
    /// test injection point.
    struct Fake {
        addr: std::net::SocketAddr,
        paths: Arc<Mutex<Vec<String>>>,
    }

    impl Fake {
        async fn start(replies: Vec<Vec<u8>>) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let paths = Arc::new(Mutex::new(Vec::new()));
            let seen = Arc::clone(&paths);
            tokio::spawn(async move {
                for reply in replies {
                    let Ok((mut sock, _)) = listener.accept().await else { return };
                    let mut buf = vec![0_u8; 8192];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let path = text.split_whitespace().nth(1).unwrap_or_default().to_owned();
                    seen.lock().unwrap().push(path);
                    let _ = sock.write_all(&reply).await;
                    let _ = sock.shutdown().await;
                }
            });
            Self { addr, paths }
        }

        fn port(&self) -> u16 {
            self.addr.port()
        }

        fn paths(&self) -> Vec<String> {
            self.paths.lock().unwrap().clone()
        }
    }

    fn reply(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {}\r\nConnection: close\r\n\r\n", body.len()).into_bytes();
        out.extend_from_slice(body);
        out
    }

    fn html(body: &str) -> Vec<u8> {
        reply("200 OK", "Content-Type: text/html; charset=utf-8\r\n", body.as_bytes())
    }

    fn fetcher_for(fake: &Fake) -> Fetcher {
        let policy = Policy::allowing(&[format!("127.0.0.1:{}", fake.port()).parse().unwrap()]);
        let mut dns = HashMap::new();
        dns.insert("example.com".to_owned(), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
        Fetcher::with_dns(policy, dns)
    }

    fn url_for(fake: &Fake) -> String {
        format!("http://example.com:{}/page", fake.port())
    }

    #[tokio::test]
    async fn a_page_comes_back_as_text() {
        let fake = Fake::start(vec![html("<title>Hi</title><p>Hello <b>world</b></p>")]).await;
        let got = fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap();
        assert_eq!(got.status, 200);
        assert_eq!(got.content_type, "text/html");
        assert_eq!(got.text, "Title: Hi\n\nHello world");
        assert!(!got.truncated);
        assert!(got.final_url.starts_with("http://example.com:"));
        assert_eq!(fake.paths(), vec!["/page"]);
    }

    #[tokio::test]
    async fn a_hostname_with_one_private_address_is_refused_before_any_connection() {
        let fake = Fake::start(vec![]).await;
        let policy = Policy::allowing(&[format!("127.0.0.1:{}", fake.port()).parse().unwrap()]);
        let mut dns = HashMap::new();
        dns.insert("example.com".to_owned(), vec!["8.8.8.8".parse().unwrap(), "10.1.2.3".parse().unwrap()]);
        let err = Fetcher::with_dns(policy, dns).fetch(&url_for(&fake)).await.unwrap_err();
        assert_eq!(err, FetchError::AddressBlocked);
        assert_eq!(fake.paths(), Vec::<String>::new());
    }

    #[tokio::test]
    async fn a_redirect_to_a_private_address_is_refused() {
        let redirect = reply("302 Found", "Location: http://10.0.0.1/\r\n", b"");
        let fake = Fake::start(vec![redirect]).await;
        let err = fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap_err();
        assert_eq!(err, FetchError::AddressBlocked);
        assert_eq!(fake.paths(), vec!["/page"]);
    }

    #[tokio::test]
    async fn a_redirect_to_an_internal_name_is_refused() {
        let redirect = reply("301 Moved", "Location: http://localhost/\r\n", b"");
        let fake = Fake::start(vec![redirect]).await;
        let err = fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap_err();
        assert_eq!(err.kind(), "url_not_allowed");
    }

    #[tokio::test]
    async fn a_relative_redirect_is_followed_and_bounded() {
        let mut replies = Vec::new();
        for i in 0..MAX_REDIRECTS {
            replies.push(reply("302 Found", &format!("Location: /hop{}\r\n", i + 1), b""));
        }
        replies.push(html("<p>arrived</p>"));
        let fake = Fake::start(replies).await;
        let got = fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap();
        assert_eq!(got.text, "arrived");
        assert_eq!(fake.paths().len(), MAX_REDIRECTS + 1);
        assert_eq!(fake.paths().last().unwrap(), &format!("/hop{MAX_REDIRECTS}"));
    }

    #[tokio::test]
    async fn too_many_redirects_stop() {
        let reply = reply("302 Found", "Location: /again\r\n", b"");
        let fake = Fake::start(vec![reply; MAX_REDIRECTS + 1]).await;
        let err = fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap_err();
        assert_eq!(err, FetchError::TooManyRedirects);
        assert_eq!(fake.paths().len(), MAX_REDIRECTS + 1);
    }

    #[tokio::test]
    async fn a_redirect_without_a_location_is_an_error() {
        let fake = Fake::start(vec![reply("302 Found", "", b"")]).await;
        assert_eq!(fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap_err().kind(), "bad_redirect");
    }

    #[tokio::test]
    async fn a_huge_body_is_cut_and_marked_truncated() {
        let big = "a".repeat(MAX_BODY_BYTES + 4096);
        let fake = Fake::start(vec![reply("200 OK", "Content-Type: text/plain\r\n", big.as_bytes())]).await;
        let got = fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap();
        assert!(got.truncated);
        assert_eq!(got.text.chars().count(), MAX_TEXT_CHARS.min(MAX_BODY_BYTES));
    }

    #[tokio::test]
    async fn a_gzip_body_is_capped_after_decompression() {
        use flate2::Compression;
        use flate2::write::GzEncoder;
        use std::io::Write;
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        // A gzip bomb: a few KiB of compressed input that expands to tens of MiB.
        let block = vec![b'x'; 1024 * 1024];
        for _ in 0..16 {
            enc.write_all(&block).unwrap();
        }
        let compressed = enc.finish().unwrap();
        assert!(compressed.len() < 64 * 1024, "the bomb should be small");
        let fake = Fake::start(vec![reply("200 OK", "Content-Type: text/plain\r\nContent-Encoding: gzip\r\n", &compressed)]).await;
        let got = fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap();
        assert!(got.truncated);
        assert!(got.text.len() <= MAX_TEXT_CHARS);
    }

    #[tokio::test]
    async fn an_encoding_that_is_not_decoded_is_refused() {
        let fake = Fake::start(vec![reply("200 OK", "Content-Type: text/plain\r\nContent-Encoding: br\r\n", b"\x1b\x00")]).await;
        assert_eq!(fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap_err(), FetchError::UnsupportedEncoding);
    }

    #[tokio::test]
    async fn a_binary_content_type_is_refused() {
        let fake = Fake::start(vec![reply("200 OK", "Content-Type: application/pdf\r\n", b"%PDF-1.7")]).await;
        let err = fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap_err();
        assert_eq!(err.kind(), "unsupported_content_type");
    }

    #[tokio::test]
    async fn a_missing_content_type_is_refused() {
        let fake = Fake::start(vec![reply("200 OK", "", b"hi")]).await;
        assert_eq!(fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap_err().kind(), "unsupported_content_type");
    }

    #[tokio::test]
    async fn json_is_passed_through_verbatim() {
        let fake = Fake::start(vec![reply("200 OK", "Content-Type: application/json\r\n", br#"{"a":"<b>not html</b>"}"#)]).await;
        let got = fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap();
        assert_eq!(got.text, r#"{"a":"<b>not html</b>"}"#);
    }

    #[tokio::test]
    async fn a_404_still_returns_the_body_as_data() {
        let fake = Fake::start(vec![reply("404 Not Found", "Content-Type: text/plain\r\n", b"no such page")]).await;
        let got = fetcher_for(&fake).fetch(&url_for(&fake)).await.unwrap();
        assert_eq!(got.status, 404);
        assert_eq!(got.text, "no such page");
    }

    #[tokio::test]
    async fn a_connection_refused_is_a_connect_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let policy = Policy::allowing(&[format!("127.0.0.1:{port}").parse().unwrap()]);
        let mut dns = HashMap::new();
        dns.insert("example.com".to_owned(), vec!["127.0.0.1".parse::<IpAddr>().unwrap()]);
        let err = Fetcher::with_dns(policy, dns).fetch(&format!("http://example.com:{port}/")).await.unwrap_err();
        assert_eq!(err, FetchError::Connect);
    }

    #[tokio::test]
    async fn an_unknown_host_is_a_dns_error() {
        let policy = Policy::allowing(&[]);
        let err = Fetcher::with_dns(policy, HashMap::new()).fetch("http://nowhere.example/").await.unwrap_err();
        assert_eq!(err, FetchError::DnsFailed);
    }
}
