//! The one outbound connection: the control API. This process holds no
//! credential of its own; every call carries the caller's own `Authorization`
//! header, unchanged, so control stays the only authority on who they are.

use std::fmt;
use std::time::Duration;

use axum::http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderValue, Method};

/// Largest control reply this door will relay, in bytes.
pub const MAX_REPLY_BYTES: usize = 1024 * 1024;

/// One request to control: a method, a path built from validated parts, an optional JSON body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    /// HTTP method.
    pub method: Method,
    /// Absolute path on the control API.
    pub path: String,
    /// JSON body for a POST.
    pub body: Option<Vec<u8>>,
}

/// What control answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// HTTP status.
    pub status: u16,
    /// Body as text.
    pub body: String,
}

impl Reply {
    /// A 2xx answer.
    #[must_use]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
}

/// Why control could not be asked, or its answer not relayed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamError {
    /// Connection refused, reset or otherwise failed.
    Unreachable,
    /// No answer in time.
    TimedOut,
    /// The answer was larger than [`MAX_REPLY_BYTES`].
    TooLarge,
}

impl fmt::Display for UpstreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreachable => "the control plane could not be reached",
            Self::TimedOut => "the control plane did not answer in time",
            Self::TooLarge => "the control plane's answer is larger than this door will relay",
        })
    }
}

/// A client for the control API.
pub struct Control {
    base: String,
    http: reqwest::Client,
}

impl Control {
    /// `url` is the control API's base, e.g. `http://control.agents-system.svc:8080`.
    pub fn new(url: &str) -> Result<Self, String> {
        let base = url.trim_end_matches('/').to_owned();
        let parsed = reqwest::Url::parse(&base).map_err(|e| format!("CONTROL_URL: {e}"))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err("CONTROL_URL: must be an http(s) URL with a host".into());
        }
        if parsed.query().is_some() || parsed.fragment().is_some() || (parsed.path() != "/" && !parsed.path().is_empty()) {
            return Err("CONTROL_URL: must be a bare origin, without path, query or fragment".into());
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err("CONTROL_URL: must not carry credentials".into());
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .connect_timeout(Duration::from_secs(5))
            // The caller's token must go to the configured control plane and nowhere else.
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent("agents-mcp")
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Self { base, http })
    }

    /// Send `call` with the caller's `Authorization` header value as it arrived.
    pub async fn send(&self, auth: &HeaderValue, call: &Call) -> Result<Reply, UpstreamError> {
        let mut token = auth.clone();
        token.set_sensitive(true);
        let mut rq = self
            .http
            .request(call.method.clone(), format!("{}{}", self.base, call.path))
            .header(AUTHORIZATION, token)
            .header(ACCEPT, "application/json");
        if let Some(body) = &call.body {
            rq = rq.header(CONTENT_TYPE, "application/json").body(body.clone());
        }
        let mut resp = rq.send().await.map_err(|e| failed(&e))?;
        if resp.content_length().is_some_and(over_limit) {
            return Err(UpstreamError::TooLarge);
        }
        let status = resp.status().as_u16();
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| failed(&e))? {
            if body.len().saturating_add(chunk.len()) > MAX_REPLY_BYTES {
                return Err(UpstreamError::TooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply { status, body: String::from_utf8_lossy(&body).into_owned() })
    }
}

fn over_limit(declared: u64) -> bool {
    !usize::try_from(declared).is_ok_and(|n| n <= MAX_REPLY_BYTES)
}

fn failed(e: &reqwest::Error) -> UpstreamError {
    tracing::warn!(error = %e, "control request failed");
    if e.is_timeout() { UpstreamError::TimedOut } else { UpstreamError::Unreachable }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_url_must_be_a_bare_http_origin() {
        for good in ["http://control.agents-system.svc:8080", "http://control:8080/", "https://control.example"] {
            assert!(Control::new(good).is_ok(), "{good}");
        }
        for bad in [
            "",
            "control:8080",
            "ftp://control",
            "http://control/v1",
            "http://control?x=1",
            "http://control#x",
            "http://user:pw@control",
            "file:///etc/passwd",
        ] {
            assert!(Control::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn declared_sizes_over_the_cap_are_refused() {
        assert!(!over_limit(0));
        assert!(!over_limit(MAX_REPLY_BYTES.try_into().unwrap()));
        assert!(over_limit(u64::try_from(MAX_REPLY_BYTES).unwrap() + 1));
        assert!(over_limit(u64::MAX));
    }
}
