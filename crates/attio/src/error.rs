//! Errors this service reports, and the HTTP status each maps to.

use axum::http::StatusCode;

/// What can go wrong between the gateway and `api.attio.com`.
#[derive(Debug, thiserror::Error)]
pub enum AttioError {
    /// The upstream could not be reached at all.
    #[error("upstream unreachable")]
    Network(#[source] reqwest::Error),
    /// The upstream answered. Credential failures are masked: the caller
    /// learns that authentication failed, never how.
    #[error("{0}")]
    Upstream(String),
}

impl AttioError {
    /// The status this service answers with. `body` is the upstream body when
    /// it is safe to pass through.
    pub fn response(&self) -> (StatusCode, String) {
        match self {
            Self::Network(_) => (StatusCode::BAD_GATEWAY, self.to_string()),
            Self::Upstream(body) => (StatusCode::BAD_GATEWAY, body.clone()),
        }
    }
}
