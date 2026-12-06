//! Ways a fetch ends without a page. Each has a stable `kind` the agent can act
//! on and an HTTP status the API returns.

use axum::http::StatusCode;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FetchError {
    #[error("not a valid URL: {0}")]
    InvalidUrl(&'static str),
    #[error("URL not allowed: {0}")]
    NotAllowed(&'static str),
    #[error("the host resolves to an address this service will not connect to")]
    AddressBlocked,
    #[error("the host name did not resolve")]
    DnsFailed,
    #[error("could not connect (connection refused, unreachable or TLS failure)")]
    Connect,
    #[error("the request took too long")]
    Timeout,
    #[error("too many redirects")]
    TooManyRedirects,
    #[error("unusable redirect: {0}")]
    BadRedirect(&'static str),
    #[error("content type {0:?} is not supported; supported: text/html, application/xhtml+xml, text/plain, text/markdown, application/json, xml types")]
    UnsupportedContentType(String),
    #[error("the server sent a content encoding this service does not decode; only identity and gzip are supported")]
    UnsupportedEncoding,
    #[error("the request failed: {0}")]
    Upstream(&'static str),
    #[error("search is not configured")]
    SearchUnavailable,
    #[error("internal error")]
    Internal,
}

impl FetchError {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Self::InvalidUrl(_) => "invalid_url",
            Self::NotAllowed(_) => "url_not_allowed",
            Self::AddressBlocked => "address_blocked",
            Self::DnsFailed => "dns_failed",
            Self::Connect => "connect_failed",
            Self::Timeout => "timeout",
            Self::TooManyRedirects => "too_many_redirects",
            Self::BadRedirect(_) => "bad_redirect",
            Self::UnsupportedContentType(_) => "unsupported_content_type",
            Self::UnsupportedEncoding => "unsupported_encoding",
            Self::Upstream(_) => "request_failed",
            Self::SearchUnavailable => "search_unavailable",
            Self::Internal => "internal",
        }
    }

    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Self::InvalidUrl(_) | Self::NotAllowed(_) | Self::AddressBlocked | Self::DnsFailed => StatusCode::BAD_REQUEST,
            Self::UnsupportedContentType(_) | Self::UnsupportedEncoding => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
            Self::TooManyRedirects | Self::BadRedirect(_) | Self::Connect | Self::Upstream(_) => StatusCode::BAD_GATEWAY,
            Self::SearchUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}
