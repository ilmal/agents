//! The `SearXNG` adapter: one JSON search, results stripped to title, URL and
//! snippet. The text of a result is untrusted data like any fetched page.

use std::time::Duration;

use serde::Deserialize;

use crate::error::FetchError;
use crate::text;

const MAX_RESULTS: usize = 10;
const MAX_TITLE_CHARS: usize = 200;
const MAX_SNIPPET_CHARS: usize = 500;
const TIMEOUT: Duration = Duration::from_secs(10);
const SEARCH_ATTEMPTS: usize = 3;
const RETRY_PAUSE: Duration = Duration::from_secs(3);

/// One search hit, as the model sees it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub(crate) struct Hit {
    pub(crate) title: String,
    pub(crate) url: String,
    pub(crate) snippet: String,
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    results: Vec<Raw>,
}

#[derive(Deserialize)]
struct Raw {
    #[serde(default)]
    title: String,
    #[serde(default)]
    url: String,
    #[serde(default)]
    content: String,
}

/// A `SearXNG` instance reached over a fixed URL; the query is the only input.
pub(crate) struct Search {
    base: String,
    http: reqwest::Client,
}

impl Search {
    pub(crate) fn new(base: Option<String>) -> Result<Option<Self>, FetchError> {
        let Some(base) = base else { return Ok(None) };
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(TIMEOUT)
            .user_agent("agents-fetcher/0.1")
            .build()
            .map_err(|_| FetchError::Internal)?;
        Ok(Some(Self { base: base.trim_end_matches('/').to_owned(), http }))
    }

    /// Search, at most `limit` results (1..=10).
    ///
    /// A search engine upstream rate-limits per IP, and `SearXNG` merges
    /// several; a moment of throttling on all of them comes back as an empty
    /// result set. That is not an answer, so it is retried before it is
    /// returned, with a short pause — the model cannot tell "no page matches"
    /// from "try again later", and returning nothing taught it the wrong thing.
    pub(crate) async fn search(&self, query: &str, limit: usize) -> Result<Vec<Hit>, FetchError> {
        let limit = limit.clamp(1, MAX_RESULTS);
        for attempt in 0..SEARCH_ATTEMPTS {
            if attempt > 0 {
                tokio::time::sleep(RETRY_PAUSE).await;
            }
            let hits = self.once(query, limit).await?;
            if !hits.is_empty() {
                return Ok(hits);
            }
        }
        Err(FetchError::Upstream("no search engine answered just now; try again in a minute"))
    }

    async fn once(&self, query: &str, limit: usize) -> Result<Vec<Hit>, FetchError> {
        let mut url = url::Url::parse(&format!("{}/search", self.base)).map_err(|_| FetchError::Internal)?;
        url.query_pairs_mut().append_pair("q", query).append_pair("format", "json").append_pair("safesearch", "1");
        let response = self.http.get(url).send().await;
        let body = match response {
            Ok(r) if r.status().is_success() => r.bytes().await.map_err(|_| FetchError::Upstream("the search reply stopped early"))?,
            Ok(r) => {
                let code = r.status().as_u16();
                return Err(FetchError::Upstream(if code == 429 { "throttled" } else { "the search service answered an error" }));
            }
            Err(e) if e.is_timeout() => return Err(FetchError::Timeout),
            Err(_) => return Err(FetchError::Upstream("the search service could not be reached")),
        };
        // Results exist but none survived the URL filter: not a throttle.
        if let Ok(hits) = parse(&body, limit)
            && !hits.is_empty()
        {
            return Ok(hits);
        }
        parse(&body, limit)
    }
}

/// Read a `SearXNG` reply. A malformed reply is a failure, not an empty list.
fn parse(body: &[u8], limit: usize) -> Result<Vec<Hit>, FetchError> {
    // An empty body is a failure; a body that is JSON but not an object is not.
    if body.iter().all(u8::is_ascii_whitespace) {
        return Err(FetchError::Upstream("the search reply was not SearXNG JSON"));
    }
    // A struct deserialises from a JSON array too, so the object check is explicit.
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| FetchError::Upstream("the search reply was not SearXNG JSON"))?;
    if !value.is_object() {
        return Err(FetchError::Upstream("the search reply was not SearXNG JSON"));
    }
    let env: Envelope = serde_json::from_value(value).map_err(|_| FetchError::Upstream("the search reply was not SearXNG JSON"))?;
    let limit = limit.clamp(1, MAX_RESULTS);
    let mut out = Vec::new();
    for r in env.results {
        let url = r.url.trim().to_owned();
        if url.is_empty() {
            continue;
        }
        let title = text::inline(&r.title, MAX_TITLE_CHARS);
        let snippet = text::inline(&r.content, MAX_SNIPPET_CHARS);
        out.push(Hit { title, url, snippet });
        if out.len() == limit {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]
mod tests {
    use super::*;

    #[test]
    fn a_normal_reply_becomes_hits() {
        let body = br#"{"query":"rust","results":[
            {"title":"Rust &amp; Cargo","url":"https://doc.rust-lang.org/","content":"The <b>book</b>","engine":"x"},
            {"title":"Second","url":"  https://example.com/a  ","content":"","infoboxes":[]}
        ]}"#;
        let hits = parse(body, 10).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].title, "Rust & Cargo");
        assert_eq!(hits[0].url, "https://doc.rust-lang.org/");
        assert_eq!(hits[0].snippet, "The book");
        assert_eq!(hits[1].url, "https://example.com/a");
        assert_eq!(hits[1].snippet, "");
    }

    #[test]
    fn the_limit_and_missing_fields_are_respected() {
        let body = br#"{"results":[{"url":"u1"},{"url":"u2"},{"url":"u3"},{"title":"no url"}]}"#;
        let hits = parse(body, 2).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].title, "");
        let zero = parse(body, 0).unwrap();
        assert_eq!(zero.len(), 1, "a zero limit still clamps to one");
        let empty = parse(br#"{"results":[]}"#, 5).unwrap();
        assert_eq!(empty.len(), 0);
        let no_results_key = parse(b"{}", 5).unwrap();
        assert_eq!(no_results_key.len(), 0);
    }

    #[test]
    fn long_text_is_capped_and_markup_stripped() {
        let long = "x".repeat(2000);
        let body = format!(r#"{{"results":[{{"title":"{long}","url":"u","content":"{long}"}}]}}"#);
        let hits = parse(body.as_bytes(), 10).unwrap();
        assert_eq!(hits[0].title.chars().count(), MAX_TITLE_CHARS);
        assert_eq!(hits[0].snippet.chars().count(), MAX_SNIPPET_CHARS);
    }

    #[test]
    fn malformed_replies_are_failures() {
        for bad in [&b""[..], b"not json", b"[]", b"{\"results\":\"x\"}", b"{\"results\":[1,2]}"] {
            assert!(parse(bad, 10).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }
}
