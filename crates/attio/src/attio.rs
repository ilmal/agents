//! The Attio client: GET-only against one fixed host, no redirects.

use std::time::Duration;

use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::AttioError;
use crate::trim;

/// The only host this service will ever talk to.
pub const BASE_URL: &str = "https://api.attio.com";

/// Per-request upstream timeout.
const TIMEOUT: Duration = Duration::from_secs(30);
/// Page size requested from the list endpoints.
const PAGE: usize = 20;
/// Most pages fetched for one call: at `PAGE` per page this bounds a single
/// tool result to 60 meetings or notes.
const MAX_PAGES: usize = 3;
/// Longest single note body kept.
const MAX_NOTE_CHARS: usize = 4_000;

/// A read-only Attio client. The key is never logged and never leaves this
/// process except in the Authorization header to one fixed base URL
/// ([`BASE_URL`] in production).
pub struct Client {
    http: reqwest::Client,
    key: String,
    base: String,
}

impl Client {
    /// Build from the Attio API key. Redirects are off: a redirect can never
    /// move the key to another host.
    ///
    /// # Errors
    /// When the HTTP client cannot be built.
    pub fn new(key: &str) -> Result<Self, AttioError> {
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(TIMEOUT)
            .build()
            .map_err(AttioError::Network)?;
        Ok(Self { http, key: key.to_owned(), base: BASE_URL.to_owned() })
    }

    /// Test-only: the same client pointed at a local stub.
    #[cfg(test)]
    pub fn for_tests(base: &str, key: &str) -> Self {
        Self {
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(TIMEOUT)
                .build()
                .unwrap_or_else(|_| unreachable!("the test client always builds")),
            key: key.to_owned(),
            base: base.to_owned(),
        }
    }

    /// One GET, with the key attached and the status/body mapped.
    async fn get(&self, path: &str, query: &[(&str, &str)]) -> Result<Value, AttioError> {
        let base = self.base_path(path);
        let mut url = reqwest::Url::parse(&base).map_err(|_| AttioError::Upstream("internal: bad request URL".into()))?;
        for (k, v) in query {
            url.query_pairs_mut().append_pair(k, v);
        }
        let span = tracing::info_span!("attio-get", path);
        let _ = span.enter();
        let rq = self.http.get(url.clone()).bearer_auth(&self.key);
        let resp = match tokio::time::timeout(TIMEOUT, rq.send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => return Err(AttioError::Network(e)),
            Err(_) => return Err(AttioError::Upstream("upstream timed out".into())),
        };
        let status = resp.status();
        let body = resp.text().await.map_err(AttioError::Network)?;
        if status.as_u16() == 401 || status.as_u16() == 403 {
            tracing::info!(status = status.as_u16(), "upstream rejected the credential");
            return Err(AttioError::Upstream("upstream rejected the credential".into()));
        }
        if status.as_u16() == 429 {
            return Err(AttioError::Upstream("upstream rate-limited; try fewer or later".into()));
        }
        if !status.is_success() {
            tracing::info!(status = status.as_u16(), "upstream error");
            let clipped = trim::clip_str(&body, 200);
            let shown = if status.as_u16() == 404 {
                format!("not found upstream (check the id): {clipped}")
            } else {
                format!("upstream answered {}: {}", status.as_u16(), clipped)
            };
            return Err(AttioError::Upstream(shown));
        }
        serde_json::from_str(&body).map_err(|e| AttioError::Upstream(format!("upstream body was not JSON: {e}")))
    }

    fn base_path(&self, path: &str) -> String {
        format!("{}{path}", self.base)
    }

    /// Meetings that ended in the last `days` days, trimmed.
    ///
    /// # Errors
    /// Upstream failures; a body that is not the expected shape.
    pub async fn meetings(&self, days: u32, limit: u32) -> Result<Value, AttioError> {
        let now = OffsetDateTime::now_utc();
        let ends_from = (now - time::Duration::days(i64::from(days)))
            .format(&Rfc3339)
            .map_err(|e| AttioError::Upstream(format!("internal: {e}")))?;
        let starts_before = now
            .format(&Rfc3339)
            .map_err(|e| AttioError::Upstream(format!("internal: {e}")))?;
        let want = usize::try_from(limit.clamp(1, 50)).unwrap_or(50);
        let mut out: Vec<Value> = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let query: Vec<(&str, &str)> = match &cursor {
                Some(c) => vec![("ends_from", ends_from.as_str()), ("starts_before", starts_before.as_str()), ("limit", "20"), ("cursor", c.as_str())],
                None => vec![("ends_from", ends_from.as_str()), ("starts_before", starts_before.as_str()), ("limit", "20")],
            };
            let page = self.get("/v2/meetings", &query).await?;
            let Some(items) = page.get("data").and_then(Value::as_array) else {
                return Err(AttioError::Upstream("upstream body had no data array".into()));
            };
            for item in items {
                out.push(shape_meeting(item));
                if out.len() >= want {
                    break;
                }
            }
            cursor = page
                .pointer("/pagination/next_cursor")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let done = out.len() >= want || cursor.is_none() || items.len() < PAGE;
            if done {
                break;
            }
        }
        Ok(json!({ "meetings": out, "count": out.len(), "window_days": days }))
    }

    /// Transcript segments of a meeting's call recordings, as timestamped
    /// lines. At most `max_chars` per recording; `truncated` says when a
    /// transcript did not fit.
    ///
    /// # Errors
    /// Upstream failures; a body that is not the expected shape.
    pub async fn transcript(&self, meeting_id: &str, max_chars: usize) -> Result<Value, AttioError> {
        let path = format!("/v2/meetings/{meeting_id}/call_recordings");
        let list = self.get(&path, &[("limit", "20")]).await?;
        let Some(items) = list.get("data").and_then(Value::as_array) else {
            return Err(AttioError::Upstream("upstream body had no data array".into()));
        };
        let mut out: Vec<Value> = Vec::new();
        for item in items.iter().take(3) {
            let Some(rec_id) = recording_id(item) else { continue };
            let detail_path = format!("/v2/meetings/{meeting_id}/call_recordings/{rec_id}");
            let detail = self.get(&detail_path, &[]).await?;
            let status = detail.get("status").and_then(Value::as_str).unwrap_or("unknown").to_owned();
            let web_url = detail.get("web_url").and_then(Value::as_str).unwrap_or("").to_owned();
            let segments = detail.pointer("/transcript/segments").and_then(Value::as_array);
            let (mut lines, mut chars) = (Vec::new(), 0_usize);
            let mut truncated = false;
            if let Some(segments) = segments {
                for segment in segments {
                    let speech = segment.get("speech").and_then(Value::as_str).unwrap_or("");
                    let speaker = speaker_name(segment.get("speaker"));
                    let secs = segment.get("start_time").and_then(Value::as_f64).unwrap_or(0.0);
                    let line = format!("[{}] {}: {}", stamp(secs), speaker, speech);
                    if chars + line.chars().count() > max_chars {
                        truncated = true;
                        break;
                    }
                    chars += line.chars().count();
                    lines.push(line);
                }
            } else if let Some(raw) = detail.pointer("/transcript/raw_transcript").and_then(Value::as_str) {
                let clipped = trim::clip_str(raw, max_chars);
                truncated = raw.chars().count() > max_chars;
                lines.push(clipped);
            }
            out.push(json!({
                "recording_id": rec_id,
                "status": status,
                "web_url": web_url,
                "transcript": lines.join("\n"),
                "segments_kept": lines.len(),
                "segments_total": segments.map_or(usize::from(!lines.is_empty()), Vec::len),
                "truncated": truncated,
            }));
        }
        Ok(json!({ "meeting_id": meeting_id, "recordings": out }))
    }

    /// Notes on one record, plaintext only.
    ///
    /// # Errors
    /// Upstream failures; a body that is not the expected shape.
    pub async fn notes(&self, parent_object: &str, parent_record_id: &str, limit: u32) -> Result<Value, AttioError> {
        let want = limit.clamp(1, 20).to_string();
        let page = self
            .get("/v2/notes", &[("parent_object", parent_object), ("parent_record_id", parent_record_id), ("limit", want.as_str())])
            .await?;
        let Some(items) = page.get("data").and_then(Value::as_array) else {
            return Err(AttioError::Upstream("upstream body had no data array".into()));
        };
        let keys = ["title", "meeting_id", "content_plaintext", "created_at"];
        let out: Vec<Value> = items
            .iter()
            .take(usize::try_from(limit.clamp(1, 20)).unwrap_or(20))
            .map(|item| {
                let mut shaped = trim::pick(item, &keys, MAX_NOTE_CHARS);
                if let Some(obj) = shaped.as_object_mut() {
                    obj.insert("note_id".into(), Value::String(nested_id(item.get("id"), "note_id")));
                }
                shaped
            })
            .collect();
        Ok(json!({ "notes": out, "count": out.len() }))
    }
}

/// A meeting as the agent should see it: flat `meeting_id` (the id the
/// transcript tool takes), title, when, who, linked records, notes.
fn shape_meeting(item: &Value) -> Value {
    let participants: Vec<Value> = item
        .get("participants")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |ps| {
            ps.iter()
                .take(12)
                .map(|p| {
                    json!({
                        "name": p.get("name").cloned().unwrap_or(Value::Null),
                        "email": p.get("email_address").cloned().unwrap_or(Value::Null),
                        "status": p.get("status").cloned().unwrap_or(Value::Null),
                        "organizer": p.get("is_organizer").and_then(Value::as_bool).unwrap_or(false),
                    })
                })
                .collect()
        });
    let linked: Vec<Value> = item
        .get("linked_records")
        .and_then(Value::as_array)
        .map_or_else(Vec::new, |ls| {
            ls.iter()
                .take(10)
                .map(|l| {
                    json!({
                        "object_slug": l.get("object_slug").cloned().unwrap_or(Value::Null),
                        "record_id": l.get("record_id").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        });
    let when = |key: &str| {
        item.get(key)
            .and_then(|v| v.get("datetime").or_else(|| v.get("date")))
            .cloned()
            .unwrap_or(Value::Null)
    };
    json!({
        "meeting_id": nested_id(item.get("id"), "meeting_id"),
        "title": item.get("title").cloned().unwrap_or(Value::Null),
        "description": item.get("description").cloned().unwrap_or(Value::Null),
        "start": when("start"),
        "end": when("end"),
        "participants": participants,
        "linked_records": linked,
    })
}

/// The inner id of a `<object>_id` id object (`{workspace_id, meeting_id}`),
/// or the string itself when the API already sent a flat id.
fn nested_id(id: Option<&Value>, field: &str) -> String {
    let Some(id) = id else { return String::new() };
    if let Some(s) = id.as_str() {
        return s.to_owned();
    }
    id.get(field).and_then(Value::as_str).unwrap_or("").to_owned()
}

/// The speaker of a transcript segment: `{name}` per the spec, or a bare
/// string if the API ever flattens it.
fn speaker_name(speaker: Option<&Value>) -> String {
    let Some(speaker) = speaker else { return "?".into() };
    if let Some(s) = speaker.as_str() {
        return s.to_owned();
    }
    speaker.get("name").and_then(Value::as_str).unwrap_or("?").to_owned()
}

/// The recording id from a list item, wherever the API puts it: a flat id, or
/// an object with `call_recording_id` / `id` inside.
fn recording_id(item: &Value) -> Option<String> {
    let id = item.get("id")?;
    if let Some(s) = id.as_str() {
        return Some(s.to_owned());
    }
    for key in ["call_recording_id", "recording_id", "id"] {
        if let Some(s) = id.get(key).and_then(Value::as_str) {
            return Some(s.to_owned());
        }
    }
    None
}

/// Seconds from recording start to `[hh:mm:ss]`.
fn stamp(secs: f64) -> String {
    let t = if secs.is_finite() && secs > 0.0 { secs } else { 0.0 };
    format!(
        "{:0>2}:{:0>2}:{:0>2}",
        (t / 3600.0).floor(),
        ((t % 3600.0) / 60.0).floor(),
        (t % 60.0).floor()
    )
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, missing_docs)]
mod tests {
    use super::*;

    fn client_for(base: &str) -> Client {
        Client::for_tests(base, "test-key")
    }

    /// An in-process Attio stub: one axum server on an ephemeral port.
    async fn stub(routes: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, routes).await;
        });
        (format!("http://{addr}"), handle)
    }

    fn meeting(id: &str, title: &str) -> Value {
        json!({
            "id": {"workspace_id": "14beef7a-99f7-4534-a87e-70b564330a4c", "meeting_id": id},
            "title": title,
            "description": "d",
            "start": {"datetime": "2026-12-15T10:00:00Z", "timezone": "Europe/Stockholm"},
            "end": {"datetime": "2026-12-15T11:00:00Z", "timezone": "Europe/Stockholm"},
            "participants": [{"name": "A", "email_address": "a@x", "status": "accepted", "is_organizer": true}, {"name": "B", "email_address": "b@y", "status": "accepted", "is_organizer": false}],
            "linked_records": [{"object_slug": "people", "object_id": "o", "record_id": "r"}],
            "created_at": "2026-12-15T09:00:00Z",
            "created_by_actor": {"type": "workspace-member"},
            "secret_fat_field": "x".repeat(5000)
        })
    }

    #[tokio::test]
    async fn meetings_are_trimmed_and_paginated() {
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = calls.clone();
        let routes = axum::Router::new().route(
            "/v2/meetings",
            axum::routing::get(move |headers: axum::http::HeaderMap, q: axum::extract::Query<std::collections::HashMap<String, String>>| async move {
                assert_eq!(headers.get("Authorization").and_then(|v| v.to_str().ok()), Some("Bearer test-key"));
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let data = if q.get("cursor").map(String::as_str) == Some("two") {
                    vec![meeting("m2", "Second")]
                } else {
                    (0..20).map(|i| meeting(&format!("m{i:02}"), "Weekly demo")).collect::<Vec<_>>()
                };
                let cursor = if q.get("cursor").map(String::as_str) == Some("two") { Value::Null } else { json!("two") };
                axum::Json(json!({"data": data, "pagination": {"next_cursor": cursor}}))
            }),
        );
        let (base, handle) = stub(routes).await;
        let out = client_for(&base).meetings(7, 21).await.unwrap();
        let meetings = out.get("meetings").and_then(Value::as_array).unwrap();
        assert_eq!(meetings.len(), 21);
        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 2);
        // The meeting is reshaped to the fixed fields: flat id, no fat extras.
        let first = &meetings[0];
        assert_eq!(first.get("meeting_id"), Some(&json!("m00")));
        assert!(first.get("secret_fat_field").is_none());
        assert_eq!(first.pointer("/start"), Some(&json!("2026-12-15T10:00:00Z")));
        handle.abort();
    }

    #[tokio::test]
    async fn transcript_is_timestamped_lines_and_reports_truncation() {
        let routes = axum::Router::new()
            .route(
                "/v2/meetings/m1/call_recordings",
                axum::routing::get(|| async {
                    axum::Json(json!({"data": [{"id": {"call_recording_id": "rec1", "meeting_id": "m1"}, "status": "completed"}]}))
                }),
            )
            .route(
                "/v2/meetings/m1/call_recordings/rec1",
                axum::routing::get(|| async {
                    let segments: Vec<Value> = (0..500)
                        .map(|i| json!({"speech": format!("point number {i} about the product"), "start_time": f64::from(i) * 2.0, "end_time": f64::from(i) * 2.0 + 1.0, "speaker": {"name": "Nils"}}))
                        .collect();
                    axum::Json(json!({"id": {"call_recording_id": "rec1"}, "status": "completed", "web_url": "https://x", "transcript": {"segments": segments, "raw_transcript": "fat"}}))
                }),
            );
        let (base, handle) = stub(routes).await;
        let out = client_for(&base).transcript("m1", 2_000).await.unwrap();
        let rec = &out.get("recordings").and_then(Value::as_array).unwrap()[0];
        let text = rec.get("transcript").and_then(Value::as_str).unwrap();
        assert!(text.contains("[00:00:00] Nils: point number 0"));
        assert_eq!(rec.get("truncated"), Some(&json!(true)));
        assert!(!text.contains("raw"));
        handle.abort();
    }

    #[tokio::test]
    async fn notes_keep_only_the_useful_keys() {
        let routes = axum::Router::new().route(
            "/v2/notes",
            axum::routing::get(|q: axum::extract::Query<std::collections::HashMap<String, String>>| async move {
                assert_eq!(q.get("parent_object").map(String::as_str), Some("meetings"));
                assert_eq!(q.get("parent_record_id").map(String::as_str), Some("m1"));
                axum::Json(json!({"data": [{
                    "id": "n1", "title": "Demo notes", "meeting_id": "m1",
                    "content_plaintext": "wants feature x ".repeat(800),
                    "timeline_events": [{"fat": true}], "created_at": "2026-12-15T12:00:00Z"
                }]}))
            }),
        );
        let (base, handle) = stub(routes).await;
        let out = client_for(&base).notes("meetings", "m1", 10).await.unwrap();
        let note = &out.get("notes").and_then(Value::as_array).unwrap()[0];
        assert!(note.get("content_plaintext").and_then(Value::as_str).unwrap().ends_with("…"));
        assert!(note.get("timeline_events").is_none());
        assert_eq!(note.get("meeting_id"), Some(&json!("m1")));
        handle.abort();
    }

    #[tokio::test]
    async fn credential_failures_are_masked() {
        let routes = axum::Router::new().route(
            "/v2/meetings",
            axum::routing::get(|| async { (axum::http::StatusCode::UNAUTHORIZED, "Bearer realm=attio, scope=meeting:read") }),
        );
        let (base, handle) = stub(routes).await;
        let e = client_for(&base).meetings(7, 5).await.unwrap_err();
        assert!(e.to_string().contains("rejected the credential"));
        assert!(!e.to_string().contains("scope"));
        handle.abort();
    }

    #[tokio::test]
    async fn upstream_404_names_the_check() {
        let routes = axum::Router::new()
            .route("/v2/meetings/bad/call_recordings", axum::routing::get(|| async { (axum::http::StatusCode::NOT_FOUND, "nope") }));
        let (base, handle) = stub(routes).await;
        let e = client_for(&base).transcript("bad", 1_000).await.unwrap_err();
        assert!(e.to_string().contains("not found upstream"));
        handle.abort();
    }
}
