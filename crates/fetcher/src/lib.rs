//! `agents-fetcher`: the web door for research agents.
//!
//! Agent pods have no internet. This service is the only pod that does, and it
//! is given a narrow job: fetch one public page as text, or run one search.
//! It holds no Secret and no Kubernetes token, and every address it would
//! connect to is checked against a fixed policy that no environment variable
//! can relax.
//!
//! - `POST /v1/fetch` `{url}` → `{final_url, status, content_type, truncated, text}`.
//! - `POST /v1/search` `{query, limit}` → `{results: [{title, url, snippet}]}`.
//! - `GET /healthz`: open.
//!
//! Everything fetched is untrusted data. The text goes back verbatim (minus
//! markup) and is never parsed, rendered or acted on here.
//!

mod error;
mod fetch;
mod net;
mod search;
mod server;
mod text;


pub use server::{Settings, app, MAX_REQUEST_BODY};
