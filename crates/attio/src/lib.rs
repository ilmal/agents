//! `agents-attio`: the read-only Attio door for agents.
//!
//! Agent pods have no internet and the gateway holds no Attio key. This
//! service sits in between: the gateway calls it with its own bearer token,
//! and it alone holds the Attio API key. It can only ever issue GETs against
//! one fixed upstream host with no redirects, and everything an agent may
//! send (ids, windows, limits) is validated before it reaches the URL.
//!
//! - `POST /v1/meetings` `{days, limit}` → trimmed meetings that ended in the
//!   window.
//! - `POST /v1/transcript` `{meeting_id, max_chars}` → the call recordings of
//!   one meeting with their transcript segments as timestamped lines.
//! - `POST /v1/notes` `{parent_object, parent_record_id, limit}` → notes on a
//!   record, plaintext only.
//! - `GET /healthz`: open.
//!
//! Responses are trimmed on purpose: a transcript is the fat thing in a
//! meeting, and the agent's token budget is small. What is dropped is never
//! smuggled back in via another field.

mod attio;
mod error;
mod server;
mod trim;

pub use server::{Settings, app, MAX_REQUEST_BODY};
