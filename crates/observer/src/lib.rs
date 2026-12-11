//! `agents-observer`: the read-only facts a monitoring agent reasons about.
//!
//! It is deliberately *not* a shell and not a general-purpose fetcher. Every
//! answer comes from one of a small set of named checks the operator has
//! configured; an agent chooses a check, never a URL or a command. The service
//! runs under its own `ServiceAccount` with read-only cluster access, so even a
//! hijacked agent that calls it can only learn what the operator already chose
//! to expose — it cannot enumerate secrets, exec into pods, or change anything.
//!
//! One route, `POST /v1/check {"check": "<name>"}`, returning JSON. A check that
//! is not configured is refused; a check that runs and finds trouble returns
//! that trouble as data, never as an error.

mod checks;
mod config;

pub use checks::CheckConfig;
pub use config::Settings;
pub use server::{MAX_REQUEST_BODY, app};

mod server;
