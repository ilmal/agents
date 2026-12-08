//! `agents-workstation`: run one shell command in a sandboxed pod, on behalf of
//! an agent, and report what happened.
//!
//! It is the only component with a shell and the only one with internet egress
//! outside the fetcher. The pod it runs in is the boundary: gVisor, a read-only
//! root filesystem, every capability dropped, no Kubernetes token, and egress
//! to the public internet with every private, tailnet and cluster range
//! excluded. Nothing here can widen that.
//!
//! The gateway decides *whether* a command runs (L1, the semantic judge, and a
//! person for the highest tier); this service only decides *how* it runs —
//! bounded time, bounded output, no stdin, its own process group so a timeout
//! takes children with it.

mod run;

pub use run::{Limits, RunError, RunOutput, run};
pub use server::{MAX_REQUEST_BODY, Settings, app};

mod server;
