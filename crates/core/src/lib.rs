//! Core of the restricted agent system: the domain model, Layer 1
//! deterministic policy, how L1 and the semantic guard combine, the
//! Kubernetes manifest renderer and the hash-chained audit log.
//!
//! Everything here is pure (no I/O), so every security rule has a test.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing))]

pub mod audit;
pub mod guard;
pub mod ids;
pub mod model;
pub mod net;
pub mod policy;
pub mod render;
pub mod safe_cmd;
