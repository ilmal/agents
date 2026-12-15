//! Control plane: the spawn API, the orchestrator that runs every request
//! through L1 and the semantic guard, the Kubernetes spawner and the
//! Postgres store with its hash-chained audit log.
#![cfg_attr(test, allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, clippy::indexing_slicing))]

pub mod api;
pub mod classifier;
pub mod config;
pub mod follow_up;
pub mod gateway;
pub mod guard_client;
pub mod metrics;
pub mod orchestrator;
pub mod schedule;
pub mod skills;
pub mod skills_snapshot;
pub mod spawner;
pub mod store;
