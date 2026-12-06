//! An MCP integration may never be an operator: the config refuses to load
//! one that holds `spawn:*`, `approve:*` or `manage:all`, however it is named.
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic, missing_docs)]

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use agents_control::config::{Config, ConfigError};

const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

/// The public example config with its callers replaced by one caller.
fn load_with(id: &str, kind: &str, scopes: &str) -> Result<Config, ConfigError> {
    static N: AtomicUsize = AtomicUsize::new(0);
    let example = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/control.yaml")).unwrap();
    let head = example.split("\ncallers:").next().unwrap();
    let yaml = format!(
        "{head}\ncallers:\n  - id: {id}\n    kind: {kind}\n    token_sha256: {HASH_A}\n    scopes: {scopes}\n    policy: {{ templates: [docs-summarizer], max_spawns_per_hour: 5, max_running: 1 }}\n  - id: user:other\n    kind: user\n    token_sha256: {HASH_B}\n    scopes: [\"spawn:*\", \"approve:critical\"]\n    policy: {{ templates: any, max_spawns_per_hour: 5, max_running: 1 }}\n"
    );
    let path = std::env::temp_dir().join(format!("agents-mcp-callers-{}-{}.yaml", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::write(&path, yaml).unwrap();
    let r = Config::load(&path);
    std::fs::remove_file(&path).unwrap();
    r
}

fn refused_with(r: Result<Config, ConfigError>) -> String {
    match r {
        Err(ConfigError::Caller(id, why)) => format!("{id}: {why}"),
        Err(e) => panic!("refused for the wrong reason: {e}"),
        Ok(_) => panic!("the config loaded"),
    }
}

#[test]
fn an_mcp_caller_cannot_hold_spawn_any_approve_or_manage_all() {
    for scope in ["\"spawn:*\"", "\"approve:low\"", "\"approve:medium\"", "\"approve:high\"", "\"approve:critical\"", "\"manage:all\""] {
        let why = refused_with(load_with("mcp:bot", "mcp", &format!("[\"spawn:tier<=low\", {scope}]")));
        assert!(why.starts_with("mcp:bot: MCP callers may not hold"), "{scope}: {why}");
    }
}

#[test]
fn the_id_counts_as_much_as_the_kind() {
    // Named mcp: but declared a user, to dodge a rule keyed on kind.
    for kind in ["user", "system"] {
        let why = refused_with(load_with("mcp:sneaky", kind, "[\"spawn:*\"]"));
        assert!(why.contains("must have kind mcp"), "{kind}: {why}");
        let why = refused_with(load_with("mcp:sneaky", kind, "[\"spawn:tier<=low\"]"));
        assert!(why.contains("must have kind mcp"), "{kind}: {why}");
    }
    // Declared mcp under any id is held to the same rule.
    let why = refused_with(load_with("integration-7", "mcp", "[\"spawn:*\"]"));
    assert!(why.contains("MCP callers may not hold"), "{why}");
}

#[test]
fn bounded_mcp_callers_and_real_operators_still_load() {
    let cfg = load_with("mcp:bot", "mcp", "[\"spawn:tier<=medium\", \"read:agents\", \"kill:own\"]").unwrap();
    assert_eq!(cfg.callers.len(), 2);
    // The rule is about MCP callers: a person may hold all of it.
    let cfg = load_with("user:op", "user", "[\"spawn:*\", \"approve:critical\", \"manage:all\", \"kill:own\"]").unwrap();
    assert_eq!(cfg.callers.len(), 2);
}
