//! The public examples must always load: they are the documentation.
#![allow(clippy::expect_used, clippy::unwrap_used, missing_docs)]

use std::path::Path;

#[test]
fn example_templates_and_config_load() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let t = agents_control::config::load_templates(&root.join("templates")).unwrap();
    assert_eq!(t.len(), 4);
    let cfg = agents_control::config::Config::load(&root.join("control.yaml")).unwrap();
    assert_eq!(cfg.callers.len(), 2);
    // Every template renders against the example config.
    for tpl in t.values() {
        let id = agents_core::ids::AgentId::from_random(1);
        agents_core::render::render(tpl, &id, &std::collections::BTreeSet::new(), &cfg.render).unwrap();
    }
}
