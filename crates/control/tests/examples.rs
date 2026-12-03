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

#[test]
fn example_gateway_config_loads_and_names_real_template_tools() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let g = agents_control::gateway::GatewayConfig::load(&root.join("gateway.yaml")).unwrap();
    let t = agents_control::config::load_templates(&root.join("templates")).unwrap();
    // Every tool with a backend exists in some template, and budget overrides name real templates.
    let tools: std::collections::BTreeSet<_> = t
        .values()
        .flat_map(|x| x.tools.iter().map(|g| g.name.clone()))
        .collect();
    assert!(
        g.tools.keys().all(|k| tools.contains(k)),
        "{:?}",
        g.tools.keys()
    );
    assert!(g.budgets.per_template.keys().all(|k| t.contains_key(k)));
}
