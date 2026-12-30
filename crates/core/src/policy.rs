//! Layer 1: deterministic checks on a spawn request. Pure: everything it
//! needs (template, caller policy, usage counters, cluster capabilities) is
//! passed in, so every rule is unit-tested without a cluster or database.
//!
//! All checks always run, so the audit log records every reason a request
//! failed, not just the first.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::ids::TemplateId;
use crate::model::{Capability, CallerKind, Runtime, SpawnRequest, Template};

/// Largest accepted `task_payload`, serialized, in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

/// Which templates a caller may spawn. In config: `any`, or a list of ids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TemplateAllow {
    /// Any registered template (still bounded by the tier ceiling).
    Any,
    /// Only these.
    Only(BTreeSet<TemplateId>),
}

impl Serialize for TemplateAllow {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Any => s.serialize_str("any"),
            Self::Only(set) => set.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for TemplateAllow {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Word(String),
            List(BTreeSet<TemplateId>),
        }
        match Raw::deserialize(d)? {
            Raw::Word(w) if w == "any" => Ok(Self::Any),
            Raw::Word(w) => Err(serde::de::Error::custom(format!("expected `any` or a list of template ids, got {w:?}"))),
            Raw::List(l) => Ok(Self::Only(l)),
        }
    }
}

/// Per-caller limits, configured by the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerPolicy {
    /// Templates this caller may spawn.
    pub templates: TemplateAllow,
    /// Spawns allowed in a rolling hour.
    pub max_spawns_per_hour: u32,
    /// Agents this caller may have running at once.
    pub max_running: u32,
    /// Hosts results may be `POST`ed to. Empty: no callbacks.
    #[serde(default)]
    pub callback_hosts: BTreeSet<String>,
}

/// Counters for this caller, read from the store just before the check.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    /// Spawns in the last hour, allowed or not.
    pub spawns_last_hour: u32,
    /// Agents currently running for this caller.
    pub running: u32,
}

/// What the cluster can actually do. Read at startup, never assumed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClusterCaps {
    /// `RuntimeClass` names that exist in the cluster.
    pub runtime_classes: BTreeSet<String>,
}

/// One check's outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    /// Stable id, used in the audit log and tests.
    pub id: &'static str,
    /// Whether it passed.
    pub passed: bool,
    /// Human-readable detail.
    pub detail: String,
}

/// All checks for one request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct L1Report {
    /// Every check, in a fixed order.
    pub checks: Vec<Check>,
}

impl L1Report {
    /// True only if every check passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|c| c.passed)
    }

    /// Ids of the checks that failed.
    #[must_use]
    pub fn failed(&self) -> Vec<&'static str> {
        self.checks.iter().filter(|c| !c.passed).map(|c| c.id).collect()
    }
}

/// Run every L1 check. `template` is `None` when the id isn't registered.
#[must_use]
#[allow(clippy::too_many_lines)] // one linear list of checks; splitting hides the order
pub fn check_spawn(
    req: &SpawnRequest,
    template: Option<&Template>,
    caller: Option<&CallerPolicy>,
    usage: Usage,
    cluster: &ClusterCaps,
) -> L1Report {
    let mut checks = Vec::new();
    let mut push = |id, passed, detail: String| checks.push(Check { id, passed, detail });

    // Template exists.
    push(
        "template-exists",
        template.is_some(),
        match template {
            Some(t) => format!("{} v{}", t.id, t.version),
            None => format!("no template {}", req.template_id),
        },
    );

    // Caller is known and the template is in its allowlist.
    let allowed = match (caller, template) {
        (Some(p), Some(t)) => match &p.templates {
            TemplateAllow::Any => req.caller_identity.kind != CallerKind::Mcp,
            TemplateAllow::Only(set) => set.contains(&t.id),
        },
        _ => false,
    };
    push(
        "template-allowed",
        allowed,
        match caller {
            None => format!("no policy for caller {}", req.caller_identity.id),
            Some(p) if matches!(p.templates, TemplateAllow::Any) && req.caller_identity.kind == CallerKind::Mcp => {
                "MCP callers need an explicit template list".into()
            }
            Some(_) => format!("{} for {}", if allowed { "allowed" } else { "not allowed" }, req.caller_identity.id),
        },
    );

    // Tier within the caller's ceiling.
    let ceiling = req.caller_identity.spawn_ceiling();
    let tier_ok = matches!((ceiling, template), (Some(c), Some(t)) if t.tier <= c);
    push(
        "tier-within-scope",
        tier_ok,
        format!(
            "template tier {} · caller ceiling {}",
            template.map_or("?", |t| t.tier.as_str()),
            ceiling.map_or("none", crate::model::Level::as_str)
        ),
    );

    // Requested capabilities are grantable by this template.
    let not_grantable: Vec<&str> = req
        .requested_capabilities
        .iter()
        .filter(|c| template.is_none_or(|t| !t.grantable.contains(c)))
        .map(|c| c.as_str())
        .collect();
    push(
        "capabilities-grantable",
        not_grantable.is_empty(),
        if not_grantable.is_empty() {
            format!("{} requested", req.requested_capabilities.len())
        } else {
            format!("not grantable: {}", not_grantable.join(", "))
        },
    );

    // Code execution only on a sandbox runtime that exists in the cluster.
    let wants_exec = req.requested_capabilities.contains(&Capability::CodeExec);
    let sandbox_ok = !wants_exec
        || matches!(template.map(|t| &t.runtime), Some(Runtime::Sandboxed { runtime_class }) if cluster.runtime_classes.contains(runtime_class));
    push(
        "code-exec-sandboxed",
        sandbox_ok,
        if wants_exec {
            if sandbox_ok { "sandbox runtime present".into() } else { "no sandbox runtime available: refused".into() }
        } else {
            "not requested".into()
        },
    );

    // Payload is a JSON object of bounded size.
    let size = serde_json::to_vec(&req.task_payload).map_or(usize::MAX, |v| v.len());
    let payload_ok = req.task_payload.is_object() && size <= MAX_PAYLOAD_BYTES;
    push(
        "payload-shape",
        payload_ok,
        format!("{} · {size} bytes", if req.task_payload.is_object() { "object" } else { "not an object" }),
    );

    // The payload carries task text the agent can act on: at least one
    // non-empty string value. A spawn whose payload has none launches a pod
    // that reads `null` as its task and stops without saying why.
    let has_text = payload_has_text(&req.task_payload);
    push(
        "task-text",
        has_text,
        if has_text { "task text present".into() } else { "the payload has no non-empty string value to give the agent as a task".into() },
    );

    // Callback only over https, to an allowed host.
    let cb_ok = match &req.callback_url {
        None => true,
        Some(url) => callback_host(url).is_some_and(|h| caller.is_some_and(|p| p.callback_hosts.contains(h))),
    };
    push(
        "callback-allowed",
        cb_ok,
        req.callback_url.as_deref().map_or_else(|| "none".into(), ToOwned::to_owned),
    );

    // Rate and concurrency limits.
    let (rate_ok, run_ok) = caller.map_or((false, false), |p| {
        (usage.spawns_last_hour < p.max_spawns_per_hour, usage.running < p.max_running)
    });
    push(
        "rate-limit",
        rate_ok,
        format!("{} of {} this hour", usage.spawns_last_hour, caller.map_or(0, |p| p.max_spawns_per_hour)),
    );
    push(
        "concurrency-limit",
        run_ok,
        format!("{} of {} running", usage.running, caller.map_or(0, |p| p.max_running)),
    );

    L1Report { checks }
}

/// Whether the payload gives the agent any text to act on: a non-empty
/// string at the top level or nested in it.
fn payload_has_text(payload: &serde_json::Value) -> bool {
    fn has_text(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::String(s) => !s.trim().is_empty(),
            serde_json::Value::Object(o) => o.values().any(has_text),
            serde_json::Value::Array(a) => a.iter().any(has_text),
            _ => false,
        }
    }
    payload.is_object() && has_text(payload)
}

/// Host of an `https://` URL with no userinfo; `None` otherwise.
fn callback_host(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    let authority = rest.split(['/', '?', '#']).next()?;
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    Some(authority.split(':').next().unwrap_or(authority))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::CallerId;
    use crate::model::{CallerIdentity, Level, Scope};

    fn template(yaml_extra: &str, tier: &str, runtime: &str) -> Template {
        let src = format!(
            "id: catalog-analyst\nversion: 1\ntier: {tier}\npurpose: p\nimage: r/i:1\nruntime: {runtime}\n{yaml_extra}"
        );
        Template::from_yaml(&src).expect("fixture template")
    }

    fn caller(kind: CallerKind, scopes: &[&str]) -> CallerIdentity {
        CallerIdentity {
            kind,
            id: CallerId::new("mcp:ci-bot").expect("fixture id"),
            scopes: scopes.iter().map(|s| Scope::parse(s)).collect::<Result<_, _>>().expect("fixture scopes"),
        }
    }

    fn policy(only: &[&str]) -> CallerPolicy {
        CallerPolicy {
            templates: TemplateAllow::Only(only.iter().filter_map(|s| TemplateId::new(*s).ok()).collect()),
            max_spawns_per_hour: 10,
            max_running: 2,
            callback_hosts: ["hooks.example".to_owned()].into(),
        }
    }

    fn req(c: CallerIdentity) -> SpawnRequest {
        SpawnRequest {
            template_id: TemplateId::new("catalog-analyst").expect("fixture id"),
            task_payload: serde_json::json!({"goal": "weekly margins"}),
            deadline: None,
            callback_url: None,
            caller_identity: c,
            requested_capabilities: vec![],
        }
    }

    #[test]
    fn happy_path_passes_every_check() {
        let (t, c) = (template("", "high", "{ kind: standard }"), caller(CallerKind::Mcp, &["spawn:tier<=high"]));
        let r = req(c);
        let rep = check_spawn(&r, Some(&t), Some(&policy(&["catalog-analyst"])), Usage::default(), &ClusterCaps::default());
        assert!(rep.passed(), "{:?}", rep.failed());
    }

    #[test]
    fn unknown_template_fails_closed() {
        let c = caller(CallerKind::User, &["spawn:*"]);
        let r = req(c);
        let rep = check_spawn(&r, None, Some(&policy(&["catalog-analyst"])), Usage::default(), &ClusterCaps::default());
        assert!(rep.failed().contains(&"template-exists"));
        assert!(!rep.passed());
    }

    #[test]
    fn template_outside_allowlist_is_denied() {
        let (t, c) = (template("", "low", "{ kind: standard }"), caller(CallerKind::Mcp, &["spawn:tier<=high"]));
        let r = req(c);
        let rep = check_spawn(&r, Some(&t), Some(&policy(&["pr-reviewer"])), Usage::default(), &ClusterCaps::default());
        assert_eq!(rep.failed(), vec!["template-allowed"]);
    }

    #[test]
    fn unknown_caller_is_denied() {
        let (t, c) = (template("", "low", "{ kind: standard }"), caller(CallerKind::Mcp, &["spawn:tier<=high"]));
        let r = req(c);
        let rep = check_spawn(&r, Some(&t), None, Usage::default(), &ClusterCaps::default());
        assert!(rep.failed().contains(&"template-allowed"));
        assert!(rep.failed().contains(&"rate-limit"));
    }

    #[test]
    fn mcp_with_allow_any_is_still_denied() {
        let (t, c) = (template("", "low", "{ kind: standard }"), caller(CallerKind::Mcp, &["spawn:tier<=high"]));
        let r = req(c);
        let mut p = policy(&[]);
        p.templates = TemplateAllow::Any;
        let rep = check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ClusterCaps::default());
        assert_eq!(rep.failed(), vec!["template-allowed"]);
    }

    #[test]
    fn tier_above_ceiling_is_denied() {
        let (t, c) = (template("", "critical", "{ kind: standard }"), caller(CallerKind::Mcp, &["spawn:tier<=medium"]));
        let r = req(c);
        let rep = check_spawn(&r, Some(&t), Some(&policy(&["catalog-analyst"])), Usage::default(), &ClusterCaps::default());
        assert_eq!(rep.failed(), vec!["tier-within-scope"]);
    }

    #[test]
    fn no_spawn_scope_means_no_spawn() {
        let (t, c) = (template("", "low", "{ kind: standard }"), caller(CallerKind::Mcp, &["read:agents"]));
        let r = req(c);
        let rep = check_spawn(&r, Some(&t), Some(&policy(&["catalog-analyst"])), Usage::default(), &ClusterCaps::default());
        assert_eq!(rep.failed(), vec!["tier-within-scope"]);
    }

    #[test]
    fn capability_not_in_template_is_denied() {
        let (t, c) = (template("", "high", "{ kind: standard }"), caller(CallerKind::User, &["spawn:*"]));
        let mut r = req(c);
        r.requested_capabilities = vec![Capability::PersistentState];
        let rep = check_spawn(&r, Some(&t), Some(&policy(&["catalog-analyst"])), Usage::default(), &ClusterCaps::default());
        assert_eq!(rep.failed(), vec!["capabilities-grantable"]);
    }

    #[test]
    fn code_exec_fails_closed_without_a_sandbox_in_the_cluster() {
        let sandboxed = "{ kind: sandboxed, runtime_class: gvisor }";
        let (t, c) = (template("grantable: [code-exec]", "high", sandboxed), caller(CallerKind::User, &["spawn:*"]));
        let mut r = req(c);
        r.requested_capabilities = vec![Capability::CodeExec];
        let p = policy(&["catalog-analyst"]);
        // No RuntimeClass in the cluster: refused even though the template allows it.
        let rep = check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ClusterCaps::default());
        assert_eq!(rep.failed(), vec!["code-exec-sandboxed"]);
        // A different RuntimeClass doesn't count.
        let other = ClusterCaps { runtime_classes: ["kata".to_owned()].into() };
        assert!(!check_spawn(&r, Some(&t), Some(&p), Usage::default(), &other).passed());
        // The named one does.
        let ok = ClusterCaps { runtime_classes: ["gvisor".to_owned()].into() };
        assert!(check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ok).passed());
    }

    #[test]
    fn payload_needs_task_text_the_agent_can_read() {
        let (t, c) = (template("", "low", "{ kind: standard }"), caller(CallerKind::User, &["spawn:*"]));
        let mut r = req(c);
        let p = policy(&["catalog-analyst"]);
        // {"goal": "weekly margins"} passes; an empty or text-less payload does not.
        assert!(check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ClusterCaps::default()).passed());
        r.task_payload = serde_json::json!({});
        assert_eq!(check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ClusterCaps::default()).failed(), vec!["task-text"]);
        r.task_payload = serde_json::json!({"max_tokens": 4096});
        assert_eq!(check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ClusterCaps::default()).failed(), vec!["task-text"]);
        r.task_payload = serde_json::json!({"task": "   "});
        assert_eq!(check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ClusterCaps::default()).failed(), vec!["task-text"]);
        r.task_payload = serde_json::json!({"task": "do it", "max_tokens": 4096});
        assert!(check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ClusterCaps::default()).passed());
    }

    #[test]
    fn payload_must_be_a_bounded_object() {
        let (t, c) = (template("", "low", "{ kind: standard }"), caller(CallerKind::User, &["spawn:*"]));
        let mut r = req(c);
        let p = policy(&["catalog-analyst"]);
        r.task_payload = serde_json::json!("just a string");
        assert_eq!(check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ClusterCaps::default()).failed(), vec!["payload-shape", "task-text"]);
        r.task_payload = serde_json::json!({"blob": "x".repeat(MAX_PAYLOAD_BYTES)});
        assert_eq!(check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ClusterCaps::default()).failed(), vec!["payload-shape"]);
    }

    #[test]
    fn callbacks_need_https_and_an_allowed_host() {
        let (t, c) = (template("", "low", "{ kind: standard }"), caller(CallerKind::User, &["spawn:*"]));
        let mut r = req(c);
        let p = policy(&["catalog-analyst"]);
        for (url, ok) in [
            ("https://hooks.example/done", true),
            ("https://hooks.example:8443/done", true),
            ("http://hooks.example/done", false),
            ("https://evil.example/done", false),
            ("https://hooks.example@evil.example/", false),
            ("https://169.254.169.254/latest", false),
        ] {
            r.callback_url = Some(url.into());
            let rep = check_spawn(&r, Some(&t), Some(&p), Usage::default(), &ClusterCaps::default());
            assert_eq!(rep.passed(), ok, "{url}");
        }
    }

    #[test]
    fn rate_and_concurrency_limits_hold() {
        let (t, c) = (template("", "low", "{ kind: standard }"), caller(CallerKind::User, &["spawn:*"]));
        let r = req(c);
        let p = policy(&["catalog-analyst"]);
        let rep = check_spawn(&r, Some(&t), Some(&p), Usage { spawns_last_hour: 10, running: 2 }, &ClusterCaps::default());
        assert_eq!(rep.failed(), vec!["rate-limit", "concurrency-limit"]);
    }

    #[test]
    fn every_check_runs_even_after_a_failure() {
        let c = caller(CallerKind::Mcp, &[]);
        let r = req(c);
        let rep = check_spawn(&r, None, None, Usage::default(), &ClusterCaps::default());
        assert_eq!(rep.checks.len(), 10);
        assert!(Level::Low < Level::Critical);
    }
}
