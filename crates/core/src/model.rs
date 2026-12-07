//! The domain: templates (what an agent may have), spawn requests (what a
//! caller asks for) and caller identities (who asks, with which scopes).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::ids::{CallerId, EgressTarget, IdError, SkillName, TemplateId, ToolName};

/// Risk level, used both as a template's tier and as a tool's sensitivity.
/// Ordered: `Low < Medium < High < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// Read-only, no side effects.
    Low,
    /// Side effects inside a narrow, reversible scope.
    Medium,
    /// Sensitive reads or writes. Always mediated and semantically checked.
    High,
    /// Irreversible or costly. Always needs a human as well.
    Critical,
}

impl Level {
    /// Lowercase name, as used in scopes and labels.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parse the lowercase name.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Whether calls at this sensitivity must pass the semantic guard (L2).
    #[must_use]
    pub fn needs_semantic_check(self) -> bool {
        self >= Self::High
    }

    /// Whether calls at this sensitivity always need a human.
    #[must_use]
    pub fn needs_human(self) -> bool {
        self == Self::Critical
    }
}

/// A capability beyond plain tool calls. Granted only when a template
/// lists it as grantable and a request asks for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Capability {
    /// Run generated code in the pod. Requires a sandboxed runtime.
    CodeExec,
    /// Keep a dedicated volume across restarts.
    PersistentState,
}

impl Capability {
    /// Kebab-case name.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CodeExec => "code-exec",
            Self::PersistentState => "persistent-state",
        }
    }
}

/// How the pod's container is run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Runtime {
    /// The cluster's default runtime (runc).
    Standard,
    /// A sandboxed `RuntimeClass` such as gVisor's `runsc`.
    Sandboxed {
        /// Name of the `RuntimeClass` object.
        runtime_class: String,
    },
}

/// One tool a template grants, with its sensitivity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolGrant {
    /// The gateway's name for the tool.
    pub name: ToolName,
    /// How sensitive a call to it is.
    pub sensitivity: Level,
    /// What arguments the tool takes, as one line the model is shown, e.g.
    /// `{"query": "search terms", "limit": 1-10}`. The gateway still enforces
    /// the shape; this only tells the model what to send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arguments: Option<String>,
}

/// CPU and memory for the agent container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Resources {
    /// CPU request and limit, Kubernetes quantity (e.g. `500m`).
    pub cpu: String,
    /// Memory request and limit, Kubernetes quantity (e.g. `512Mi`).
    pub memory: String,
}

impl Default for Resources {
    fn default() -> Self {
        Self { cpu: "500m".into(), memory: "512Mi".into() }
    }
}

/// A versioned, declarative grant. The only place permissions come from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    /// Stable id.
    pub id: TemplateId,
    /// Bumped on every change; recorded on every spawn.
    pub version: u32,
    /// Risk tier: at least the highest tool sensitivity.
    pub tier: Level,
    /// One-line purpose. The semantic guard compares tasks against it.
    pub purpose: String,
    /// Container image. Must be pinned (digest or explicit non-latest tag).
    pub image: String,
    /// Container runtime.
    pub runtime: Runtime,
    /// Skills mounted read-only into the pod.
    #[serde(default)]
    pub skills: Vec<SkillName>,
    /// Named egress targets; everything else is denied.
    #[serde(default)]
    pub egress: Vec<EgressTarget>,
    /// Tools the agent may call through the gateway.
    #[serde(default)]
    pub tools: Vec<ToolGrant>,
    /// Capabilities a spawn request may ask for.
    #[serde(default)]
    pub grantable: BTreeSet<Capability>,
    /// Container resources.
    #[serde(default)]
    pub resources: Resources,
    /// The agent stays alive after answering and takes follow-up messages
    /// from the person who started it, until they end the session.
    #[serde(default)]
    pub interactive: bool,
}

/// A template that broke a load-time rule.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TemplateError {
    /// YAML or schema error.
    #[error("parse: {0}")]
    Parse(String),
    /// Tier is below a tool's sensitivity.
    #[error("tier {tier} is below tool {tool}'s sensitivity {sensitivity}")]
    TierBelowTool {
        /// The template tier.
        tier: &'static str,
        /// The offending tool.
        tool: String,
        /// Its sensitivity.
        sensitivity: &'static str,
    },
    /// `code-exec` is grantable on a standard runtime.
    #[error("code-exec is grantable but the runtime is not sandboxed")]
    CodeExecUnsandboxed,
    /// Image is unpinned.
    #[error("image {0:?} must be pinned to a digest or an explicit tag other than latest")]
    UnpinnedImage(String),
    /// Same tool listed twice.
    #[error("tool {0} is listed twice")]
    DuplicateTool(String),
    /// Purpose is empty.
    #[error("purpose is empty")]
    NoPurpose,
}

impl Template {
    /// Parse a template from YAML and check its load-time rules.
    pub fn from_yaml(src: &str) -> Result<Self, TemplateError> {
        let t: Self = serde_yaml_ng::from_str(src).map_err(|e| TemplateError::Parse(e.to_string()))?;
        t.validate()?;
        Ok(t)
    }

    /// Load-time rules. A template that fails is never registered.
    pub fn validate(&self) -> Result<(), TemplateError> {
        if self.purpose.trim().is_empty() {
            return Err(TemplateError::NoPurpose);
        }
        if !image_is_pinned(&self.image) {
            return Err(TemplateError::UnpinnedImage(self.image.clone()));
        }
        let mut seen = BTreeSet::new();
        for tool in &self.tools {
            if !seen.insert(tool.name.as_str()) {
                return Err(TemplateError::DuplicateTool(tool.name.to_string()));
            }
            if tool.sensitivity > self.tier {
                return Err(TemplateError::TierBelowTool {
                    tier: self.tier.as_str(),
                    tool: tool.name.to_string(),
                    sensitivity: tool.sensitivity.as_str(),
                });
            }
        }
        if self.grantable.contains(&Capability::CodeExec) && self.runtime == Runtime::Standard {
            return Err(TemplateError::CodeExecUnsandboxed);
        }
        Ok(())
    }

    /// The grant for one tool, if the template has it.
    #[must_use]
    pub fn tool(&self, name: &ToolName) -> Option<&ToolGrant> {
        self.tools.iter().find(|t| &t.name == name)
    }
}

/// `name@sha256:…` or `name:tag` with a tag other than `latest`.
fn image_is_pinned(image: &str) -> bool {
    if image.contains("@sha256:") {
        return true;
    }
    // The tag is after the last ':' that comes after the last '/'
    // (a ':' before the last '/' is a registry port).
    let last = image.rsplit('/').next().unwrap_or(image);
    match last.rsplit_once(':') {
        Some((name, tag)) => !name.is_empty() && !tag.is_empty() && tag != "latest",
        None => false,
    }
}

/// Which door a request came through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CallerKind {
    /// A signed-in person in the web controller.
    User,
    /// An MCP integration with its own token.
    Mcp,
    /// The control plane itself (e.g. a successor spawn).
    System,
}

/// A parsed permission scope. Unknown scope strings are an error, never
/// silently ignored.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// `spawn:tier<=LEVEL`: may spawn templates up to this tier.
    SpawnUpTo(Level),
    /// `spawn:*`: may spawn any tier (people only; refused for MCP by L1).
    SpawnAny,
    /// `approve:LEVEL`: may approve parked items up to this level.
    ApproveUpTo(Level),
    /// `kill:own`: may kill agents it spawned.
    KillOwn,
    /// `read:agents`: may read status of agents it spawned.
    ReadAgents,
    /// `read:all`: may read every agent, approval and the audit log, and
    /// nothing else (no spawn, kill or approve). For dashboards. Refused
    /// for MCP callers.
    ReadAll,
    /// `manage:all`: may see every agent and kill, message or end any of
    /// them. Never approves (that needs `approve:LEVEL`) and widens no gate.
    /// Refused for MCP callers.
    ManageAll,
}

impl Scope {
    /// Parse one scope string.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        let bad = || IdError { kind: "scope", value: s.to_owned(), reason: "unknown scope" };
        match s {
            "spawn:*" => Ok(Self::SpawnAny),
            "kill:own" => Ok(Self::KillOwn),
            "read:agents" => Ok(Self::ReadAgents),
            "read:all" => Ok(Self::ReadAll),
            "manage:all" => Ok(Self::ManageAll),
            _ => {
                if let Some(l) = s.strip_prefix("spawn:tier<=") {
                    Level::parse(l).map(Self::SpawnUpTo).ok_or_else(bad)
                } else if let Some(l) = s.strip_prefix("approve:") {
                    Level::parse(l).map(Self::ApproveUpTo).ok_or_else(bad)
                } else {
                    Err(bad())
                }
            }
        }
    }

    /// Canonical string form.
    #[must_use]
    pub fn render(&self) -> String {
        match self {
            Self::SpawnUpTo(l) => format!("spawn:tier<={}", l.as_str()),
            Self::SpawnAny => "spawn:*".into(),
            Self::ApproveUpTo(l) => format!("approve:{}", l.as_str()),
            Self::KillOwn => "kill:own".into(),
            Self::ReadAgents => "read:agents".into(),
            Self::ReadAll => "read:all".into(),
            Self::ManageAll => "manage:all".into(),
        }
    }
}

impl Serialize for Scope {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.render())
    }
}

impl<'de> Deserialize<'de> for Scope {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Who is asking. Set by the ingress from its own authentication, never
/// taken from the request body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallerIdentity {
    /// Which door.
    #[serde(rename = "type")]
    pub kind: CallerKind,
    /// Stable id of the person, integration or system component.
    pub id: CallerId,
    /// Granted scopes.
    pub scopes: Vec<Scope>,
}

impl CallerIdentity {
    /// The highest tier this caller may spawn, if any.
    #[must_use]
    pub fn spawn_ceiling(&self) -> Option<Level> {
        self.scopes
            .iter()
            .filter_map(|s| match s {
                Scope::SpawnAny if self.kind != CallerKind::Mcp => Some(Level::Critical),
                Scope::SpawnUpTo(l) => Some(*l),
                _ => None,
            })
            .max()
    }
}

/// The canonical internal request. Both doors (UI and MCP) produce this.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpawnRequest {
    /// Which template.
    pub template_id: TemplateId,
    /// The task, as structured data. Treated as untrusted content.
    pub task_payload: serde_json::Value,
    /// Advisory only: runs are never hard-stopped (stall alerts instead).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
    /// Where to POST the result, if anywhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_url: Option<String>,
    /// Set by the ingress.
    pub caller_identity: CallerIdentity,
    /// Capabilities beyond the template's baseline.
    #[serde(default)]
    pub requested_capabilities: Vec<Capability>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r"
id: catalog-analyst
version: 4
tier: high
purpose: Aggregate analysis of sales data
image: registry.example/agents/runner:1.4
runtime: { kind: standard }
egress: [tool-gateway]
tools:
  - { name: db-query-ro, sensitivity: high }
  - { name: chart, sensitivity: low }
";

    #[test]
    fn parses_a_valid_template() {
        let t = Template::from_yaml(GOOD);
        assert!(t.is_ok(), "{t:?}");
    }

    #[test]
    fn rejects_unknown_fields() {
        let src = format!("{GOOD}\nserviceAccount: cluster-admin\n");
        assert!(matches!(Template::from_yaml(&src), Err(TemplateError::Parse(_))));
    }

    #[test]
    fn tier_must_cover_tools() {
        let src = GOOD.replace("tier: high", "tier: medium");
        assert!(matches!(Template::from_yaml(&src), Err(TemplateError::TierBelowTool { .. })));
    }

    #[test]
    fn code_exec_requires_sandbox_at_load_time() {
        let src = format!("{GOOD}grantable: [code-exec]\n");
        assert_eq!(Template::from_yaml(&src), Err(TemplateError::CodeExecUnsandboxed));
        let sandboxed = src.replace("{ kind: standard }", "{ kind: sandboxed, runtime_class: gvisor }");
        assert!(Template::from_yaml(&sandboxed).is_ok());
    }

    #[test]
    fn images_must_be_pinned() {
        for bad in ["runner", "runner:latest", "registry.local:5000/runner", "registry.local:5000/runner:latest"] {
            let src = GOOD.replace("registry.example/agents/runner:1.4", bad);
            assert!(matches!(Template::from_yaml(&src), Err(TemplateError::UnpinnedImage(_))), "{bad}");
        }
        for good in ["registry.local:5000/runner:1.4", "runner@sha256:abc"] {
            let src = GOOD.replace("registry.example/agents/runner:1.4", good);
            assert!(Template::from_yaml(&src).is_ok(), "{good}");
        }
    }

    #[test]
    fn scopes_round_trip_and_unknown_fails() {
        for s in [
            "spawn:tier<=high",
            "spawn:*",
            "approve:critical",
            "kill:own",
            "read:agents",
            "read:all",
            "manage:all",
        ] {
            assert_eq!(Scope::parse(s).map(|x| x.render()), Ok(s.to_owned()));
        }
        assert!(Scope::parse("spawn:tier<=root").is_err());
        assert!(Scope::parse("admin").is_err());
    }

    #[test]
    fn mcp_callers_cannot_use_spawn_any() {
        let id = CallerId::new("mcp:x").expect("fixture id");
        let c = CallerIdentity { kind: CallerKind::Mcp, id, scopes: vec![Scope::SpawnAny] };
        assert_eq!(c.spawn_ceiling(), None);
    }
}
