//! Deployment config. The file itself is private (it holds token hashes,
//! node names and egress peers); `examples/control.yaml` shows the shape.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use agents_core::ids::{CallerId, TemplateId};
use agents_core::model::{CallerIdentity, CallerKind, Scope, Template};
use agents_core::policy::CallerPolicy;
use agents_core::render::RenderConfig;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Top-level config file.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Listen address.
    pub bind: String,
    /// Postgres URL, read from this file (never inline).
    pub database_url_file: PathBuf,
    /// Directory of `*.yaml` templates.
    pub templates_dir: PathBuf,
    /// Root of the skills checkout (a pinned commit). Unset: any template that
    /// asks for a skill fails to launch, rather than starting without it.
    #[serde(default)]
    pub skills_dir: Option<PathBuf>,
    /// How agent objects are rendered.
    pub render: RenderConfig,
    /// `kube` applies to the cluster; `dry-run` only logs the objects.
    pub spawner: SpawnerMode,
    /// The semantic guard (L2). Absent: every guarded decision denies.
    #[serde(default)]
    pub guard: Option<GuardConfig>,
    /// Who may call the API.
    pub callers: Vec<CallerConfig>,
    /// Delete a finished agent's pod, `ServiceAccount` and `NetworkPolicy` this
    /// long after its result arrived (its logs go with the pod).
    #[serde(default = "default_reap_after")]
    pub reap_after_secs: u32,
    /// Agents spawned on a schedule, as `schedule_caller`. Empty: none.
    #[serde(default)]
    pub schedules: Vec<crate::schedule::Schedule>,
    /// The caller a scheduled spawn is attributed to. It must exist in
    /// `callers` and be allowed the templates the schedules name.
    #[serde(default)]
    pub schedule_caller: Option<CallerId>,
    /// When an agent finishes with a `follow_up` block in its result, the
    /// named template is spawned as this caller. The caller's own template
    /// allowlist is the hard boundary on what can be chained. Absent: no
    /// chaining.
    #[serde(default)]
    pub follow_up_caller: Option<CallerId>,
}

fn default_reap_after() -> u32 {
    600
}

/// How spawns reach the cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpawnerMode {
    /// Apply objects with the pod's in-cluster credentials.
    Kube,
    /// Log objects; create nothing.
    DryRun,
}

/// Where the judge model lives. Anthropic Messages API shape.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    /// Full URL of the `/v1/messages` endpoint.
    pub url: String,
    /// Model id. Should be a different family from the agents' model.
    pub model: String,
    /// File holding the API key, if the endpoint needs one.
    #[serde(default)]
    pub api_key_file: Option<PathBuf>,
    /// Per-call timeout; on expiry the decision fails closed.
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_timeout() -> u64 {
    20
}

/// One API caller: a person, an MCP integration or a system component.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CallerConfig {
    /// Stable id, e.g. `user:alice`.
    pub id: CallerId,
    /// Which door.
    pub kind: CallerKind,
    /// SHA-256 hex of the bearer token. The token itself is never stored.
    pub token_sha256: String,
    /// Granted scopes.
    pub scopes: Vec<Scope>,
    /// Limits.
    pub policy: CallerPolicy,
}

impl CallerConfig {
    /// The identity this caller acts as.
    #[must_use]
    pub fn identity(&self) -> CallerIdentity {
        CallerIdentity { kind: self.kind, id: self.id.clone(), scopes: self.scopes.clone() }
    }
}

/// Startup failure.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// I/O.
    #[error("{0}: {1}")]
    Io(PathBuf, std::io::Error),
    /// YAML.
    #[error("{0}: {1}")]
    Parse(PathBuf, String),
    /// Two templates with one id.
    #[error("template {0} is defined twice")]
    DuplicateTemplate(String),
    /// Token hash malformed or reused.
    #[error("caller {0}: {1}")]
    Caller(String, &'static str),
}

impl Config {
    /// Read and parse the config file.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let src = std::fs::read_to_string(path).map_err(|e| ConfigError::Io(path.into(), e))?;
        let cfg: Self = serde_yaml_ng::from_str(&src).map_err(|e| ConfigError::Parse(path.into(), e.to_string()))?;
        let mut seen = std::collections::BTreeSet::new();
        for c in &cfg.callers {
            let ok = c.token_sha256.len() == 64 && c.token_sha256.bytes().all(|b| b.is_ascii_hexdigit());
            if !ok {
                return Err(ConfigError::Caller(c.id.to_string(), "token_sha256 must be 64 hex characters"));
            }
            if !seen.insert(c.token_sha256.to_ascii_lowercase()) {
                return Err(ConfigError::Caller(c.id.to_string(), "token hash is shared with another caller"));
            }
            check_mcp_caller(c)?;
        }
        Ok(cfg)
    }

    /// The caller whose token hashes to the stored value.
    #[must_use]
    pub fn caller_for_token(&self, token: &str) -> Option<&CallerConfig> {
        let h = hex::encode(Sha256::digest(token.as_bytes()));
        self.callers.iter().find(|c| constant_eq(c.token_sha256.to_ascii_lowercase().as_bytes(), h.as_bytes()))
    }
}

/// An MCP integration is machine-driven, so a leaked token must not be an
/// operator: it may never hold `spawn:*`, `approve:*` or `manage:all`. The id
/// counts as much as the declared kind, so a caller named `mcp:…` cannot
/// escape the rule by claiming to be a user.
fn check_mcp_caller(c: &CallerConfig) -> Result<(), ConfigError> {
    let named_mcp = c.id.as_str().starts_with("mcp:");
    if named_mcp && c.kind != CallerKind::Mcp {
        return Err(ConfigError::Caller(c.id.to_string(), "an id starting with mcp: must have kind mcp"));
    }
    if (named_mcp || c.kind == CallerKind::Mcp)
        && c.scopes.iter().any(|s| matches!(s, Scope::SpawnAny | Scope::ApproveUpTo(_) | Scope::ManageAll))
    {
        return Err(ConfigError::Caller(c.id.to_string(), "MCP callers may not hold spawn:*, approve:* or manage:all"));
    }
    Ok(())
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Load every `*.yaml` template in `dir`. Any invalid file stops startup:
/// a template that doesn't validate must never be spawnable.
pub fn load_templates(dir: &Path) -> Result<BTreeMap<TemplateId, Template>, ConfigError> {
    let mut out = BTreeMap::new();
    let entries = std::fs::read_dir(dir).map_err(|e| ConfigError::Io(dir.into(), e))?;
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml" || x == "yml"))
        .collect();
    paths.sort();
    for p in paths {
        let src = std::fs::read_to_string(&p).map_err(|e| ConfigError::Io(p.clone(), e))?;
        let t = Template::from_yaml(&src).map_err(|e| ConfigError::Parse(p.clone(), e.to_string()))?;
        if out.contains_key(&t.id) {
            return Err(ConfigError::DuplicateTemplate(t.id.to_string()));
        }
        out.insert(t.id.clone(), t);
    }
    Ok(out)
}

/// How often the running processes re-read the templates directory. The
/// `ConfigMap` re-renders templates on disk; a changed template must reach new
/// spawns without a control/gateway restart. Measured 2026-12-21..28: the
/// scheduled backup-verify kept calling a removed check name because the
/// re-render never reached the in-memory copy.
pub const TEMPLATES_RELOAD_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

/// Spawn the periodic templates re-read for a shared registry. Both control
/// and gateway hold their registry in an `Arc<ArcSwap>`; this keeps whichever
/// registry is passed in current with the mounted `ConfigMap`. A version bump
/// still refuses running agents at the gateway, by design.
pub fn spawn_template_reload(
    templates: std::sync::Arc<arc_swap::ArcSwap<BTreeMap<TemplateId, Template>>>,
    dir: PathBuf,
) {
    tokio::spawn(async move {
        let fingerprint = |m: &BTreeMap<TemplateId, Template>| serde_json::to_string(m).unwrap_or_default();
        let mut current = fingerprint(&templates.load());
        loop {
            tokio::time::sleep(TEMPLATES_RELOAD_EVERY).await;
            match load_templates(&dir) {
                Ok(new) => {
                    let fp = fingerprint(&new);
                    if fp != current {
                        templates.store(std::sync::Arc::new(new));
                        current = fp;
                        tracing::info!("templates reloaded from disk");
                    }
                }
                Err(e) => tracing::warn!(error = %e, "templates reload failed; keeping the current set"),
            }
        }
    });
}
