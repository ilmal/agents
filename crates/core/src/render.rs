//! Turn a template plus a grant into the Kubernetes objects for one agent:
//! a dedicated `ServiceAccount`, a default-deny `NetworkPolicy` and the
//! `Pod`. Pure: no cluster access, so the isolation rules are unit-tested.
//!
//! What it never produces: a `Role`, `RoleBinding` or `ClusterRole`. Agents
//! talk only to the tool gateway; they get no Kubernetes API rights, so the
//! orchestrator never needs `bind`/`escalate` permissions either.

use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{
    Capabilities, ConfigMap, ConfigMapVolumeSource, Container, EmptyDirVolumeSource, EnvVar,
    LocalObjectReference, PodSecurityContext, PodSpec, ProjectedVolumeSource, ResourceRequirements, SeccompProfile,
    SecurityContext, ServiceAccount, ServiceAccountTokenProjection, Volume, VolumeMount,
    VolumeProjection,
};
use k8s_openapi::api::core::v1::Pod;
use k8s_openapi::api::networking::v1::{
    NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyPeer, NetworkPolicyPort, NetworkPolicySpec,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{LabelSelector, ObjectMeta};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use crate::ids::{AgentId, EgressTarget};
use crate::model::{Capability, Runtime, Template};

/// Label keys. Selectors depend on these, so they are fixed.
pub mod labels {
    /// Marks every object the control plane created.
    pub const MANAGED_BY: &str = "app.kubernetes.io/managed-by";
    /// Value of [`MANAGED_BY`].
    pub const MANAGER: &str = "agents-control";
    /// The agent id.
    pub const AGENT: &str = "agents.ilmal.se/agent";
    /// The template id.
    pub const TEMPLATE: &str = "agents.ilmal.se/template";
    /// The template tier.
    pub const TIER: &str = "agents.ilmal.se/tier";
}

/// Path where the gateway-audience token is mounted.
pub const TOKEN_DIR: &str = "/var/run/agents";
/// Kubernetes' minimum for projected token lifetimes.
pub const MIN_TOKEN_SECONDS: i64 = 600;
/// Non-root uid/gid the agent runs as.
pub const AGENT_UID: i64 = 65532;

/// Where a named egress target lives. Deployment-specific (private config).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EgressPeer {
    /// Labels selecting the destination namespace.
    pub namespace_labels: BTreeMap<String, String>,
    /// Labels selecting the destination pods.
    pub pod_labels: BTreeMap<String, String>,
    /// TCP port.
    pub port: i32,
}

/// Deployment-wide settings for rendering.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RenderConfig {
    /// Namespace agents run in.
    pub namespace: String,
    /// Node labels agent pods must land on.
    #[serde(default)]
    pub node_selector: BTreeMap<String, String>,
    /// Image pull secrets (names in the agent namespace) for a private
    /// registry. Only the kubelet reads them; nothing is mounted in the pod.
    #[serde(default)]
    pub image_pull_secrets: Vec<String>,
    /// Named egress targets. A template naming anything else fails to render.
    pub egress: BTreeMap<EgressTarget, EgressPeer>,
    /// Target that serves the tool gateway; always allowed.
    pub gateway_target: EgressTarget,
    /// Gateway URL handed to the agent.
    pub gateway_url: String,
    /// Audience the gateway validates tokens for.
    pub token_audience: String,
    /// Projected token lifetime; the kubelet rotates it before expiry.
    pub token_seconds: i64,
}

/// The objects for one agent, in apply order.
#[derive(Debug, Clone, PartialEq)]
pub struct Rendered {
    /// Dedicated identity.
    pub service_account: ServiceAccount,
    /// Default-deny plus the template's allowlist.
    pub network_policy: NetworkPolicy,
    /// The agent itself.
    pub pod: Pod,
    /// The skill subset the template asked for, when it asked for any: built
    /// by the control plane from a pinned commit and mounted read-only, so a
    /// skill cannot change under a running agent.
    pub skills: Option<ConfigMap>,
}

/// Why rendering refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RenderError {
    /// Template names an egress target this deployment doesn't define.
    #[error("unknown egress target {0}")]
    UnknownEgress(String),
    /// The gateway target itself is undefined.
    #[error("gateway target {0} is not defined")]
    NoGateway(String),
    /// `code-exec` granted on a standard runtime.
    #[error("code-exec granted without a sandboxed runtime")]
    CodeExecUnsandboxed,
    /// A granted capability the renderer doesn't support yet.
    #[error("capability {0} is not supported yet")]
    Unsupported(&'static str),
    /// Token lifetime below the Kubernetes minimum.
    #[error("token lifetime must be at least {MIN_TOKEN_SECONDS} seconds")]
    TokenTooShort,
}

/// Object name for everything belonging to `agent`.
#[must_use]
pub fn object_name(agent: &AgentId) -> String {
    format!("agent-{agent}")
}

/// Where the read-only skill bundle is mounted in the agent pod.
pub const SKILL_DIR: &str = "/skills";

/// Name of the per-agent skill `ConfigMap`.
#[must_use]
pub fn skills_name(agent: &AgentId) -> String {
    object_name(agent)
}

/// The skill bundle for an agent: one key per skill, holding its text.
///
/// The control plane fills this from a pinned commit; the renderer only
/// decides the shape, so a skill's contents never come from the pod.
#[must_use]
pub fn skill_bundle(agent: &AgentId, template: &Template, files: &BTreeMap<String, String>) -> Option<ConfigMap> {
    if template.skills.is_empty() {
        return None;
    }
    let data: BTreeMap<String, String> = template
        .skills
        .iter()
        .filter_map(|s| {
            let key = s.to_string();
            files.get(&key).map(|v| (key, v.clone()))
        })
        .collect();
    Some(ConfigMap {
        metadata: ObjectMeta {
            name: Some(skills_name(agent)),
            labels: Some([(labels::AGENT.to_owned(), agent.to_string())].into()),
            ..ObjectMeta::default()
        },
        data: (!data.is_empty()).then_some(data),
        // An agent's skills are frozen at spawn: nothing may edit what it was told.
        immutable: Some(true),
        ..ConfigMap::default()
    })
}

/// Render the objects for one agent: identity, network policy, pod, and the
/// read-only skill bundle when the template names skills.
///
/// # Errors
/// Returns [`RenderError`] when the template cannot be rendered safely: an
/// unknown egress target, a short token lifetime, code execution without a
/// sandbox, or a capability this build does not support.
pub fn render(
    template: &Template,
    agent: &AgentId,
    granted: &BTreeSet<Capability>,
    cfg: &RenderConfig,
) -> Result<Rendered, RenderError> {
    check_grants(template, granted, cfg)?;
    let id = Identity::new(template, agent, cfg);
    Ok(Rendered {
        service_account: service_account(&id),
        network_policy: network_policy(&id, agent, template, cfg)?,
        pod: pod(&id, template, agent, granted, cfg),
        skills: skills_config_map(&id, template, agent),
    })
}

fn check_grants(template: &Template, granted: &BTreeSet<Capability>, cfg: &RenderConfig) -> Result<(), RenderError> {
    if cfg.token_seconds < MIN_TOKEN_SECONDS {
        return Err(RenderError::TokenTooShort);
    }
    if granted.contains(&Capability::CodeExec) && template.runtime == Runtime::Standard {
        return Err(RenderError::CodeExecUnsandboxed);
    }
    if granted.contains(&Capability::PersistentState) {
        return Err(RenderError::Unsupported(Capability::PersistentState.as_str()));
    }
    Ok(())
}

fn selector(agent: &AgentId) -> BTreeMap<String, String> {
    [(labels::AGENT.to_owned(), agent.to_string())].into()
}

/// Name, namespace and labels shared by every object of one agent.
struct Identity<'a> {
    name: String,
    namespace: &'a str,
    labels: BTreeMap<String, String>,
}

impl<'a> Identity<'a> {
    fn new(template: &Template, agent: &AgentId, cfg: &'a RenderConfig) -> Self {
        let mut obj_labels = selector(agent);
        obj_labels.insert(labels::MANAGED_BY.into(), labels::MANAGER.into());
        obj_labels.insert(labels::TEMPLATE.into(), template.id.to_string());
        obj_labels.insert(labels::TIER.into(), template.tier.as_str().into());
        Self { name: object_name(agent), namespace: &cfg.namespace, labels: obj_labels }
    }

    fn meta(&self, annotations: Option<BTreeMap<String, String>>) -> ObjectMeta {
        ObjectMeta {
            name: Some(self.name.clone()),
            namespace: Some(self.namespace.to_owned()),
            labels: Some(self.labels.clone()),
            annotations,
            ..ObjectMeta::default()
        }
    }
}

fn service_account(id: &Identity) -> ServiceAccount {
    ServiceAccount {
        metadata: id.meta(None),
        automount_service_account_token: Some(false),
        ..ServiceAccount::default()
    }
}

fn network_policy(id: &Identity, agent: &AgentId, template: &Template, cfg: &RenderConfig) -> Result<NetworkPolicy, RenderError> {
    Ok(NetworkPolicy {
        metadata: id.meta(None),
        spec: Some(NetworkPolicySpec {
            pod_selector: Some(LabelSelector { match_labels: Some(selector(agent)), ..LabelSelector::default() }),
            policy_types: Some(vec!["Ingress".into(), "Egress".into()]),
            ingress: Some(vec![]),
            egress: Some(egress_rules(template, cfg)?),
        }),
    })
}

fn pod(id: &Identity, template: &Template, agent: &AgentId, granted: &BTreeSet<Capability>, cfg: &RenderConfig) -> Pod {
    Pod {
        metadata: id.meta(Some(pod_annotations(template, granted))),
        spec: Some(pod_spec(&id.name, template, agent, cfg)),
        ..Pod::default()
    }
}

fn pod_annotations(template: &Template, granted: &BTreeSet<Capability>) -> BTreeMap<String, String> {
    [
        ("agents.ilmal.se/template-version".to_owned(), template.version.to_string()),
        (
            "agents.ilmal.se/granted".to_owned(),
            granted.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(","),
        ),
    ]
    .into()
}

fn pod_spec(name: &str, template: &Template, agent: &AgentId, cfg: &RenderConfig) -> PodSpec {
    PodSpec {
        service_account_name: Some(name.to_owned()),
        automount_service_account_token: Some(false),
        enable_service_links: Some(false),
        host_network: Some(false),
        host_pid: Some(false),
        host_ipc: Some(false),
        restart_policy: Some("Never".into()),
        runtime_class_name: match &template.runtime {
            Runtime::Sandboxed { runtime_class } => Some(runtime_class.clone()),
            Runtime::Standard => None,
        },
        node_selector: (!cfg.node_selector.is_empty()).then(|| cfg.node_selector.clone()),
        image_pull_secrets: (!cfg.image_pull_secrets.is_empty()).then(|| {
            cfg.image_pull_secrets
                .iter()
                .map(|n| LocalObjectReference { name: n.clone() })
                .collect()
        }),
        security_context: Some(pod_security_context()),
        containers: vec![container(template, agent, cfg)],
        volumes: Some(volumes(template, agent, cfg)),
        ..PodSpec::default()
    }
}

fn runtime_default_seccomp() -> SeccompProfile {
    SeccompProfile { type_: "RuntimeDefault".into(), ..SeccompProfile::default() }
}

fn pod_security_context() -> PodSecurityContext {
    PodSecurityContext {
        run_as_non_root: Some(true),
        run_as_user: Some(AGENT_UID),
        run_as_group: Some(AGENT_UID),
        fs_group: Some(AGENT_UID),
        seccomp_profile: Some(runtime_default_seccomp()),
        ..PodSecurityContext::default()
    }
}

fn container_security_context() -> SecurityContext {
    SecurityContext {
        allow_privilege_escalation: Some(false),
        privileged: Some(false),
        read_only_root_filesystem: Some(true),
        run_as_non_root: Some(true),
        capabilities: Some(Capabilities { drop: Some(vec!["ALL".into()]), add: None }),
        seccomp_profile: Some(runtime_default_seccomp()),
        ..SecurityContext::default()
    }
}

fn container(template: &Template, agent: &AgentId, cfg: &RenderConfig) -> Container {
    let resources = container_resources(template);
    Container {
        name: "agent".into(),
        image: Some(template.image.clone()),
        image_pull_policy: Some("IfNotPresent".into()),
        env: Some(container_env(template, agent, cfg)),
        resources: Some(ResourceRequirements {
            requests: Some(resources.clone()),
            limits: Some(resources),
            ..ResourceRequirements::default()
        }),
        security_context: Some(container_security_context()),
        volume_mounts: Some(volume_mounts(template)),
        ..Container::default()
    }
}

fn container_resources(template: &Template) -> BTreeMap<String, Quantity> {
    [
        ("cpu".to_owned(), Quantity(template.resources.cpu.clone())),
        ("memory".to_owned(), Quantity(template.resources.memory.clone())),
    ]
    .into()
}

fn container_env(template: &Template, agent: &AgentId, cfg: &RenderConfig) -> Vec<EnvVar> {
    let env = |k: &str, v: String| EnvVar { name: k.into(), value: Some(v), ..EnvVar::default() };
    vec![
        env("AGENT_ID", agent.to_string()),
        env("TEMPLATE_ID", template.id.to_string()),
        env("GATEWAY_URL", cfg.gateway_url.clone()),
        env("GATEWAY_TOKEN_FILE", format!("{TOKEN_DIR}/token")),
    ]
}

fn volume_mounts(template: &Template) -> Vec<VolumeMount> {
    let mut mounts = vec![
        VolumeMount { name: "tmp".into(), mount_path: "/tmp".into(), ..VolumeMount::default() },
        VolumeMount { name: "gateway-token".into(), mount_path: TOKEN_DIR.into(), read_only: Some(true), ..VolumeMount::default() },
    ];
    if !template.skills.is_empty() {
        mounts.push(VolumeMount {
            name: "skills".into(),
            mount_path: SKILL_DIR.into(),
            read_only: Some(true),
            ..VolumeMount::default()
        });
    }
    mounts
}

fn volumes(template: &Template, agent: &AgentId, cfg: &RenderConfig) -> Vec<Volume> {
    let mut volumes = vec![scratch_volume(), token_volume(cfg)];
    if !template.skills.is_empty() {
        volumes.push(skills_volume(agent));
    }
    volumes
}

fn scratch_volume() -> Volume {
    Volume {
        name: "tmp".into(),
        empty_dir: Some(EmptyDirVolumeSource { size_limit: Some(Quantity("1Gi".into())), ..EmptyDirVolumeSource::default() }),
        ..Volume::default()
    }
}

fn token_volume(cfg: &RenderConfig) -> Volume {
    Volume {
        name: "gateway-token".into(),
        projected: Some(ProjectedVolumeSource {
            sources: Some(vec![VolumeProjection {
                service_account_token: Some(ServiceAccountTokenProjection {
                    audience: Some(cfg.token_audience.clone()),
                    expiration_seconds: Some(cfg.token_seconds),
                    path: "token".into(),
                }),
                ..VolumeProjection::default()
            }]),
            ..ProjectedVolumeSource::default()
        }),
        ..Volume::default()
    }
}

fn skills_volume(agent: &AgentId) -> Volume {
    Volume {
        name: "skills".into(),
        config_map: Some(ConfigMapVolumeSource { name: skills_name(agent), ..ConfigMapVolumeSource::default() }),
        ..Volume::default()
    }
}

fn skills_config_map(id: &Identity, template: &Template, agent: &AgentId) -> Option<ConfigMap> {
    (!template.skills.is_empty()).then(|| ConfigMap {
        metadata: ObjectMeta { name: Some(skills_name(agent)), ..id.meta(None) },
        ..ConfigMap::default()
    })
}

/// DNS to kube-dns, the gateway, and each named target. Nothing else.
fn egress_rules(template: &Template, cfg: &RenderConfig) -> Result<Vec<NetworkPolicyEgressRule>, RenderError> {
    let rule = |peer: &EgressPeer, protocols: &[&str]| NetworkPolicyEgressRule {
        to: Some(vec![NetworkPolicyPeer {
            namespace_selector: Some(LabelSelector { match_labels: Some(peer.namespace_labels.clone()), ..LabelSelector::default() }),
            pod_selector: Some(LabelSelector { match_labels: Some(peer.pod_labels.clone()), ..LabelSelector::default() }),
            ..NetworkPolicyPeer::default()
        }]),
        ports: Some(
            protocols
                .iter()
                .map(|p| NetworkPolicyPort { port: Some(IntOrString::Int(peer.port)), protocol: Some((*p).into()), ..NetworkPolicyPort::default() })
                .collect(),
        ),
    };

    let dns = EgressPeer {
        namespace_labels: [("kubernetes.io/metadata.name".to_owned(), "kube-system".to_owned())].into(),
        pod_labels: [("k8s-app".to_owned(), "kube-dns".to_owned())].into(),
        port: 53,
    };
    let gateway = cfg
        .egress
        .get(&cfg.gateway_target)
        .ok_or_else(|| RenderError::NoGateway(cfg.gateway_target.to_string()))?;

    let mut rules = vec![rule(&dns, &["UDP", "TCP"]), rule(gateway, &["TCP"])];
    for target in &template.egress {
        if target == &cfg.gateway_target {
            continue;
        }
        let peer = cfg.egress.get(target).ok_or_else(|| RenderError::UnknownEgress(target.to_string()))?;
        rules.push(rule(peer, &["TCP"]));
    }
    Ok(rules)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tpl(extra: &str, runtime: &str) -> Template {
        Template::from_yaml(&format!(
            "id: pr-reviewer\nversion: 3\ntier: medium\npurpose: review PRs\nimage: r/runner:1.4\nruntime: {runtime}\negress: [tool-gateway]\n{extra}"
        ))
        .expect("fixture template")
    }

    fn peer(ns: &str, app: &str, port: i32) -> EgressPeer {
        EgressPeer {
            namespace_labels: [("kubernetes.io/metadata.name".to_owned(), ns.to_owned())].into(),
            pod_labels: [("app".to_owned(), app.to_owned())].into(),
            port,
        }
    }

    fn cfg() -> RenderConfig {
        let t = |s: &str| EgressTarget::new(s).expect("fixture target");
        RenderConfig {
            namespace: "agents-exec".into(),
            node_selector: [("kubernetes.io/hostname".to_owned(), "worker-1".to_owned())].into(),
            image_pull_secrets: vec!["regcred".into()],
            egress: [
                (t("tool-gateway"), peer("agents-control", "gateway", 8080)),
                (t("llm-api"), peer("llm", "router", 8000)),
            ]
            .into(),
            gateway_target: t("tool-gateway"),
            gateway_url: "http://gateway.agents-control.svc:8080".into(),
            token_audience: "tool-gateway".into(),
            token_seconds: 600,
        }
    }

    fn agent() -> AgentId {
        AgentId::new("a-7f3c9e01").expect("fixture agent")
    }

    fn rendered() -> Rendered {
        render(&tpl("", "{ kind: standard }"), &agent(), &BTreeSet::new(), &cfg()).expect("renders")
    }

    fn spec(r: &Rendered) -> &PodSpec {
        r.pod.spec.as_ref().expect("pod spec")
    }

    #[test]
    fn never_the_default_service_account_and_no_api_token() {
        let r = rendered();
        let s = spec(&r);
        assert_eq!(s.service_account_name.as_deref(), Some("agent-a-7f3c9e01"));
        assert_ne!(s.service_account_name.as_deref(), Some("default"));
        assert_eq!(s.automount_service_account_token, Some(false));
        assert_eq!(r.service_account.automount_service_account_token, Some(false));
    }

    #[test]
    fn container_matches_the_restricted_profile() {
        let r = rendered();
        let s = spec(&r);
        let ps = s.security_context.as_ref().expect("pod sc");
        assert_eq!(ps.run_as_non_root, Some(true));
        assert_eq!(ps.seccomp_profile.as_ref().map(|p| p.type_.as_str()), Some("RuntimeDefault"));
        assert_eq!(s.containers.len(), 1);
        for c in &s.containers {
            let sc = c.security_context.as_ref().expect("container sc");
            assert_eq!(sc.allow_privilege_escalation, Some(false));
            assert_eq!(sc.privileged, Some(false));
            assert_eq!(sc.read_only_root_filesystem, Some(true));
            assert_eq!(sc.capabilities.as_ref().and_then(|c| c.drop.clone()), Some(vec!["ALL".to_owned()]));
            assert!(sc.capabilities.as_ref().and_then(|c| c.add.as_ref()).is_none());
        }
        assert_eq!(s.host_network, Some(false));
        assert_eq!(s.host_pid, Some(false));
        assert_eq!(s.host_ipc, Some(false));
        assert!(s.volumes.iter().flatten().all(|v| v.host_path.is_none()));
    }

    #[test]
    fn task_payload_and_secrets_never_reach_the_pod_spec() {
        let r = rendered();
        let s = spec(&r);
        let env: Vec<&str> = s.containers.iter().flat_map(|c| c.env.iter().flatten()).map(|e| e.name.as_str()).collect();
        assert_eq!(env, ["AGENT_ID", "TEMPLATE_ID", "GATEWAY_URL", "GATEWAY_TOKEN_FILE"]);
        assert!(s.containers.iter().flat_map(|c| c.env.iter().flatten()).all(|e| e.value_from.is_none()));
        assert!(s.volumes.iter().flatten().all(|v| v.secret.is_none()));
    }

    #[test]
    fn the_only_credential_is_a_short_gateway_token() {
        let r = rendered();
        let proj: Vec<_> = spec(&r)
            .volumes
            .iter()
            .flatten()
            .filter_map(|v| v.projected.as_ref())
            .flat_map(|p| p.sources.iter().flatten())
            .filter_map(|s| s.service_account_token.as_ref())
            .collect();
        assert_eq!(proj.len(), 1);
        let t = proj.first().expect("one token");
        assert_eq!(t.audience.as_deref(), Some("tool-gateway"));
        assert_eq!(t.expiration_seconds, Some(600));
        let mut c = cfg();
        c.token_seconds = 60;
        assert_eq!(render(&tpl("", "{ kind: standard }"), &agent(), &BTreeSet::new(), &c), Err(RenderError::TokenTooShort));
    }

    #[test]
    fn network_policy_denies_by_default_and_allows_only_the_list() {
        let r = rendered();
        let np = r.network_policy.spec.as_ref().expect("np spec");
        assert_eq!(np.policy_types.as_deref(), Some(&["Ingress".to_owned(), "Egress".to_owned()][..]));
        assert_eq!(np.ingress.as_ref().map(Vec::len), Some(0));
        let ns: Vec<String> = np
            .egress
            .iter()
            .flatten()
            .flat_map(|r| r.to.iter().flatten())
            .filter_map(|p| p.namespace_selector.as_ref()?.match_labels.as_ref()?.get("kubernetes.io/metadata.name").cloned())
            .collect();
        assert_eq!(ns, ["kube-system", "agents-control"]);
        assert!(np.egress.iter().flatten().flat_map(|r| r.to.iter().flatten()).all(|p| p.ip_block.is_none()));
        let sel = np.pod_selector.as_ref().and_then(|s| s.match_labels.as_ref());
        assert_eq!(sel.and_then(|m| m.get(labels::AGENT)).map(String::as_str), Some("a-7f3c9e01"));
    }

    #[test]
    fn unknown_egress_target_fails_closed() {
        let t = Template::from_yaml(
            "id: x\nversion: 1\ntier: low\npurpose: p\nimage: r/i:1\nruntime: { kind: standard }\negress: [whole-internet]\n",
        )
        .expect("fixture");
        assert_eq!(render(&t, &agent(), &BTreeSet::new(), &cfg()), Err(RenderError::UnknownEgress("whole-internet".into())));
    }

    #[test]
    fn code_exec_needs_the_sandbox_runtime_class() {
        let granted: BTreeSet<_> = [Capability::CodeExec].into();
        let std_tpl = tpl("", "{ kind: standard }");
        assert_eq!(render(&std_tpl, &agent(), &granted, &cfg()), Err(RenderError::CodeExecUnsandboxed));
        let sb = tpl("grantable: [code-exec]", "{ kind: sandboxed, runtime_class: gvisor }");
        let r = render(&sb, &agent(), &granted, &cfg()).expect("renders");
        assert_eq!(spec(&r).runtime_class_name.as_deref(), Some("gvisor"));
    }

    #[test]
    fn every_example_template_renders_to_the_same_bytes() {
        use sha2::{Digest, Sha256};
        let sources = [
            include_str!("../../../examples/templates/catalog-analyst.yaml"),
            include_str!("../../../examples/templates/docs-summarizer.yaml"),
            include_str!("../../../examples/templates/refund-reconciler.yaml"),
            include_str!("../../../examples/templates/repo-fix.yaml"),
        ];
        let mut templates: Vec<Template> = sources.iter().map(|s| Template::from_yaml(s).expect("example")).collect();
        templates.push(tpl("grantable: [code-exec]", "{ kind: sandboxed, runtime_class: gvisor }"));
        let bare = RenderConfig { node_selector: BTreeMap::new(), image_pull_secrets: Vec::new(), ..cfg() };
        let mut json = String::new();
        for t in &templates {
            let mut grants = vec![BTreeSet::new()];
            if t.grantable.contains(&Capability::CodeExec) {
                grants.push([Capability::CodeExec].into());
            }
            for granted in &grants {
                for c in [cfg(), bare.clone()] {
                    let r = render(t, &agent(), granted, &c).expect("renders");
                    json += &serde_json::to_string(&(&r.service_account, &r.network_policy, &r.pod, &r.skills)).expect("json");
                    json.push('\n');
                }
            }
        }
        assert_eq!(
            hex::encode(Sha256::digest(json.as_bytes())),
            "24422821020c4b3db93ad439ecb8e244fcdb6c32a0f1046c9d663ec6e7fb1568"
        );
    }

    #[test]
    fn pods_are_pinned_and_never_restart_on_their_own() {
        let r = rendered();
        let s = spec(&r);
        assert_eq!(s.restart_policy.as_deref(), Some("Never"));
        assert_eq!(
            s.node_selector
                .as_ref()
                .and_then(|m| m.get("kubernetes.io/hostname"))
                .map(String::as_str),
            Some("worker-1")
        );
        assert_eq!(
            s.image_pull_secrets
                .as_ref()
                .map(|v| v.iter().map(|r| r.name.as_str()).collect::<Vec<_>>()),
            Some(vec!["regcred"])
        );
        assert_eq!(r.pod.metadata.namespace.as_deref(), Some("agents-exec"));
    }
}
