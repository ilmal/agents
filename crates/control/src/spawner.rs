//! Applies rendered objects to the cluster, or only logs them (dry run).
//! Apply order puts the `NetworkPolicy` first, so the pod never exists
//! without its egress fence. Deleting the pod also invalidates its bound
//! gateway token, which is how a kill revokes credentials.

use std::collections::BTreeSet;

use agents_core::render::Rendered;
use k8s_openapi::api::core::v1::{Pod, ServiceAccount};
use k8s_openapi::api::networking::v1::NetworkPolicy;
use k8s_openapi::api::node::v1::RuntimeClass;
use kube::api::{DeleteParams, ListParams, LogParams, PostParams};
use kube::{Api, Client};

/// Spawner error.
#[derive(Debug, thiserror::Error)]
pub enum SpawnError {
    /// Kubernetes API.
    #[error("kubernetes: {0}")]
    Kube(#[from] kube::Error),
}

/// Where objects go.
#[derive(Clone)]
pub enum Spawner {
    /// A real cluster.
    Kube {
        /// Client using the pod's own service account.
        client: Client,
        /// Namespace agents run in.
        namespace: String,
    },
    /// Log only.
    DryRun,
}

impl Spawner {
    /// Connect with in-cluster (or kubeconfig) credentials.
    pub async fn kube(namespace: String) -> Result<Self, SpawnError> {
        Ok(Self::Kube { client: Client::try_default().await?, namespace })
    }

    /// Whether the agent's pod has stopped for good: deleted, or terminated.
    ///
    /// Pods run with `restartPolicy: Never`, so a runner that crashes leaves
    /// its pod behind in phase `Failed` rather than disappearing. A pod that
    /// exits without posting a result would leave its agent `running` forever,
    /// because nothing else notices; the reaper uses this to find those.
    /// `None` means "can't tell" (dry-run mode), which must never be read as
    /// "gone".
    pub async fn pod_stopped(&self, object_name: &str) -> Result<Option<bool>, SpawnError> {
        match self {
            Self::DryRun => Ok(None),
            Self::Kube { client, namespace } => {
                let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
                match pods.get(object_name).await {
                    Ok(p) => {
                        let phase = p.status.and_then(|s| s.phase);
                        Ok(Some(matches!(phase.as_deref(), Some("Failed" | "Succeeded"))))
                    }
                    Err(kube::Error::Api(s)) if s.code == 404 => Ok(Some(true)),
                    Err(e) => Err(e.into()),
                }
            }
        }
    }

    /// The tail of the pod's log, or `None` in dry-run mode. Read before the
    /// pod is deleted, because the kubelet's log goes with it.
    pub async fn logs(&self, object_name: &str, lines: i64) -> Result<Option<String>, SpawnError> {
        match self {
            Self::DryRun => Ok(None),
            Self::Kube { client, namespace } => {
                let pods: Api<Pod> = Api::namespaced(client.clone(), namespace);
                let log = LogParams { tail_lines: Some(lines), ..LogParams::default() };
                match pods.logs(object_name, &log).await {
                    Ok(text) => Ok(Some(text)),
                    Err(e) if is_log_missing(&e) => Ok(Some(String::new())),
                    Err(e) => Err(e.into()),
                }
            }
        }
    }

    /// `RuntimeClass` names that exist. Empty in dry-run mode, so code
    /// execution is refused there as well.
    pub async fn runtime_classes(&self) -> Result<BTreeSet<String>, SpawnError> {
        match self {
            Self::DryRun => Ok(BTreeSet::new()),
            Self::Kube { client, .. } => {
                let api: Api<RuntimeClass> = Api::all(client.clone());
                let list = api.list(&ListParams::default()).await?;
                Ok(list.items.into_iter().filter_map(|r| r.metadata.name).collect())
            }
        }
    }

    /// Create the agent's objects. On a partial failure the objects that
    /// were created are removed again.
    pub async fn apply(&self, r: &Rendered) -> Result<(), SpawnError> {
        match self {
            Self::DryRun => {
                tracing::info!(
                    network_policy = %serde_json::to_string(&r.network_policy).unwrap_or_default(),
                    service_account = %serde_json::to_string(&r.service_account).unwrap_or_default(),
                    pod = %serde_json::to_string(&r.pod).unwrap_or_default(),
                    "dry run: would apply"
                );
                Ok(())
            }
            Self::Kube { client, namespace } => {
                let pp = PostParams::default();
                let np: Api<NetworkPolicy> = Api::namespaced(client.clone(), namespace);
                let sa: Api<ServiceAccount> = Api::namespaced(client.clone(), namespace);
                let pod: Api<Pod> = Api::namespaced(client.clone(), namespace);
                np.create(&pp, &r.network_policy).await?;
                if let Some(cm) = &r.skills {
                    let cms: Api<k8s_openapi::api::core::v1::ConfigMap> =
                        Api::namespaced(client.clone(), namespace);
                    if let Err(e) = cms.create(&pp, cm).await {
                        self.cleanup(r).await;
                        return Err(e.into());
                    }
                }
                if let Err(e) = sa.create(&pp, &r.service_account).await {
                    self.cleanup(r).await;
                    return Err(e.into());
                }
                if let Err(e) = pod.create(&pp, &r.pod).await {
                    self.cleanup(r).await;
                    return Err(e.into());
                }
                Ok(())
            }
        }
    }

    /// Delete the agent's objects: pod first (stops it and voids its token),
    /// then its identity, then its fence.
    pub async fn delete(&self, object_name: &str) -> Result<(), SpawnError> {
        match self {
            Self::DryRun => {
                tracing::info!(object_name, "dry run: would delete");
                Ok(())
            }
            Self::Kube { client, namespace } => {
                let dp = DeleteParams { grace_period_seconds: Some(0), ..DeleteParams::default() };
                let pod: Api<Pod> = Api::namespaced(client.clone(), namespace);
                let sa: Api<ServiceAccount> = Api::namespaced(client.clone(), namespace);
                let np: Api<NetworkPolicy> = Api::namespaced(client.clone(), namespace);
                ignore_missing(pod.delete(object_name, &dp).await.map(|_| ()))?;
                ignore_missing(sa.delete(object_name, &dp).await.map(|_| ()))?;
                ignore_missing(np.delete(object_name, &dp).await.map(|_| ()))?;
                // The skill bundle carries the agent's name; a missing one is
                // fine for templates that asked for no skills.
                let cms: Api<k8s_openapi::api::core::v1::ConfigMap> =
                    Api::namespaced(client.clone(), namespace);
                ignore_missing(cms.delete(object_name, &dp).await.map(|_| ()))?;
                Ok(())
            }
        }
    }

    async fn cleanup(&self, r: &Rendered) {
        if let Some(name) = r.pod.metadata.name.as_deref()
            && let Err(e) = self.delete(name).await
        {
            tracing::error!(error = %e, name, "cleanup after failed apply");
        }
    }
}

/// A pod the API server cannot serve logs for: gone, or never started.
fn is_log_missing(e: &kube::Error) -> bool {
    matches!(e, kube::Error::Api(s) if s.code == 404 || s.code == 400)
}

fn ignore_missing(r: Result<(), kube::Error>) -> Result<(), SpawnError> {
    match r {
        Err(kube::Error::Api(s)) if s.code == 404 => Ok(()),
        other => other.map_err(Into::into),
    }
}
