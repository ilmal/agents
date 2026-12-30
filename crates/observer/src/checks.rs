//! The configured checks. Each is a fixed question with a fixed shape of
//! answer; none takes a URL or a command from the caller.

use std::time::Duration;

use serde::Deserialize;
use serde_json::{Value, json};
use sqlx::{Column, Row};

/// One named check the operator configured.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CheckConfig {
    /// Cluster health: node status, and pods not Running/Succeeded.
    ClusterHealth,
    /// Crashed or restarting pods with their last log tail.
    CrashLoop {
        /// Namespaces to look in.
        namespaces: Vec<String>,
        /// How much of the last log to include per pod.
        #[serde(default = "default_log_lines")]
        log_lines: i64,
    },
    /// Disk/storage: node filesystem and PVC usage where exposed.
    Storage,
    /// A read-only HTTP GET to a fixed URL (health endpoint) with a status and
    /// latency, never following redirects off the host.
    HttpProbe {
        /// The URL to GET.
        url: String,
        /// Expected status (default 200).
        #[serde(default = "default_expect")]
        expect: u16,
        /// Per-probe timeout.
        #[serde(default = "default_timeout")]
        timeout_secs: u64,
    },
    /// Orphans from a host-exported snapshot: tmux sessions and temp dirs
    /// older than `older_than_hours`, which no running agent claims. Read-only:
    /// it reports, the reaper (run by a person or a critical agent) removes.
    HostOrphans {
        /// Path to the snapshot the host exporter writes.
        file: String,
        /// Only entries at least this old are reported.
        older_than_hours: u64,
    },
    /// The age of the newest file under each configured directory. A backup
    /// that quietly stopped is visible as an age past `max_age_hours`.
    BackupFreshness {
        /// Directories to inspect.
        paths: Vec<String>,
        /// Age beyond which a directory is stale.
        max_age_hours: u64,
    },
    /// The health of a `CronJob`: when its newest successful run completed, and
    /// whether the most recent runs failed. This is the real backup signal —
    /// the dumps live on another host, but the job that ships them runs here.
    CronJobAge {
        /// Namespace of the `CronJob`.
        namespace: String,
        /// `CronJob` name.
        name: String,
        /// Age beyond which the last success is stale.
        max_age_hours: u64,
    },
    /// Live resource usage from the Metrics API: per-node CPU and memory
    /// against their allocatable limits, and the top pods by memory and CPU.
    /// This is what turns "no pressure" into actual numbers a report can quote.
    ResourceUsage {
        /// How many pods to include in each top list.
        #[serde(default = "default_top_pods")]
        top: u32,
    },
    /// A read-only SQL query against a configured database, returning at most
    /// `limit` rows. The query is fixed by the operator.
    Sql {
        /// The connection string file (read-only role).
        url_file: String,
        /// The query to run.
        query: String,
    },
}

fn default_top_pods() -> u32 {
    8
}

/// A Kubernetes resource quantity ("13461m", "56436Mi", "60511300Ki") as bytes
/// or millicores. Handles the suffixes this cluster actually produces.
fn parse_quantity(q: &str) -> f64 {
    let q = q.trim();
    let (num, suffix) = q.split_at(q.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+')).unwrap_or(q.len()));
    let v: f64 = num.parse().unwrap_or(0.0);
    match suffix {
        // Metrics API reports CPU as nanocores ("1234567890n"); the sub-milli
        // suffixes are what make CPU numbers real instead of 1e10 garbage.
        "n" => v * 1e-9,
        "u" => v * 1e-6,
        "m" => v / 1000.0,
        "Ki" => v * 1024.0,
        "Mi" => v * 1024.0 * 1024.0,
        "Gi" => v * 1024.0 * 1024.0 * 1024.0,
        "Ti" => v * 1024.0 * 1024.0 * 1024.0 * 1024.0,
        "k" => v * 1000.0,
        "M" => v * 1e6,
        "G" => v * 1e9,
        "T" => v * 1e12,
        _ => v,
    }
}

/// Live usage from the Metrics API: per node, CPU/mem vs allocatable with
/// percentages; top pods by memory and by CPU. This is what turns "no
/// pressure" into the numbers a report can quote.
async fn resource_usage(client: &kube::Client, max_pods: u32) -> CheckResult {
    // The Metrics API is fetched raw: k8s-openapi 0.26 does not ship the
    // metrics types, and the JSON shapes we need are small and stable.
    let req = |path: &str| http::Request::builder().uri(path).body(Vec::new()).map_err(|e| e.to_string());
    let nodes_raw = client.request_text(req("/apis/metrics.k8s.io/v1beta1/nodes")?).await.map_err(|e| e.to_string())?;
    let pods_raw = client.request_text(req("/apis/metrics.k8s.io/v1beta1/pods")?).await.map_err(|e| e.to_string())?;
    let nodes_json: Value = serde_json::from_str(&nodes_raw).map_err(|e| e.to_string())?;
    let pods_json: Value = serde_json::from_str(&pods_raw).map_err(|e| e.to_string())?;

    // Allocatable per node, from core/v1 nodes.
    let node_list: kube::Api<k8s_openapi::api::core::v1::Node> = kube::Api::all(client.clone());
    let node_list = node_list.list(&kube::api::ListParams::default()).await.map_err(|e| e.to_string())?;
    let mut allocatable: std::collections::BTreeMap<_, _> = std::collections::BTreeMap::default();
    for n in &node_list.items {
        let name = n.metadata.name.clone().unwrap_or_default();
        let a = n.status.as_ref().and_then(|s| s.allocatable.as_ref());
        let cores = a.and_then(|a| a.get("cpu")).map_or(0.0, |q| parse_quantity(&q.0));
        let bytes = a.and_then(|a| a.get("memory")).map_or(0.0, |q| parse_quantity(&q.0));
        allocatable.insert(name, (cores, bytes));
    }

    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let mut node_rows: Vec<Value> = Vec::new();
    for m in nodes_json.get("items").and_then(Value::as_array).into_iter().flatten() {
        let name = m.pointer("/metadata/name").and_then(Value::as_str).unwrap_or_default().to_owned();
        let Some((alloc_cores, alloc_bytes)) = allocatable.get(&name) else { continue };
        let cpu_cores = m.pointer("/usage/cpu").and_then(Value::as_str).map_or(0.0, parse_quantity);
        let mem_bytes = m.pointer("/usage/memory").and_then(Value::as_str).map_or(0.0, parse_quantity);
        let cpu_pct = if *alloc_cores > 0.0 { (cpu_cores / *alloc_cores * 1000.0).round() / 10.0 } else { 0.0 };
        let mem_pct = if *alloc_bytes > 0.0 { (mem_bytes / *alloc_bytes * 1000.0).round() / 10.0 } else { 0.0 };
        node_rows.push(json!({
            "node": name,
            "cpu_cores": (cpu_cores * 100.0).round() / 100.0,
            "cpu_percent": cpu_pct,
            "cpu_allocatable_cores": alloc_cores,
            "mem_mib": (mem_bytes / 1_048_576.0 * 10.0).round() / 10.0,
            "mem_percent": mem_pct,
            "mem_allocatable_mib": (alloc_bytes / 1_048_576.0 * 10.0).round() / 10.0,
        }));
    }
    node_rows.sort_by(|a, b| {
        let k = |v: &Value| v.get("mem_percent").and_then(Value::as_f64).unwrap_or(0.0);
        k(b).total_cmp(&k(a))
    });

    let mut pod_rows: Vec<Value> = Vec::new();
    for p in pods_json.get("items").and_then(Value::as_array).into_iter().flatten() {
        let ns = p.pointer("/metadata/namespace").and_then(Value::as_str).unwrap_or_default().to_owned();
        let name = p.pointer("/metadata/name").and_then(Value::as_str).unwrap_or_default().to_owned();
        let (cpu_m, mem_b) = p.get("containers").and_then(Value::as_array).into_iter().flatten().fold((0.0, 0.0), |(c, m), ct| {
            let u = ct.get("usage").cloned().unwrap_or(Value::Null);
            (c + u.get("cpu").and_then(Value::as_str).map_or(0.0, parse_quantity), m + u.get("memory").and_then(Value::as_str).map_or(0.0, parse_quantity))
        });
        pod_rows.push(json!({
            "namespace": ns, "pod": name,
            "cpu_cores": (cpu_m * 1000.0).round() / 1000.0,
            "mem_mib": (mem_b / 1_048_576.0 * 10.0).round() / 10.0,
        }));
    }
    let top = |rows: &mut Vec<Value>, key: &str, max: u32| {
        rows.sort_by(|a, b| {
            let k = |v: &Value, key: &str| v.get(key).and_then(Value::as_f64).unwrap_or(0.0);
            k(b, key).total_cmp(&k(a, key))
        });
        rows.iter().take(usize::try_from(max).unwrap_or(usize::MAX)).cloned().collect::<Vec<_>>()
    };
    let by_mem = top(&mut pod_rows.clone(), "mem_mib", max_pods);
    let by_cpu = top(&mut pod_rows, "cpu_cores", max_pods);

    Ok(json!({
        "measured_at": now,
        "nodes": node_rows,
        "top_pods_by_memory": by_mem,
        "top_pods_by_cpu": by_cpu,
        "pod_count": pods_json.get("items").and_then(Value::as_array).map_or(0, std::vec::Vec::len),
    }))
}

fn default_log_lines() -> i64 {
    40
}
fn default_expect() -> u16 {
    200
}
fn default_timeout() -> u64 {
    10
}

/// What a check produced.
pub type CheckResult = Result<Value, String>;

/// Run one named check.
pub async fn run(cfg: &CheckConfig, client: &kube::Client, http: &reqwest::Client) -> CheckResult {
    match cfg {
        CheckConfig::ClusterHealth => cluster_health(client).await,
        CheckConfig::CrashLoop { namespaces, log_lines } => crash_loop(client, namespaces, *log_lines).await,
        CheckConfig::Storage => storage(client).await,
        CheckConfig::BackupFreshness { paths, max_age_hours } => backup_freshness(paths, *max_age_hours),
        CheckConfig::HostOrphans { file, older_than_hours } => host_orphans(file, *older_than_hours),
        CheckConfig::HttpProbe { url, expect, timeout_secs } => http_probe(http, url, *expect, *timeout_secs).await,
        CheckConfig::CronJobAge { namespace, name, max_age_hours } => cronjob_age(client, namespace, name, *max_age_hours).await,
        CheckConfig::ResourceUsage { top } => resource_usage(client, *top).await,
        CheckConfig::Sql { url_file, query } => sql(url_file, query).await,
    }
}

/// Newest successful completion for a `CronJob`, from the jobs still listed
/// and from the `CronJob`'s own status. The status keeps `lastSuccessfulTime`
/// after the successful Job object is gone (`ttlSecondsAfterFinished`), which
/// is the normal state an hour after a good run.
fn newest_success(jobs: Option<(i64, String)>, cronjob: Option<i64>, name: &str) -> Option<(i64, String)> {
    let from_cronjob = cronjob.map(|ts| (ts, format!("{name} (cronjob status)")));
    match (jobs, from_cronjob) {
        (Some(j), Some(c)) if j.0 >= c.0 => Some(j),
        (_, Some(c)) => Some(c),
        (j, None) => j,
    }
}

/// A `CronJob`'s recent runs: newest successful completion, newest failure.
async fn cronjob_age(client: &kube::Client, namespace: &str, name: &str, max_age_hours: u64) -> CheckResult {
    use k8s_openapi::api::batch::v1::{CronJob, Job};
    let api: kube::Api<Job> = kube::Api::namespaced(client.clone(), namespace);
    let list = api.list(&kube::api::ListParams::default()).await.map_err(|e| e.to_string())?;
    let cronjobs: kube::Api<CronJob> = kube::Api::namespaced(client.clone(), namespace);
    let cronjob_success = match cronjobs.get(name).await {
        Ok(c) => c.status.as_ref().and_then(|s| s.last_successful_time.as_ref()).map(|t| t.0.timestamp()),
        Err(kube::Error::Api(e)) if e.code == 404 => None,
        Err(e) => return Err(e.to_string()),
    };
    let now = std::time::SystemTime::now();
    let mut last_success: Option<(i64, String)> = None;
    let mut last_failure: Option<i64> = None;
    let mut recent: Vec<Value> = Vec::new();
    for j in &list.items {
        let st = j.status.as_ref();
        let mut succeeded = st.and_then(|s| s.succeeded).unwrap_or(0);
        let failed = st.and_then(|s| s.failed).unwrap_or(0);
        if failed > 0 && succeeded == 0 {
            succeeded = 0;
        }
        let complete_at = st.and_then(|s| s.completion_time.as_ref()).map(|t| t.0.timestamp());
        let is_ours = j.metadata.name.as_deref().is_some_and(|n| n.starts_with(name));
        if !is_ours {
            continue;
        }
        if succeeded > 0 {
            if let Some(ts) = complete_at
                && last_success.as_ref().is_none_or(|(prev, _)| ts > *prev)
            {
                last_success = Some((ts, j.metadata.name.clone().unwrap_or_default()));
            }
        } else if failed > 0 {
            let when = st.and_then(|s| s.start_time.as_ref()).map(|t| t.0.timestamp());
            if let Some(w) = when {
                last_failure = Some(last_failure.map_or(w, |p| p.max(w)));
            }
        }
        recent.push(json!({ "job": j.metadata.name, "succeeded": st.and_then(|s| s.succeeded).unwrap_or(0), "failed": failed }));
    }
    recent.sort_by(|a, b| b["job"].as_str().unwrap_or("").cmp(a["job"].as_str().unwrap_or("")));
    recent.truncate(5);
    last_success = newest_success(last_success, cronjob_success, name);
    let now_ts = now.duration_since(std::time::UNIX_EPOCH).map_or(0_i64, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
    // Hours to one decimal, computed in integer tenths to avoid float casts.
    let age_hours = |ts: i64| -> Option<Value> {
        let secs = u64::try_from(now_ts.saturating_sub(ts).max(0)).unwrap_or(u64::MAX);
        let hours = (Duration::from_secs(secs).as_secs_f64() / 3600.0 * 10.0).round() / 10.0;
        serde_json::Number::from_f64(hours).map(Value::Number)
    };
    let last_success_age_hours = last_success.as_ref().and_then(|(ts, _)| age_hours(*ts));
    let max_age_secs = max_age_hours.saturating_mul(3600);
    let stale = last_success.as_ref().is_none_or(|(ts, _)| {
        u64::try_from(now_ts.saturating_sub(*ts).max(0)).unwrap_or(u64::MAX) > max_age_secs
    });
    Ok(json!({
        "cronjob": format!("{namespace}/{name}"),
        "last_success": last_success.as_ref().map(|(_, n)| n.clone()),
        "last_success_age_hours": last_success_age_hours,
        "last_failure_age_hours": last_failure.and_then(age_hours),
        "stale": stale,
        "max_age_hours": max_age_hours,
        "recent_jobs": recent,
    }))
}

async fn cluster_health(client: &kube::Client) -> CheckResult {
    use k8s_openapi::api::core::v1::Node;
    let nodes: kube::Api<Node> = kube::Api::all(client.clone());
    let list = nodes.list(&kube::api::ListParams::default()).await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for n in &list.items {
        let name = n.metadata.name.clone().unwrap_or_default();
        let ready = n
            .status
            .as_ref()
            .and_then(|s| s.conditions.as_ref())
            .and_then(|c| c.iter().find(|c| c.type_ == "Ready").map(|c| c.status == "True"))
            .unwrap_or(false);
        let pressure: Vec<String> = n
            .status
            .as_ref()
            .and_then(|s| s.conditions.as_ref())
            .map_or_else(Vec::new, |c| c.iter().filter(|c| c.type_.ends_with("Pressure") && c.status == "True").map(|c| c.type_.clone()).collect());
        let unschedulable = n.spec.as_ref().and_then(|s| s.unschedulable).unwrap_or(false);
        out.push(json!({ "node": name, "ready": ready, "pressure": pressure, "unschedulable": unschedulable }));
    }
    Ok(json!({ "nodes": out }))
}

fn restarts_of(statuses: &[k8s_openapi::api::core::v1::ContainerStatus]) -> i32 {
    statuses.iter().map(|c| c.restart_count).sum()
}

/// Cap on pods returned with log tails. Measured 2026-12-20: a Failed-pod
/// pile-up returned 3079 entries (~387 KB), the gateway's 256 KB body limit
/// answered 413: null and the crashloop-triage run died with no report.
/// Crashlooping pods are listed first, then down pods, then Failed ones;
/// `total_unhealthy` and `omitted` say how many were left out.
const MAX_CRASHLOOP_PODS: usize = 25;
/// Per-pod log tail kept: 25 × 2500 stays far below the 256 KB body limit.
const MAX_LOG_TAIL_CHARS: usize = 2500;

async fn crash_loop(client: &kube::Client, namespaces: &[String], log_lines: i64) -> CheckResult {
    use k8s_openapi::api::core::v1::Pod;
    // (priority, restarts, namespace, pod, phase, reason) — logs fetched after the cap.
    struct Bad {
        priority: u8,
        restarts: i32,
        namespace: String,
        name: String,
        phase: String,
        reason: String,
    }
    let mut bad: Vec<Bad> = Vec::new();
    for ns in namespaces {
        let api: kube::Api<Pod> = kube::Api::namespaced(client.clone(), ns);
        let Ok(list) = api.list(&kube::api::ListParams::default()).await else { continue };
        for p in &list.items {
            let name = p.metadata.name.clone().unwrap_or_default();
            let phase = p.status.as_ref().and_then(|s| s.phase.clone()).unwrap_or_default();
            let statuses = p.status.as_ref().and_then(|s| s.container_statuses.clone()).unwrap_or_default();
            let crash = statuses.iter().any(|c| c.restart_count > 0 && c.state.as_ref().and_then(|s| s.waiting.as_ref()).and_then(|w| w.reason.as_deref()) == Some("CrashLoopBackOff"));
            // A pod that is merely starting (Pending/ContainerCreating) is not
            // unhealthy yet — and our own freshly-spawned monitoring pods are
            // exactly that, so counting them would make the check report
            // itself. Only a pod that is down, or restarting, is unhealthy.
            let starting = matches!(phase.as_str(), "Pending" | "ContainerCreating")
                && restarts_of(&statuses) == 0
                && statuses.iter().all(|c| c.state.as_ref().and_then(|s| s.waiting.as_ref()).and_then(|w| w.reason.as_deref()).is_none_or(|r| r == "ContainerCreating"));
            let terminal_bad = matches!(phase.as_str(), "Failed" | "Unknown");
            let not_good = crash || terminal_bad || (!starting && !matches!(phase.as_str(), "Running" | "Succeeded"));
            if !not_good {
                continue;
            }
            let restarts: i32 = statuses.iter().map(|c| c.restart_count).sum();
            let reason: String = statuses
                .iter()
                .filter_map(|c| c.state.as_ref().and_then(|s| s.waiting.as_ref()).and_then(|w| w.reason.clone()))
                .collect::<Vec<_>>()
                .join(",");
            let priority = if crash {
                0
            } else if !matches!(phase.as_str(), "Failed" | "Unknown") {
                1
            } else {
                2
            };
            bad.push(Bad { priority, restarts, namespace: ns.clone(), name, phase, reason });
        }
    }
    let total = bad.len();
    bad.sort_by(|a, b| (a.priority, b.restarts).cmp(&(b.priority, a.restarts)));
    bad.truncate(MAX_CRASHLOOP_PODS);
    let mut out = Vec::new();
    for b in &bad {
        let api: kube::Api<Pod> = kube::Api::namespaced(client.clone(), &b.namespace);
        let log = api.logs(&b.name, &kube::api::LogParams { tail_lines: Some(log_lines), ..Default::default() }).await.unwrap_or_default();
        let tail: String = log.chars().take(MAX_LOG_TAIL_CHARS).collect();
        out.push(json!({ "namespace": b.namespace, "pod": b.name, "phase": b.phase, "restarts": b.restarts, "reason": b.reason, "log_tail": tail }));
    }
    Ok(json!({ "unhealthy": out, "total_unhealthy": total, "omitted": total.saturating_sub(out.len()) }))
}

async fn storage(client: &kube::Client) -> CheckResult {
    use k8s_openapi::api::core::v1::Node;
    let nodes: kube::Api<Node> = kube::Api::all(client.clone());
    let list = nodes.list(&kube::api::ListParams::default()).await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for n in &list.items {
        let name = n.metadata.name.clone().unwrap_or_default();
        // Report each pressure condition on its own: `find` on an OR returned
        // whichever came first, so DiskPressure was invisible whenever a node
        // also carried a MemoryPressure condition.
        let cond = |kind: &str| {
            n.status
                .as_ref()
                .and_then(|s| s.conditions.as_ref())
                .and_then(|c| c.iter().find(|c| c.type_ == kind))
                .map(|c| c.status.clone())
        };
        let disk = cond("DiskPressure");
        let memory = cond("MemoryPressure");
        // Allocatable memory is the one capacity number the API exposes.
        let mem = n.status.as_ref().and_then(|s| s.allocatable.as_ref()).and_then(|a| a.get("memory")).map(|q| q.0.clone());
        out.push(json!({ "node": name, "disk_pressure": disk, "memory_pressure": memory, "allocatable_memory": mem }));
    }
    Ok(json!({ "nodes": out }))
}

/// Convert a non-negative finite f64 to u64 without the workspace `as` lint.
fn secs_of(f: f64) -> u64 {
    if f.is_finite() && f > 0.0 { f.round().to_string().parse::<u64>().unwrap_or(0) } else { 0 }
}

/// Read the host snapshot and report entries older than the threshold.
fn host_orphans(file: &str, older_than_hours: u64) -> CheckResult {
    let text = std::fs::read_to_string(file).map_err(|e| format!("{file}: {e}"))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("snapshot not JSON: {e}"))?;
    let cutoff_secs = older_than_hours.saturating_mul(3600);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let age = |ts: u64| now.saturating_sub(ts) >= cutoff_secs;
    let mut sessions = Vec::new();
    for s in v.get("tmux_sessions").and_then(Value::as_array).into_iter().flatten() {
        let created = s.get("created").and_then(Value::as_u64).unwrap_or(0);
        if age(created) {
            sessions.push(json!({ "name": s.get("name").cloned().unwrap_or(Value::Null), "age_hours": now.saturating_sub(created) / 3600 }));
        }
    }
    let mut dirs = Vec::new();
    for d in v.get("temp_dirs").and_then(Value::as_array).into_iter().flatten() {
        let mtime = secs_of(d.get("mtime").and_then(Value::as_f64).unwrap_or(0.0));
        if age(mtime) {
            dirs.push(json!({ "path": d.get("path").cloned().unwrap_or(Value::Null), "age_hours": now.saturating_sub(mtime) / 3600 }));
        }
    }
    Ok(json!({ "older_than_hours": older_than_hours, "tmux_sessions": sessions, "temp_dirs": dirs }))
}

/// The newest modification time under each path, and whether it is fresh.
#[allow(clippy::unnecessary_wraps)] // kept Result to match the other checks
fn backup_freshness(paths: &[String], max_age_hours: u64) -> CheckResult {
    let now = std::time::SystemTime::now();
    let window = Duration::from_secs(max_age_hours.saturating_mul(3600));
    let mut out = Vec::new();
    for path in paths {
        let newest = newest_mtime(std::path::Path::new(path), 0);
        let (age_hours, fresh) = match newest {
            Some(t) => {
                let age = now.duration_since(t).unwrap_or_default();
                (Some(age.as_secs_f64() / 3600.0), age <= window)
            }
            None => (None, false),
        };
        out.push(json!({ "path": path, "age_hours": age_hours, "fresh": fresh, "max_age_hours": max_age_hours }));
    }
    Ok(json!({ "backups": out }))
}

/// The newest mtime under `p`, depth-limited so a huge tree cannot stall it.
fn newest_mtime(p: &std::path::Path, depth: u32) -> Option<std::time::SystemTime> {
    if depth > 4 {
        return None;
    }
    let meta = std::fs::metadata(p).ok()?;
    let mut newest = if meta.is_file() { meta.modified().ok() } else { None };
    if meta.is_dir() {
        for entry in std::fs::read_dir(p).ok()?.flatten() {
            if let Some(t) = newest_mtime(&entry.path(), depth + 1) {
                newest = Some(newest.map_or(t, |cur| cur.max(t)));
            }
        }
    }
    newest
}

async fn http_probe(http: &reqwest::Client, url: &str, expect: u16, timeout_secs: u64) -> CheckResult {
    let started = std::time::Instant::now();
    let sent = http.get(url).timeout(Duration::from_secs(timeout_secs)).send().await;
    match sent {
        Ok(r) => {
            let status = r.status().as_u16();
            Ok(json!({ "url": url, "status": status, "ok": status == expect, "expected": expect, "ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX) }))
        }
        Err(e) => Ok(json!({ "url": url, "ok": false, "error": e.to_string(), "ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX) })),
    }
}

/// A read-only SQL check. Uses the same `sqlx` pool type the other crates do;
/// the connection string is read from the operator's file, and a read-only
/// role is what makes "read-only" true at the database, not just by intent.
async fn sql(url_file: &str, query: &str) -> CheckResult {
    let url = std::fs::read_to_string(url_file).map_err(|e| format!("{url_file}: {e}"))?.trim().to_owned();
    let pool = sqlx::PgPool::connect(&url).await.map_err(|e| e.to_string())?;
    let rows = sqlx::query(sqlx::AssertSqlSafe(query.to_owned())).fetch_all(&pool).await.map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in rows.iter().take(100) {
        let mut obj = serde_json::Map::new();
        for (i, col) in row.columns().iter().enumerate() {
            // Try the common typed columns first, then fall back to text, so a
            // count or a timestamp is not silently turned into a string.
            let v: Value = if let Ok(n) = row.try_get::<Option<i64>, _>(i) {
                n.map_or(Value::Null, Into::into)
            } else if let Ok(f) = row.try_get::<Option<f64>, _>(i) {
                serde_json::Number::from_f64(f.unwrap_or_default()).map_or(Value::Null, Value::Number)
            } else {
                row.try_get::<Option<String>, _>(i).ok().flatten().map_or(Value::Null, Value::String)
            };
            obj.insert(col.name().to_owned(), v);
        }
        out.push(Value::Object(obj));
    }
    Ok(json!({ "rows": out }))
}

#[cfg(test)]
mod tests {
    use super::parse_quantity;

    // 25 pods x (2500-char tail + ~400 chars of metadata) must stay far below
    // the gateway's 256 KB request limit (the Dec 20 387 KB 413).
    const _: () = assert!(super::MAX_CRASHLOOP_PODS * (super::MAX_LOG_TAIL_CHARS + 400) < 200_000);

    #[test]
    fn a_cronjob_status_success_survives_the_jobs_ttl() {
        // Measured 2026-12-30: the backup CronJob has ttlSecondsAfterFinished
        // 3600, so a good Job is gone an hour later and the Job list is empty.
        // The CronJob's own lastSuccessfulTime (18:53Z, 5 h old) is the truth;
        // the check said "never succeeded" and backup-verify reported stale.
        use super::newest_success;
        assert_eq!(newest_success(None, Some(1_800), "backup"), Some((1_800, "backup (cronjob status)".into())));
        assert_eq!(newest_success(Some((1_900, "backup-1900".into())), Some(1_800), "backup"), Some((1_900, "backup-1900".into())));
        assert_eq!(newest_success(Some((1_800, "backup-1800".into())), Some(1_900), "backup"), Some((1_900, "backup (cronjob status)".into())));
        assert_eq!(newest_success(None, None, "backup"), None);
    }

    #[test]
    fn parses_the_suffixes_kubernetes_actually_emits() {
        // Metrics API CPU is nanocores; 11_259_750_390n must be ~11.26 cores,
        // not 1.1e10 (measured 2026-12-28: the missing 'n' made every CPU
        // number physically impossible and the agent refused to quote them).
        assert!((parse_quantity("11259750390n") - 11.259_750_39).abs() < 1e-6);
        assert!((parse_quantity("2500u") - 0.0025).abs() < 1e-9);
        assert!((parse_quantity("1500m") - 1.5).abs() < 1e-9);
        assert!((parse_quantity("1647Mi") - 1647.0 * 1024.0 * 1024.0).abs() < 1.0);
        assert!((parse_quantity("234Gi") - 234.0 * 1024.0 * 1024.0 * 1024.0).abs() < 1.0);
        assert!((parse_quantity("48") - 48.0).abs() < 1e-9);
    }
}
