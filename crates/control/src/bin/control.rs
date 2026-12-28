//! `agents-control CONFIG.yaml`: start the control plane.
//! `agents-control migrate OWNER_URL_FILE`: apply migrations as the owner.

use std::path::PathBuf;
use std::sync::Arc;

use agents_control::api::{router, AppState};
use agents_control::config::{load_templates, Config, SpawnerMode};
use agents_control::guard_client::Guard;
use agents_control::metrics::verify_audit_loop;
use agents_control::orchestrator::Orchestrator;
use agents_control::spawner::Spawner;
use agents_control::store::Store;
use agents_core::policy::ClusterCaps;

/// How often the whole audit chain is re-verified (and its result exported).
const TEMPLATES_RELOAD_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
const AUDIT_VERIFY_EVERY: std::time::Duration = std::time::Duration::from_mins(30);

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .json()
        .init();
    match run().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "fatal");
            std::process::ExitCode::FAILURE
        }
    }
}

/// True when a skills root is configured but not there: worth a warning, not a
/// failure, because templates that need no skills still work.
fn skills_root_missing(cfg: &Config) -> bool {
    cfg.skills_dir.as_ref().is_some_and(|p| !p.exists())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // `agents-control migrate OWNER_URL_FILE`: apply migrations as the
    // database owner, then exit. The server itself never migrates.
    if std::env::args().nth(1).as_deref() == Some("migrate") {
        let file: PathBuf = std::env::args_os()
            .nth(2)
            .map_or_else(|| "/secrets/owner-database-url".into(), PathBuf::from);
        let url = std::fs::read_to_string(&file)?.trim().to_owned();
        Store::migrate(&url).await?;
        tracing::info!("migrations applied");
        return Ok(());
    }
    let path: PathBuf = std::env::args_os()
        .nth(1)
        .map_or_else(|| "/config/control.yaml".into(), PathBuf::from);
    let cfg = Config::load(&path)?;
    let templates = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(load_templates(&cfg.templates_dir)?));
    let db_url = std::fs::read_to_string(&cfg.database_url_file)?.trim().to_owned();
    let store = Store::connect(&db_url).await?;

    let spawner = match cfg.spawner {
        SpawnerMode::Kube => Spawner::kube(cfg.render.namespace.clone()).await?,
        SpawnerMode::DryRun => Spawner::DryRun,
    };
    let cluster = ClusterCaps { runtime_classes: spawner.runtime_classes().await? };
    let guard = Guard::new(cfg.guard.clone())?.with_metrics(store.metrics().clone());
    if !guard.configured() {
        tracing::warn!("no guard configured: every spawn will be denied at L2 (fail closed)");
    }
    tracing::info!(
        templates = templates.load().len(),
        callers = cfg.callers.len(),
        runtime_classes = ?cluster.runtime_classes,
        spawner = ?cfg.spawner,
        "starting"
    );

    let skills = agents_control::skills::Skills::new(cfg.skills_dir.clone());
    if skills_root_missing(&cfg) {
        tracing::warn!("skills_dir is set but missing; any template that asks for a skill will fail to launch");
    }
    let orch = Arc::new(Orchestrator { store, templates, render: cfg.render.clone(), spawner, guard, cluster, skills });
    let bind = cfg.bind.clone();
    orch.store.metrics().set_process_info("control");
    tokio::spawn(verify_audit_loop(orch.store.clone(), AUDIT_VERIFY_EVERY));
    // Templates hot-reload: the ConfigMap re-renders templates on disk, and a
    // changed template must reach new spawns without a control restart. Measured
    // 2026-12-21..28: the scheduled backup-verify kept calling a removed check
    // because the re-render never reached the in-memory copy. A version bump
    // still refuses running agents at the gateway, by design.
    let reload_dir = cfg.templates_dir.clone();
    let reload_orch = orch.clone();
    tokio::spawn(async move {
        let fingerprint = |m: &std::collections::BTreeMap<_, _>| serde_json::to_string(m).unwrap_or_default();
        let mut current = fingerprint(&reload_orch.templates.load());
        loop {
            tokio::time::sleep(TEMPLATES_RELOAD_EVERY).await;
            match agents_control::config::load_templates(&reload_dir) {
                Ok(new) => {
                    let fp = fingerprint(&new);
                    if fp != current {
                        reload_orch.templates.store(std::sync::Arc::new(new));
                        current = fp;
                        tracing::info!("templates reloaded from disk");
                    }
                }
                Err(e) => tracing::warn!(error = %e, "templates reload failed; keeping the current set"),
            }
        }
    });
    // Scheduled agents: parse the cron expressions now (a bad one fails at
    // startup), then tick every minute and spawn whatever is due, as the
    // configured schedule caller.
    let mut entries = agents_control::schedule::parse_all(&cfg.schedules).map_err(|e| format!("schedules: {e}"))?;
    if !entries.is_empty() {
        let id = cfg.schedule_caller.clone().ok_or("schedules are set but schedule_caller is not")?;
        let caller = cfg.callers.iter().find(|c| c.id == id).cloned().ok_or_else(|| format!("schedule_caller {id} is not in callers"))?;
        let sch = orch.clone();
        tokio::spawn(async move {
            let mut last = vec![None; entries.len()];
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                let n = agents_control::schedule::tick(&sch, &caller, &mut entries, time::OffsetDateTime::now_utc(), &mut last).await;
                if n > 0 {
                    tracing::info!(spawned = n, "scheduled spawns");
                }
            }
        });
    }
    // Follow-up chaining: an agent that finished with a follow_up request gets
    // the named template spawned as the configured chainer caller, through the
    // same gates. Nothing here widens access: the chainer's own allowlist is
    // the boundary, and chainer-started agents are never chained again.
    if let Some(fid) = cfg.follow_up_caller.clone() {
        if let Some(chainer) = cfg.callers.iter().find(|c| c.id == fid).cloned() {
            let chain = orch.clone();
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
                loop {
                    tick.tick().await;
                    let n = agents_control::follow_up::tick(&chain, &chainer).await;
                    if n > 0 {
                        tracing::info!(chained = n, "follow-up agents spawned");
                    }
                }
            });
        } else {
            tracing::warn!(caller = %fid, "follow_up_caller is not in callers; chaining disabled");
        }
    }
    let (reaper, reap_after) = (orch.clone(), cfg.reap_after_secs);
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
        loop {
            tick.tick().await;
            let swept = reaper.reap(reap_after).await;
            reaper.store.metrics().reaper_sweep(swept.is_ok());
            match swept {
                Ok(0) => {}
                Ok(n) => tracing::info!(reaped = n, "deleted finished agents' objects"),
                Err(e) => tracing::warn!(error = %e, "reap sweep failed"),
            }
        }
    });
    let app = router(AppState { orch, cfg: Arc::new(cfg) });
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(%bind, "listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
