//! `agents-gateway CONFIG.yaml`: start the tool gateway.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use agents_control::config::load_templates;
use agents_control::gateway::{Gateway, GatewayConfig, Verifier, router};
use agents_control::metrics::scrape_router;
use agents_control::store::Store;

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

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let path: PathBuf = std::env::args_os().nth(1).map_or_else(|| "/config/gateway.yaml".into(), PathBuf::from);
    let cfg = GatewayConfig::load(&path)?;
    let templates = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(load_templates(&cfg.templates_dir)?));
    let db_url = std::fs::read_to_string(&cfg.database_url_file)?.trim().to_owned();
    let store = Store::connect(&db_url).await?;
    let verifier = Verifier::kube(cfg.token_audience.clone(), cfg.agent_namespace.clone()).await?;
    let bind = cfg.bind.clone();
    let g = Arc::new(Gateway::new(store, templates, verifier, cfg)?);
    if !g.guard.configured() {
        tracing::warn!("no guard configured: high and critical tool calls will be denied (fail closed)");
    }
    tracing::info!(templates = g.templates.load().len(), tools = g.cfg.tools.len(), llm = g.cfg.llm.is_some(), "starting");
    g.store.metrics().set_process_info("gateway");

    // Metrics go on their own listener, never on the one agent pods reach.
    if let Some(m) = &g.cfg.metrics {
        let app = scrape_router(g.store.metrics().clone(), &m.token_sha256);
        let listener = tokio::net::TcpListener::bind(&m.bind).await?;
        tracing::info!(bind = %m.bind, "metrics listening");
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                tracing::error!(error = %e, "metrics listener stopped");
            }
        });
    }

    let stalls = g.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            if let Err(e) = stalls.check_stalls().await {
                tracing::error!(error = %e, "stall check");
            }
        }
    });

    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(%bind, "listening");
    agents_control::config::spawn_template_reload(g.templates.clone(), g.cfg.templates_dir.clone());
    axum::serve(listener, router(g))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
