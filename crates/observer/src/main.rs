//! `agents-observer`: read-only facts for monitoring agents.
//!
//! Environment: `OBSERVER_TOKEN_FILE` (required), `OBSERVER_CHECKS_FILE` (a
//! YAML map of `name: check`), `BIND` (default `0.0.0.0:8080`). In-cluster
//! Kubernetes access comes from the projected token; the `ServiceAccount` is
//! granted read-only list/get, nothing more.

use std::collections::BTreeMap;
use std::process::ExitCode;

use agents_observer::{CheckConfig, Settings, app};

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .json()
        .init();
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "fatal");
            ExitCode::FAILURE
        }
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().map(|v| v.trim().to_owned()).filter(|v| !v.is_empty())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let token_path = std::env::var("OBSERVER_TOKEN_FILE").map_err(|_| "OBSERVER_TOKEN_FILE is required")?;
    let token = std::fs::read_to_string(&token_path).map_err(|e| format!("{token_path}: {e}"))?;
    let checks_path = std::env::var("OBSERVER_CHECKS_FILE").map_err(|_| "OBSERVER_CHECKS_FILE is required")?;
    let checks_src = std::fs::read_to_string(&checks_path).map_err(|e| format!("{checks_path}: {e}"))?;
    let checks: BTreeMap<String, CheckConfig> = serde_yaml_ng::from_str(&checks_src)?;
    let settings = Settings::new(&token, checks)?;
    let kube = kube::Client::try_default().await.map_err(|e| format!("kubernetes client: {e}"))?;
    let bind = env("BIND").unwrap_or_else(|| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(%bind, "listening");
    axum::serve(listener, app(settings, kube)).with_graceful_shutdown(shutdown()).await?;
    Ok(())
}

async fn shutdown() {
    use tokio::signal::unix::{SignalKind, signal};
    let term = async {
        match signal(SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = term => {}
    }
}
