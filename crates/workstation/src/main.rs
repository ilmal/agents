//! `agents-workstation`: run one command in a sandboxed pod for an agent.
//!
//! Environment only: `WORKSTATION_TOKEN_FILE` (required), `BIND` (default
//! `0.0.0.0:8080`), `MAX_SECONDS` and `MAX_OUTPUT_BYTES` (the ceilings a
//! request may tighten but never raise).

use std::process::ExitCode;

use agents_workstation::{Limits, Settings, app};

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

fn num<T: std::str::FromStr>(name: &str, default: T) -> T {
    env(name).and_then(|v| v.parse().ok()).unwrap_or(default)
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::var("WORKSTATION_TOKEN_FILE").map_err(|_| "WORKSTATION_TOKEN_FILE is required")?;
    let token = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let limits = Limits {
        max_seconds: num("MAX_SECONDS", 60_u64).clamp(1, 600),
        max_output_bytes: num("MAX_OUTPUT_BYTES", 64 * 1024_usize).clamp(1024, 1024 * 1024),
    };
    let settings = Settings::new(&token, limits)?;
    let bind = env("BIND").unwrap_or_else(|| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(%bind, seconds = limits.max_seconds, bytes = limits.max_output_bytes, "listening");
    axum::serve(listener, app(settings)).with_graceful_shutdown(shutdown()).await?;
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
