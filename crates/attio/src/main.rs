//! `agents-attio`: the read-only Attio door. Configuration is environment
//! only, like the fetcher:
//!
//! - `ATTIO_TOKEN_FILE` (required): file holding the bearer token callers
//!   (the gateway) must present. Read once at startup.
//! - `ATTIO_API_KEY_FILE` (optional): file holding the Attio API key. Read
//!   once at startup; never logged. Absent or empty: the service starts and
//!   every tool call answers "not configured" (fail-closed).
//! - `BIND`: listen address, default `0.0.0.0:8080`.

use std::process::ExitCode;

use agents_attio::{Settings, app};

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
    let token_path = std::env::var("ATTIO_TOKEN_FILE").map_err(|_| "ATTIO_TOKEN_FILE is required")?;
    let token = std::fs::read_to_string(&token_path).map_err(|e| format!("{token_path}: {e}"))?;
    let key = std::env::var("ATTIO_API_KEY_FILE").ok().and_then(|p| std::fs::read_to_string(p).ok());
    let settings = Settings::new(&token, key.as_deref())?;
    tracing::info!(configured = key.as_deref().is_some_and(|k| !k.trim().is_empty()), "attio key presence");
    let bind = env("BIND").unwrap_or_else(|| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(%bind, "listening");
    axum::serve(listener, app(settings)).with_graceful_shutdown(shutdown()).await?;
    Ok(())
}

async fn shutdown() {
    use tokio::signal::unix::{SignalKind, signal};
    let term = async {
        if let Ok(mut s) = signal(SignalKind::terminate()) {
            s.recv().await;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        () = term => {}
    }
}
