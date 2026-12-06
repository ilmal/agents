//! `agents-fetcher`: fetch one public page as text, or one search, for agents
//! that have no internet of their own. Configuration is environment only:
//!
//! - `FETCHER_TOKEN_FILE` (required): file holding the bearer token callers
//!   must present. Read once at startup.
//! - `SEARXNG_URL`: base URL of the `SearXNG` instance. Unset: search refuses.
//! - `BIND`: listen address, default `0.0.0.0:8080`.
//!
//! Nothing here can widen where it connects: the address policy is fixed.

use std::process::ExitCode;

use agents_fetcher::app;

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
    let path = std::env::var("FETCHER_TOKEN_FILE").map_err(|_| "FETCHER_TOKEN_FILE is required")?;
    let token = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    let settings = agents_fetcher::Settings::new(&token, env("SEARXNG_URL"))?;
    let bind = env("BIND").unwrap_or_else(|| "0.0.0.0:8080".into());
    let search = env("SEARXNG_URL").is_some();
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(%bind, search, "listening");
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
