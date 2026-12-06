//! `agents-mcp`: the MCP door. See the library docs for what it does and
//! refuses. Configuration is environment only:
//!
//! - `CONTROL_URL` (required): the control API's base URL.
//! - `MCP_ALLOWED_NETWORKS`: comma-separated CIDRs allowed to use the door.
//!   Unset or empty: nobody.
//! - `TRUSTED_PROXIES`: comma-separated CIDRs of reverse proxies whose
//!   `X-Forwarded-For` is believed (rightmost entry only). Unset: ignored.
//! - `MCP_ALLOWED_ORIGINS`: comma-separated `Origin` values to accept.
//!   Unset: a request carrying an `Origin` header is refused.
//! - `BIND`: listen address, default `0.0.0.0:8080`.
//!
//! There is deliberately no token setting: callers bring their own.

use std::net::SocketAddr;
use std::process::ExitCode;

use agents_core::net::Networks;
use agents_mcp::{app, Settings};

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

fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

fn settings() -> Result<Settings, String> {
    let control_url = std::env::var("CONTROL_URL").map_err(|_| "CONTROL_URL is required".to_owned())?;
    let networks = Networks::parse(&env("MCP_ALLOWED_NETWORKS"), &env("TRUSTED_PROXIES")).map_err(|e| e.to_string())?;
    let allowed_origins =
        env("MCP_ALLOWED_ORIGINS").split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
    Ok(Settings { control_url, networks, allowed_origins })
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let settings = settings()?;
    if settings.networks.allowed_len() == 0 {
        tracing::warn!("MCP_ALLOWED_NETWORKS is empty: every request will be refused");
    }
    let (allowed, proxies) = (settings.networks.allowed_len(), settings.networks.proxies_len());
    let router = app(settings)?;
    let bind = std::env::var("BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&bind).await?;
    tracing::info!(%bind, allowed_networks = allowed, trusted_proxies = proxies, "listening");
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

/// Ctrl-C, or SIGTERM from the kubelet: as PID 1 the process would otherwise ignore the latter.
async fn shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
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
