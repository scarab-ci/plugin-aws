//! `scarab-plugin-aws`: the plugin process ([`scarab_plugin_aws::serve`]).
//! Configuration is the Pod's environment
//! ([`scarab_plugin_aws::Config::from_env`]); logs are JSON lines on stdout
//! (`RUST_LOG` filters, default `info`).
//!
//! SIGTERM (a kill switch scaling the Deployment to zero, an upgrade, a node
//! drain) stops accepting requests, lets those in flight finish, and exits 0.

use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = match scarab_plugin_aws::Config::from_env() {
        Ok(cfg) => cfg,
        Err(e) => {
            tracing::error!(error = %e, "aws: bad configuration");
            std::process::exit(2);
        }
    };
    tracing::info!(
        broker = %cfg.broker_url,
        token_file = %cfg.broker_token_file.display(),
        port = cfg.port,
        "aws: starting"
    );
    if let Err(e) = scarab_plugin_aws::serve(&cfg, wait_for_signal()).await {
        tracing::error!(error = %e, "aws: cannot serve");
        std::process::exit(1);
    }
    tracing::info!("aws: stopped");
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    let _ = tokio::signal::ctrl_c().await;
}
