//! The AWS plugin (ADR-0090): serves `certificate` cloud identities with AWS
//! IAM Roles Anywhere.
//!
//! Core asks for a Step's credential with `POST /step-credential`
//! ([`exchange`]). The plugin has no AWS credential of its own, keeps no
//! state, and reaches one address, the broker.
//!
//! This crate depends on no `scarab-*` crate: what it knows of Scarab is the
//! broker's HTTP contract.

pub mod broker;
pub mod config;
pub mod exchange;
pub mod partition;
mod quote;
pub mod refusal;
pub mod session;
pub mod settings;
pub mod sigv4;

use std::sync::Arc;
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::StatusCode;
use axum::middleware::{from_fn_with_state, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use tokio::sync::Semaphore;

use broker::{Broker, REQUEST_TIMEOUT};
pub use config::Config;
use exchange::StepCredentialRequest;
use refusal::Refusal;

/// The largest request body read. Core sends a token, an identity and four
/// settings of at most 2048 characters each.
const MAX_REQUEST_BYTES: usize = 64 * 1024;
/// How long one step credential request may take, its body and its wait for
/// a turn included. It is what core waits at a launch.
const REQUEST_DEADLINE: Duration = Duration::from_secs(60);
/// How many are served at a time; the others wait their turn. Each holds at
/// most a request and an answer of 64 KiB, and the Pod has 256 MiB.
const MAX_IN_FLIGHT: usize = 256;

/// `POST /step-credential` for core, `GET /healthz` for a probe.
pub fn router(broker: Arc<Broker>) -> Router {
    Router::new()
        .route(
            "/step-credential",
            post(step_credential).layer(from_fn_with_state(
                Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
                bounded,
            )),
        )
        .route("/healthz", get(healthz))
        .layer(DefaultBodyLimit::max(MAX_REQUEST_BYTES))
        .with_state(broker)
}

async fn healthz() -> &'static str {
    "ok"
}

/// Serve `request` within [`REQUEST_DEADLINE`], in one of the `turns`.
async fn bounded(State(turns): State<Arc<Semaphore>>, request: Request, next: Next) -> Response {
    let served = async {
        let _turn = turns.acquire().await;
        next.run(request).await
    };
    match tokio::time::timeout(REQUEST_DEADLINE, served).await {
        Ok(response) => response,
        Err(_) => {
            let refusal = Refusal::Internal(format!(
                "the plugin did not finish within {REQUEST_DEADLINE:?}"
            ));
            tracing::warn!(error = %refusal, "aws: no session");
            refuse(&refusal)
        }
    }
}

async fn step_credential(State(broker): State<Arc<Broker>>, body: Bytes) -> Response {
    // Read here rather than with axum's `Json`: its rejection quotes the
    // body, which holds the exchange token.
    let Ok(request) = serde_json::from_slice::<StepCredentialRequest>(&body) else {
        let refusal =
            Refusal::Request("the step credential request is not one this plugin can read".into());
        tracing::warn!(error = %refusal, "aws: no session");
        return refuse(&refusal);
    };
    match exchange::exchange(&broker, &request).await {
        Ok(answer) => {
            tracing::info!(
                identity = %request.identity.id,
                identity_name = %request.identity.name,
                region = %request.settings.region,
                expires_at = answer.expires_at,
                "aws: a session was created"
            );
            (StatusCode::OK, Json(answer)).into_response()
        }
        Err(refusal) => {
            tracing::warn!(
                identity = %request.identity.id,
                identity_name = %request.identity.name,
                region = %request.settings.region,
                error = %refusal,
                aws_said = refusal.aws_said(),
                "aws: no session"
            );
            refuse(&refusal)
        }
    }
}

fn refuse(refusal: &Refusal) -> Response {
    let status = match refusal {
        Refusal::Request(_) => StatusCode::BAD_REQUEST,
        Refusal::Broker(_) | Refusal::Aws { .. } => StatusCode::BAD_GATEWAY,
        Refusal::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let mut body = json!({ "error": refusal.to_string() });
    if let Some(reason) = refusal.reason() {
        body["reason"] = json!(reason);
    }
    (status, Json(body)).into_response()
}

/// Serve until `shutdown` resolves.
pub async fn serve(
    cfg: &Config,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let broker = Arc::new(Broker::new(cfg, REQUEST_TIMEOUT)?);
    let addr = std::net::SocketAddr::from(([0, 0, 0, 0], cfg.port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| format!("bind {addr}: {e}"))?;
    tracing::info!(%addr, "aws: listening");
    axum::serve(listener, router(broker))
        .with_graceful_shutdown(shutdown)
        .await
        .map_err(|e| format!("serve: {e}"))
}
