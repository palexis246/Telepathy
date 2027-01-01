//! Telepathy Axum backend library entrypoint.

pub mod auth;
pub mod config;
pub mod r2;
pub mod routes;
pub mod rtc;
pub mod store;

use std::sync::Arc;

use axum::Router;
use axum::http::{HeaderValue, Method};
use axum::routing::{get, post};
use telepathy_protocol::SignalingFrame;
use tokio::sync::broadcast;
use tower_http::cors::{Any, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

use crate::config::ServerConfig;
use crate::rtc::{RtcTransportProvider, build_rtc_provider};
use crate::store::ServerRepo;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub repo: Arc<dyn ServerRepo>,
    pub rtc: Arc<dyn RtcTransportProvider>,
    pub ws_tx: broadcast::Sender<SignalingFrame>,
}

impl AppState {
    pub fn new(config: ServerConfig, repo: Arc<dyn ServerRepo>) -> Self {
        let rtc: Arc<dyn RtcTransportProvider> = Arc::from(build_rtc_provider(&config.rtc));
        let (ws_tx, _) = broadcast::channel(1024);
        Self {
            config: Arc::new(config),
            repo,
            rtc,
            ws_tx,
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    let cors = if state.config.cors_allowed_origins.is_empty() {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
            .allow_headers(Any)
    } else {
        let origins: Vec<HeaderValue> = state
            .config
            .cors_allowed_origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
            .allow_headers(Any)
    };

    Router::new()
        .route("/healthz", get(routes::healthz))
        .route("/v1/auth/register", post(routes::register))
        .route("/v1/auth/login", post(routes::login))
        .route("/v1/entitlements/me", get(routes::get_my_entitlements))
        .route("/v1/devices/push-token", post(routes::register_push_token))
        .route("/v1/mls/key-packages", post(routes::upload_key_packages))
        .route(
            "/v1/mls/key-packages/{user_id}",
            get(routes::claim_key_package),
        )
        .route("/v1/mls/groups", get(routes::list_groups).post(routes::create_group))
        .route(
            "/v1/mls/groups/{group_id}/commits",
            post(routes::submit_commit),
        )
        .route(
            "/v1/mls/groups/{group_id}/messages",
            post(routes::submit_message),
        )
        .route("/v1/mls/sync", get(routes::sync_inbox))
        .route("/v1/media/presign-upload", post(routes::presign_upload))
        .route("/v1/media/presign-download", post(routes::presign_download))
        .route("/v1/rtc/calls", post(routes::create_call))
        .route("/v1/rtc/calls/{call_id}/join", post(routes::join_call))
        .route("/v1/ws", get(routes::ws_handler))
        // Small JSON/ciphertext control-plane limit (media goes directly to R2)
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
