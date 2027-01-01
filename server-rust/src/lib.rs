//! Telepathy Axum backend library entrypoint.

pub mod auth;
pub mod config;
pub mod r2;
pub mod routes;
pub mod rtc;
pub mod security;
pub mod store;

use std::sync::Arc;

use axum::Router;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName};
use axum::http::{HeaderValue, Method};
use axum::middleware;
use axum::routing::{get, post};
use telepathy_protocol::SignalingFrame;
use tokio::sync::broadcast;
use tower_http::cors::CorsLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::trace::TraceLayer;

use crate::config::ServerConfig;
use crate::rtc::{RtcTransportProvider, build_rtc_provider};
use crate::security::{RateLimiter, WsTicketStore, security_headers_middleware};
use crate::store::ServerRepo;

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<ServerConfig>,
    pub repo: Arc<dyn ServerRepo>,
    pub rtc: Arc<dyn RtcTransportProvider>,
    pub ws_tx: broadcast::Sender<SignalingFrame>,
    pub ws_tickets: Arc<WsTicketStore>,
    pub rate_limiter: Arc<RateLimiter>,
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
            ws_tickets: Arc::new(WsTicketStore::default()),
            rate_limiter: Arc::new(RateLimiter::default()),
        }
    }
}

pub fn build_router(state: AppState) -> Router {
    let origins: Vec<HeaderValue> = state
        .config
        .cors_allowed_origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o).ok())
        .collect();

    // Strict origin and header allowlist (never permissive wildcards)
    let cors = CorsLayer::new()
        .allow_origin(origins)
        .allow_methods([Method::GET, Method::POST, Method::PUT, Method::OPTIONS])
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            HeaderName::from_static("idempotency-key"),
        ]);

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
        .route("/v1/ws/ticket", post(routes::issue_ws_ticket))
        .route("/v1/ws", get(routes::ws_handler))
        // Tight control-plane JSON limit (media streams directly to object storage)
        .layer(RequestBodyLimitLayer::new(512 * 1024))
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(cors)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
