//! Telepathy server binary designed for Apple Silicon Mac mini behind Tailscale Funnel.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use rand::RngCore;
use telepathy_entitlements::public_key_from_seed_b64;
use telepathy_server::config::ServerConfig;
use telepathy_server::store::{InMemoryServerRepo, PostgresServerRepo, ServerRepo};
use telepathy_server::{AppState, build_router};
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().any(|a| a == "--print-entitlement-keypair") {
        let mut seed = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let seed_b64 = B64.encode(seed);
        let pub_b64 = public_key_from_seed_b64(&seed_b64)?;
        println!("ENTITLEMENT_SIGNING_PRIVATE_KEY_B64={seed_b64}");
        println!("ENTITLEMENT_SIGNING_PUBLIC_KEY_B64={pub_b64}");
        return Ok(());
    }

    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("info,telepathy_server=debug")),
        )
        .init();

    let config = ServerConfig::from_env()?;
    let bind_addr = config.bind_addr;

    let repo: Arc<dyn ServerRepo> = match &config.database_url {
        Some(url) => {
            info!("connecting to PostgreSQL and running migrations");
            Arc::new(PostgresServerRepo::connect_and_migrate(url).await?)
        }
        None => {
            info!("DATABASE_URL not configured; starting with ephemeral in-memory repository");
            Arc::new(InMemoryServerRepo::default())
        }
    };

    let state = AppState::new(config, repo);
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    info!(%bind_addr, "Telepathy signaling & MLS Delivery Service listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
    info!("received shutdown signal, draining connections");
}
