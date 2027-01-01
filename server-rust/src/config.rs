//! Environment-driven configuration for the Telepathy backend.
//! Zero hardcoded secrets, private Tailscale IPs, or personal domains.

use std::env;
use std::net::SocketAddr;

use telepathy_protocol::{InstanceMode, RtcProviderKind};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required environment variable: {0}")]
    Missing(&'static str),
    #[error("invalid environment value for {0}: {1}")]
    Invalid(&'static str, String),
}

#[derive(Debug, Clone)]
pub struct R2Config {
    pub bucket_name: String,
    pub access_key_id: String,
    pub secret_access_key: String,
    pub endpoint_url: String,
    pub presign_upload_ttl_secs: u64,
    pub presign_download_ttl_secs: u64,
    pub max_object_bytes: u64,
}

#[derive(Debug, Clone)]
pub struct RtcConfig {
    pub provider: RtcProviderKind,
    pub cf_realtime_app_id: Option<String>,
    pub cf_realtime_api_token: Option<String>,
    pub cf_turn_key_id: Option<String>,
    pub cf_turn_api_token: Option<String>,
    pub cf_turn_credential_ttl_secs: u64,
    pub livekit_url: Option<String>,
    pub livekit_api_key: Option<String>,
    pub livekit_api_secret: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub public_base_url: String,
    pub cors_allowed_origins: Vec<String>,
    pub database_url: Option<String>,
    pub instance_mode: InstanceMode,
    pub entitlement_signing_private_key_b64: String,
    pub entitlement_token_ttl_secs: i64,
    pub jwt_signing_secret: String,
    pub invite_only_registration: bool,
    pub initial_invite_code: Option<String>,
    pub r2: R2Config,
    pub rtc: RtcConfig,
}

impl ServerConfig {
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind_raw = env::var("SERVER_BIND_ADDR").unwrap_or_else(|_| "127.0.0.1:8080".into());
        let bind_addr: SocketAddr = bind_raw
            .parse()
            .map_err(|e| ConfigError::Invalid("SERVER_BIND_ADDR", format!("{e}")))?;

        let public_base_url = env::var("PUBLIC_BASE_URL")
            .unwrap_or_else(|_| format!("http://{bind_addr}"));

        let cors_allowed_origins = env::var("CORS_ALLOWED_ORIGINS")
            .unwrap_or_else(|_| "http://127.0.0.1:8765".into())
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .collect();

        let database_url = env::var("DATABASE_URL")
            .ok()
            .filter(|s| !s.trim().is_empty() && !s.contains("replace_with_"));

        let instance_mode = match env::var("TELEPATHY_INSTANCE_MODE")
            .unwrap_or_else(|_| "private_unrestricted".into())
            .to_lowercase()
            .as_str()
        {
            "open_core" => InstanceMode::OpenCore,
            _ => InstanceMode::PrivateUnrestricted,
        };

        let entitlement_signing_private_key_b64 = required_env("ENTITLEMENT_SIGNING_PRIVATE_KEY_B64")?;
        let entitlement_token_ttl_secs = env::var("ENTITLEMENT_TOKEN_TTL_SECONDS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(86_400);

        let jwt_signing_secret = required_env("JWT_SIGNING_SECRET")?;
        let invite_only_registration = env::var("INVITE_ONLY_REGISTRATION")
            .map(|v| v != "false" && v != "0")
            .unwrap_or(true);
        let initial_invite_code = env::var("INITIAL_INVITE_CODE")
            .ok()
            .filter(|s| !s.trim().is_empty());

        let r2 = R2Config {
            bucket_name: required_env("R2_BUCKET_NAME")?,
            access_key_id: required_env("R2_ACCESS_KEY_ID")?,
            secret_access_key: required_env("R2_SECRET_ACCESS_KEY")?,
            endpoint_url: required_env("R2_ENDPOINT_URL")?,
            presign_upload_ttl_secs: env::var("R2_PRESIGN_UPLOAD_TTL_SECONDS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(900),
            presign_download_ttl_secs: env::var("R2_PRESIGN_DOWNLOAD_TTL_SECONDS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(900),
            max_object_bytes: env::var("R2_MAX_OBJECT_BYTES")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(512 * 1024 * 1024),
        };

        let rtc_provider = match env::var("RTC_PROVIDER")
            .unwrap_or_else(|_| "cloudflare_realtime".into())
            .to_lowercase()
            .as_str()
        {
            "livekit" => RtcProviderKind::LiveKit,
            "local_dev" => RtcProviderKind::LocalDev,
            _ => RtcProviderKind::CloudflareRealtime,
        };

        let rtc = RtcConfig {
            provider: rtc_provider,
            cf_realtime_app_id: env::var("CF_REALTIME_APP_ID").ok(),
            cf_realtime_api_token: env::var("CF_REALTIME_API_TOKEN").ok(),
            cf_turn_key_id: env::var("CF_TURN_KEY_ID").ok(),
            cf_turn_api_token: env::var("CF_TURN_API_TOKEN").ok(),
            cf_turn_credential_ttl_secs: env::var("CF_TURN_CREDENTIAL_TTL_SECONDS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(3600),
            livekit_url: env::var("LIVEKIT_URL").ok(),
            livekit_api_key: env::var("LIVEKIT_API_KEY").ok(),
            livekit_api_secret: env::var("LIVEKIT_API_SECRET").ok(),
        };

        Ok(Self {
            bind_addr,
            public_base_url,
            cors_allowed_origins,
            database_url,
            instance_mode,
            entitlement_signing_private_key_b64,
            entitlement_token_ttl_secs,
            jwt_signing_secret,
            invite_only_registration,
            initial_invite_code,
            r2,
            rtc,
        })
    }
}

fn required_env(name: &'static str) -> Result<String, ConfigError> {
    env::var(name)
        .ok()
        .filter(|s| !s.trim().is_empty())
        .ok_or(ConfigError::Missing(name))
}
