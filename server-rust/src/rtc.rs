//! Decoupled Real-Time Media Transport Providers (Cloudflare Realtime SFU/TURN & LiveKit).
//!
//! Tailscale Funnel carries signaling only (TCP/HTTPS). Real-time UDP/TLS media flows
//! through Cloudflare Realtime (default, 1,000 GB/mo free) or LiveKit, strictly as
//! SFrame end-to-end encrypted ciphertext.

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use telepathy_protocol::{IceServerConfig, RtcCredentials, RtcProviderKind};
use thiserror::Error;

use crate::config::RtcConfig;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum RtcError {
    #[error("RTC provider misconfigured: {0}")]
    Misconfigured(String),
    #[error("upstream RTC provider error: {0}")]
    Upstream(String),
}

#[async_trait]
pub trait RtcTransportProvider: Send + Sync {
    fn kind(&self) -> RtcProviderKind;

    async fn issue_credentials(
        &self,
        call_id: &str,
        thread_id: &str,
        user_id: &str,
        mls_epoch: u64,
    ) -> Result<RtcCredentials, RtcError>;
}

pub fn build_rtc_provider(cfg: &RtcConfig) -> Box<dyn RtcTransportProvider> {
    match cfg.provider {
        RtcProviderKind::CloudflareRealtime => Box::new(CloudflareRealtimeProvider {
            cfg: cfg.clone(),
            http: reqwest::Client::new(),
        }),
        RtcProviderKind::LiveKit => Box::new(LiveKitProvider { cfg: cfg.clone() }),
        RtcProviderKind::LocalDev => Box::new(LocalDevRtcProvider),
    }
}

/// Cloudflare Realtime global Anycast TURN + SFU provider.
pub struct CloudflareRealtimeProvider {
    cfg: RtcConfig,
    http: reqwest::Client,
}

#[derive(Deserialize)]
struct CfTurnResponse {
    #[serde(rename = "iceServers")]
    ice_servers: CfIceServer,
}

#[derive(Deserialize)]
struct CfIceServer {
    urls: Vec<String>,
    username: String,
    credential: String,
}

#[async_trait]
impl RtcTransportProvider for CloudflareRealtimeProvider {
    fn kind(&self) -> RtcProviderKind {
        RtcProviderKind::CloudflareRealtime
    }

    async fn issue_credentials(
        &self,
        call_id: &str,
        thread_id: &str,
        user_id: &str,
        mls_epoch: u64,
    ) -> Result<RtcCredentials, RtcError> {
        let now_ms = Utc::now().timestamp_millis();
        let ttl = self.cfg.cf_turn_credential_ttl_secs;
        let expires_at_ms = now_ms + (ttl as i64) * 1000;

        let mut ice_servers = vec![IceServerConfig {
            urls: vec!["stun:stun.cloudflare.com:3478".into()],
            username: None,
            credential: None,
        }];

        // Request ephemeral Cloudflare Realtime TURN credentials when configured.
        if let (Some(key_id), Some(api_token)) = (
            self.cfg.cf_turn_key_id.as_deref(),
            self.cfg.cf_turn_api_token.as_deref(),
        ) {
            if !key_id.contains("replace_with_") && !api_token.contains("replace_with_") {
                let endpoint = format!(
                    "https://rtc.live.cloudflare.com/v1/turn/keys/{key_id}/credentials/generate"
                );
                let resp = self
                    .http
                    .post(&endpoint)
                    .bearer_auth(api_token)
                    .json(&serde_json::json!({ "ttl": ttl }))
                    .send()
                    .await
                    .map_err(|e| RtcError::Upstream(e.to_string()))?;

                if resp.status().is_success() {
                    let parsed: CfTurnResponse = resp
                        .json()
                        .await
                        .map_err(|e| RtcError::Upstream(e.to_string()))?;
                    ice_servers.push(IceServerConfig {
                        urls: parsed.ice_servers.urls,
                        username: Some(parsed.ice_servers.username),
                        credential: Some(parsed.ice_servers.credential),
                    });
                } else {
                    return Err(RtcError::Upstream(format!(
                        "Cloudflare TURN returned HTTP {}",
                        resp.status()
                    )));
                }
            }
        }

        let app_id = self
            .cfg
            .cf_realtime_app_id
            .clone()
            .unwrap_or_else(|| "unconfigured-cf-realtime-app".into());

        // Mint an opaque session correlation token; clients negotiate SDP through SFU/WebSocket
        // and apply SFrame encryption derived from MLS epoch secrets prior to transport.
        let room_token = B64URL.encode(
            serde_json::json!({
                "call_id": call_id,
                "thread_id": thread_id,
                "user_id": user_id,
                "mls_epoch": mls_epoch,
                "exp_ms": expires_at_ms,
            })
            .to_string(),
        );

        Ok(RtcCredentials {
            call_id: call_id.to_owned(),
            thread_id: thread_id.to_owned(),
            provider: RtcProviderKind::CloudflareRealtime,
            sfu_url: format!("https://rtc.live.cloudflare.com/v1/apps/{app_id}"),
            room_token,
            ice_servers,
            sframe_mls_epoch: mls_epoch,
            expires_at_ms,
        })
    }
}

/// LiveKit (Cloud or Self-Hosted) SFU provider minting standard LiveKit HS256 access tokens.
pub struct LiveKitProvider {
    cfg: RtcConfig,
}

#[derive(Serialize)]
struct LiveKitVideoGrant<'a> {
    room: &'a str,
    #[serde(rename = "roomJoin")]
    room_join: bool,
    #[serde(rename = "canPublish")]
    can_publish: bool,
    #[serde(rename = "canSubscribe")]
    can_subscribe: bool,
}

#[derive(Serialize)]
struct LiveKitClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    nbf: i64,
    exp: i64,
    video: LiveKitVideoGrant<'a>,
}

#[async_trait]
impl RtcTransportProvider for LiveKitProvider {
    fn kind(&self) -> RtcProviderKind {
        RtcProviderKind::LiveKit
    }

    async fn issue_credentials(
        &self,
        call_id: &str,
        thread_id: &str,
        user_id: &str,
        mls_epoch: u64,
    ) -> Result<RtcCredentials, RtcError> {
        let sfu_url = self
            .cfg
            .livekit_url
            .clone()
            .ok_or_else(|| RtcError::Misconfigured("LIVEKIT_URL missing".into()))?;
        let api_key = self
            .cfg
            .livekit_api_key
            .as_deref()
            .ok_or_else(|| RtcError::Misconfigured("LIVEKIT_API_KEY missing".into()))?;
        let api_secret = self
            .cfg
            .livekit_api_secret
            .as_deref()
            .ok_or_else(|| RtcError::Misconfigured("LIVEKIT_API_SECRET missing".into()))?;

        let now = Utc::now().timestamp();
        let exp = now + 3600;
        let claims = LiveKitClaims {
            iss: api_key,
            sub: user_id,
            nbf: now - 5,
            exp,
            video: LiveKitVideoGrant {
                room: call_id,
                room_join: true,
                can_publish: true,
                can_subscribe: true,
            },
        };

        let header = B64URL.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = B64URL.encode(
            serde_json::to_vec(&claims).map_err(|e| RtcError::Upstream(e.to_string()))?,
        );
        let input = format!("{header}.{payload}");
        let mut mac = HmacSha256::new_from_slice(api_secret.as_bytes())
            .map_err(|_| RtcError::Misconfigured("invalid LIVEKIT_API_SECRET".into()))?;
        mac.update(input.as_bytes());
        let sig = B64URL.encode(mac.finalize().into_bytes());

        Ok(RtcCredentials {
            call_id: call_id.to_owned(),
            thread_id: thread_id.to_owned(),
            provider: RtcProviderKind::LiveKit,
            sfu_url,
            room_token: format!("{input}.{sig}"),
            ice_servers: vec![IceServerConfig {
                urls: vec!["stun:stun.cloudflare.com:3478".into()],
                username: None,
                credential: None,
            }],
            sframe_mls_epoch: mls_epoch,
            expires_at_ms: exp * 1000,
        })
    }
}

/// Deterministic offline/test provider emitting STUN-only local dev credentials.
pub struct LocalDevRtcProvider;

#[async_trait]
impl RtcTransportProvider for LocalDevRtcProvider {
    fn kind(&self) -> RtcProviderKind {
        RtcProviderKind::LocalDev
    }

    async fn issue_credentials(
        &self,
        call_id: &str,
        thread_id: &str,
        user_id: &str,
        mls_epoch: u64,
    ) -> Result<RtcCredentials, RtcError> {
        let expires_at_ms = Utc::now().timestamp_millis() + 3_600_000;
        Ok(RtcCredentials {
            call_id: call_id.to_owned(),
            thread_id: thread_id.to_owned(),
            provider: RtcProviderKind::LocalDev,
            sfu_url: "wss://local-dev.invalid/rtc".into(),
            room_token: format!("dev-token:{call_id}:{user_id}:{mls_epoch}"),
            ice_servers: vec![IceServerConfig {
                urls: vec!["stun:stun.cloudflare.com:3478".into()],
                username: None,
                credential: None,
            }],
            sframe_mls_epoch: mls_epoch,
            expires_at_ms,
        })
    }
}
