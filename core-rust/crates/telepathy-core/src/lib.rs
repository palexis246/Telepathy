//! Unified client core facade combining E2EE cryptography, encrypted offline-first storage,
//! resilient synchronization, encrypted fMP4/voice media pipelines, and Open-Core entitlements.

pub use telepathy_crypto as crypto;
pub use telepathy_entitlements as entitlements;
pub use telepathy_protocol as protocol;
pub use telepathy_storage as storage;
pub use telepathy_sync as sync;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use telepathy_crypto::media::{
    PackedEncryptedMedia, VideoPackParams, pack_encrypted_fmp4, pack_encrypted_voice_note,
};
use telepathy_entitlements::{
    DistributionPlatform, check_attachment_allowed, resolve_capabilities, resolve_platform_flags,
    verify_entitlement,
};
use telepathy_protocol::{
    ChatMessage, ChatThread, EntitlementCapabilities, EntitlementTier, InstanceMode, MessageKind,
    PlatformFeatureFlags, SignedEntitlementToken, ThreadId,
};
use telepathy_storage::LocalStore;
use telepathy_sync::{SyncEngine, SyncError};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("sync error: {0}")]
    Sync(#[from] SyncError),
    #[error("storage error: {0}")]
    Storage(#[from] telepathy_storage::StorageError),
    #[error("media crypto error: {0}")]
    Media(#[from] telepathy_crypto::media::MediaCryptoError),
    #[error("entitlement error: {0}")]
    Entitlement(#[from] telepathy_entitlements::EntitlementError),
    #[error("attachment exceeds active tier limit ({max_mb} MB)")]
    AttachmentLimitExceeded { max_mb: u32 },
}

/// High-level offline-first Telepathy client state machine.
pub struct TelepathyClient<S: LocalStore> {
    sync: SyncEngine<S>,
    platform_flags: PlatformFeatureFlags,
    entitlement_pubkey_b64: Option<String>,
    default_instance_mode: InstanceMode,
}

impl<S: LocalStore> TelepathyClient<S> {
    pub fn new(
        store: S,
        user_id: impl Into<String>,
        display_name: impl Into<String>,
        device_tag: impl Into<String>,
        platform: DistributionPlatform,
        external_donations_override: Option<bool>,
        support_url: impl Into<String>,
        entitlement_pubkey_b64: Option<String>,
    ) -> Self {
        let sync = SyncEngine::new(store, user_id, display_name, device_tag);
        let platform_flags =
            resolve_platform_flags(platform, external_donations_override, support_url);
        Self {
            sync,
            platform_flags,
            entitlement_pubkey_b64,
            default_instance_mode: InstanceMode::PrivateUnrestricted,
        }
    }

    pub fn store(&self) -> &S {
        self.sync.store()
    }

    pub fn sync_engine(&self) -> &SyncEngine<S> {
        &self.sync
    }

    pub fn platform_flags(&self) -> &PlatformFeatureFlags {
        &self.platform_flags
    }

    /// Saves a server-signed entitlement token after verifying its Ed25519 signature.
    pub fn apply_signed_entitlement(
        &self,
        token: &SignedEntitlementToken,
        now_ms: i64,
    ) -> Result<EntitlementCapabilities, CoreError> {
        if let Some(pk) = &self.entitlement_pubkey_b64 {
            verify_entitlement(token, pk, now_ms, false)?;
        }
        self.store().save_entitlement_token(token)?;
        Ok(token.claims.capabilities.clone())
    }

    /// Resolves active capabilities offline from the cached signed token or private instance defaults.
    pub fn active_capabilities(&self, now_ms: i64) -> Result<(EntitlementTier, EntitlementCapabilities), CoreError> {
        if let Some(token) = self.store().load_entitlement_token()? {
            if let Some(pk) = &self.entitlement_pubkey_b64 {
                if verify_entitlement(&token, pk, now_ms, true).is_ok() {
                    return Ok((token.claims.tier, token.claims.capabilities));
                }
            } else {
                return Ok((token.claims.tier, token.claims.capabilities));
            }
        }
        Ok((
            EntitlementTier::Community,
            resolve_capabilities(EntitlementTier::Community, self.default_instance_mode),
        ))
    }

    /// Lists all conversations directly from the encrypted local store.
    pub fn list_threads(&self) -> Result<Vec<ChatThread>, CoreError> {
        Ok(self.store().list_threads()?)
    }

    /// Lists messages in a conversation directly from the encrypted local store.
    pub fn list_messages(&self, thread_id: &str, limit: usize) -> Result<Vec<ChatMessage>, CoreError> {
        Ok(self.store().list_messages(thread_id, limit)?)
    }

    /// Encrypts an fMP4 video clip per segment, validates attachment entitlement quota,
    /// and prepares the R2 blob + queued encrypted message.
    pub fn prepare_encrypted_video_message(
        &self,
        thread_id: &ThreadId,
        caption: &str,
        fmp4_bytes: &[u8],
        params: VideoPackParams,
        now_ms: i64,
    ) -> Result<(ChatMessage, PackedEncryptedMedia), CoreError> {
        let (_, caps) = self.active_capabilities(now_ms)?;
        if !check_attachment_allowed(&caps, fmp4_bytes.len() as u64) {
            return Err(CoreError::AttachmentLimitExceeded {
                max_mb: caps.max_attachment_mb,
            });
        }
        let packed = pack_encrypted_fmp4(fmp4_bytes, params)?;
        let envelope_json = serde_json::to_vec(&packed.manifest).unwrap_or_default();
        let ciphertext_b64 = B64.encode(envelope_json);
        let msg = self.sync.queue_media_message(
            thread_id,
            MessageKind::VideoClip,
            caption,
            packed.manifest.clone(),
            ciphertext_b64,
            now_ms,
        )?;
        Ok((msg, packed))
    }

    /// Encrypts a voice note with waveform peaks and queues it offline-first.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_encrypted_voice_note(
        &self,
        thread_id: &ThreadId,
        audio_bytes: &[u8],
        object_key: String,
        object_id: [u8; 16],
        media_key: [u8; 32],
        duration_ms: u32,
        waveform_peaks: Vec<u8>,
        now_ms: i64,
    ) -> Result<(ChatMessage, PackedEncryptedMedia), CoreError> {
        let packed = pack_encrypted_voice_note(
            audio_bytes,
            object_key,
            object_id,
            media_key,
            "audio/ogg".into(),
            duration_ms,
            waveform_peaks,
        )?;
        let envelope_json = serde_json::to_vec(&packed.manifest).unwrap_or_default();
        let ciphertext_b64 = B64.encode(envelope_json);
        let msg = self.sync.queue_media_message(
            thread_id,
            MessageKind::VoiceNote,
            "",
            packed.manifest.clone(),
            ciphertext_b64,
            now_ms,
        )?;
        Ok((msg, packed))
    }
}
