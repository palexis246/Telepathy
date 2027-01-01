//! Shared wire schemas, domain models, and synchronization envelopes for Telepathy.

use serde::{Deserialize, Serialize};

/// Stable identifier types represented as canonical strings (UUIDv7 / ULID).
pub type UserId = String;
pub type DeviceId = String;
pub type ThreadId = String;
pub type MessageId = String;
pub type CallId = String;

/// Delivery lifecycle for offline-first optimistic rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    QueuedOffline,
    UploadingMedia,
    Sending,
    Sent,
    Delivered,
    Read,
    Failed,
}

/// High-level chat message payload category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageKind {
    Text,
    VoiceNote,
    VideoClip,
    CallEvent,
    System,
}

/// Byte range for an independently encrypted segment inside a single Cloudflare R2 object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediaSegmentRange {
    pub index: u32,
    pub kind: MediaSegmentKind,
    pub byte_offset: u64,
    pub ciphertext_len: u32,
    pub plaintext_len: u32,
    pub duration_ms: u32,
}

/// Distinguishes initialization segments (`ftyp`+`moov`) from media fragments (`moof`+`mdat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MediaSegmentKind {
    Init,
    Media,
    AudioBlob,
}

/// Compact metadata embedded inside an E2EE MLS message to stream and seek encrypted media from R2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedMediaManifest {
    pub version: u8,
    pub object_key: String,
    pub object_id_hex: String,
    pub media_key_b64: String,
    pub mime_type: String,
    pub total_ciphertext_bytes: u64,
    pub sha256_hex: String,
    pub duration_ms: u32,
    pub width: Option<u32>,
    pub height: Option<u32>,
    /// Inline encrypted micro-thumbnail (BlurHash/ThumbHash or small WebP) for instant offline render.
    pub inline_thumbnail_b64: Option<String>,
    /// Precomputed quantized waveform bars (0..=100) for voice notes.
    pub waveform_peaks: Vec<u8>,
    pub segments: Vec<MediaSegmentRange>,
}

/// Decrypted local chat message stored exclusively in the client's encrypted LocalStore.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub id: MessageId,
    pub thread_id: ThreadId,
    pub sender_id: UserId,
    pub sender_name: String,
    pub is_mine: bool,
    pub kind: MessageKind,
    pub body: String,
    pub media: Option<EncryptedMediaManifest>,
    pub created_at_ms: i64,
    pub server_seq: Option<i64>,
    pub delivery_state: DeliveryState,
    pub reply_to_id: Option<MessageId>,
}

/// Local conversation thread summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatThread {
    pub id: ThreadId,
    pub title: String,
    pub is_group: bool,
    pub member_count: u32,
    pub mls_epoch: u64,
    pub safety_number: String,
    pub last_message_preview: String,
    pub last_activity_ms: i64,
    pub unread_count: u32,
    pub muted: bool,
}

/// Persistent offline outbox entry for guaranteed at-least-once delivery with idempotency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub message_id: MessageId,
    pub thread_id: ThreadId,
    pub ciphertext_b64: String,
    pub mls_epoch: u64,
    pub attempts: u32,
    pub next_retry_at_ms: i64,
    pub created_at_ms: i64,
    pub last_error: Option<String>,
}

/// Ciphertext envelope transported across the server and WebSockets.
/// The server never observes plaintext message content or media keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub server_seq: i64,
    pub message_id: MessageId,
    pub thread_id: ThreadId,
    pub sender_id: UserId,
    pub mls_epoch: u64,
    pub kind: EnvelopeKind,
    pub ciphertext_b64: String,
    pub created_at_ms: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeKind {
    Application,
    Commit,
    Welcome,
    Receipt,
}

/// Request payload to submit an encrypted message to a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitMessageRequest {
    pub message_id: MessageId,
    pub mls_epoch: u64,
    pub kind: EnvelopeKind,
    pub ciphertext_b64: String,
}

/// Response returned after durable storage of an encrypted envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitMessageResponse {
    pub message_id: MessageId,
    pub server_seq: i64,
    pub deduplicated: bool,
}

/// Cursor-based batch returned by `GET /v1/mls/sync`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncBatch {
    pub envelopes: Vec<EncryptedEnvelope>,
    pub next_cursor: i64,
    pub has_more: bool,
}

/// Request/response schemas for direct Cloudflare R2 presigned uploads and downloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignUploadRequest {
    pub thread_id: ThreadId,
    pub content_length: u64,
    pub content_type: String,
    pub sha256_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignUploadResponse {
    pub object_key: String,
    pub upload_url: String,
    pub expires_at_ms: i64,
    pub max_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignDownloadRequest {
    pub thread_id: ThreadId,
    pub object_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresignDownloadResponse {
    pub object_key: String,
    pub download_url: String,
    pub expires_at_ms: i64,
}

/// Real-time media transport backend selection (decoupled from Tailscale Funnel).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RtcProviderKind {
    CloudflareRealtime,
    LiveKit,
    LocalDev,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceServerConfig {
    pub urls: Vec<String>,
    pub username: Option<String>,
    pub credential: Option<String>,
}

/// Ephemeral session credentials returned by the signaling server.
/// SFrame E2EE keys are derived strictly client-side from OpenMLS epochs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RtcCredentials {
    pub call_id: CallId,
    pub thread_id: ThreadId,
    pub provider: RtcProviderKind,
    pub sfu_url: String,
    pub room_token: String,
    pub ice_servers: Vec<IceServerConfig>,
    pub sframe_mls_epoch: u64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCallRequest {
    pub thread_id: ThreadId,
    pub with_video: bool,
    pub mls_epoch: u64,
}

/// WebSocket signaling frame carried between client and Axum backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SignalingFrame {
    Envelope(EncryptedEnvelope),
    Typing {
        thread_id: ThreadId,
        user_id: UserId,
        is_typing: bool,
    },
    CallInvite {
        call_id: CallId,
        thread_id: ThreadId,
        caller_id: UserId,
        with_video: bool,
        mls_epoch: u64,
    },
    WebRtcSignal {
        call_id: CallId,
        target_user_id: UserId,
        payload_b64: String,
    },
    Heartbeat {
        ts_ms: i64,
    },
}

/// Open-Core subscription / supporter tier hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntitlementTier {
    Community,
    Supporter,
    Pro,
    Team,
}

/// Server deployment policy mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceMode {
    PrivateUnrestricted,
    OpenCore,
}

/// Capability limits enforced cleanly by server and client without intrusive UX.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementCapabilities {
    pub max_attachment_mb: u32,
    pub max_group_members: u32,
    pub max_video_bitrate_kbps: u32,
    pub max_linked_devices: u32,
    pub supporter_badge: bool,
    pub unrestricted_instance: bool,
}

/// Payload signed by the backend with Ed25519 for offline client verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntitlementClaims {
    pub user_id: UserId,
    pub tier: EntitlementTier,
    pub instance_mode: InstanceMode,
    pub capabilities: EntitlementCapabilities,
    pub issued_at_ms: i64,
    pub expires_at_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEntitlementToken {
    pub claims: EntitlementClaims,
    pub signature_b64: String,
}

/// Platform feature flags controlling store-sensitive UI behaviors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformFeatureFlags {
    pub enable_external_donations: bool,
    pub support_url: String,
}

/// MLS KeyPackage upload/fetch DTOs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadKeyPackagesRequest {
    pub device_id: DeviceId,
    pub key_packages_b64: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimKeyPackageResponse {
    pub user_id: UserId,
    pub device_id: DeviceId,
    pub key_package_b64: String,
}

/// MLS group commit ordering request/response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitCommitRequest {
    pub expected_epoch: u64,
    pub commit_b64: String,
    pub welcome_b64: Option<String>,
    pub recipient_user_ids: Vec<UserId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitCommitResponse {
    pub thread_id: ThreadId,
    pub new_epoch: u64,
    pub server_seq: i64,
}
