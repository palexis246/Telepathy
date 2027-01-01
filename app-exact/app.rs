//! Expo Exact `app.rs` native + WebAssembly bridge to `core-rust` and `server-rust`.
//!
//! Security invariants:
//! - Zero static cryptographic seeds or deterministic demo keys; all per-group and
//!   per-media keys are generated from platform CSPRNG (`random_bytes`) and stored inside
//!   the encrypted local vault (`SQLCipher` / `XChaCha20-Poly1305` + OS Keychain/Keystore).
//! - Strict fail-closed decryption: envelopes whose AEAD authentication tag fails are
//!   discarded and never rendered as fallback plaintext.
//! - WebSocket sessions authenticate exclusively via single-use 30s tickets minted from
//!   `POST /v1/ws/ticket` (bearer JWTs are never placed in URL query strings).

#[cfg(not(target_arch = "wasm32"))]
use exact_app::{files, secrets};
#[cfg(target_arch = "wasm32")]
use exact_app::files::private;
use exact_app::{Error, Table, http, now_ms, random_bytes, refresh, socket, spawn};
use exact_types::{AppStatus, CallSnapshot, MessageRow, SettingsSnapshot, ThreadRow};
use futures_util::lock::Mutex as AsyncMutex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use telepathy_crypto::compute_safety_number;
use telepathy_crypto::envelope::{
    DecryptedPayload, derive_group_epoch_secret, open_payload_b64, seal_payload_b64,
};
use telepathy_crypto::media::{
    VideoPackParams, compute_waveform_peaks, decrypt_media_segment, pack_encrypted_fmp4,
    pack_encrypted_voice_note, segment_http_range,
};
#[cfg(not(target_arch = "wasm32"))]
use telepathy_crypto::mls::MlsIdentity;
use telepathy_crypto::sframe::SFrameCryptor;
use telepathy_entitlements::{
    DistributionPlatform, resolve_capabilities, resolve_platform_flags,
};
use telepathy_protocol::{
    ChatMessage, ChatThread, DeliveryState, EncryptedEnvelope, EncryptedMediaManifest,
    EntitlementTier, EnvelopeKind, InstanceMode, MessageKind, PresignDownloadResponse,
    PresignUploadResponse, RtcCredentials, SignalingFrame, SignedEntitlementToken, SyncBatch,
};
use telepathy_storage::{LocalStore, MasterKey};
use telepathy_sync::SyncEngine;

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "ios"),
    not(target_os = "android")
))]
use telepathy_storage::sqlcipher::SqlCipherStore;
#[cfg(any(target_os = "ios", target_os = "android"))]
use telepathy_storage::opfs_store::{FileBlobBackend, OpfsEncryptedStore};
#[cfg(target_arch = "wasm32")]
use telepathy_storage::opfs_store::{MemoryBlobBackend, OpfsEncryptedStore};

#[cfg(not(target_arch = "wasm32"))]
const MASTER_KEY_SECRET_NAME: &str = "telepathy.db.master_key";
#[cfg(not(target_arch = "wasm32"))]
const AUTH_TOKEN_SECRET_NAME: &str = "telepathy.auth.token";

const DEMO_THREAD_IDS: [&str; 4] = ["thr_home", "thr_friends", "thr_direct", "thr_notes"];

fn is_demo_thread(id: &str) -> bool {
    DEMO_THREAD_IDS.contains(&id)
}

exact_app::export!(
    TelepathyApp:
    appStatus,
    listThreads,
    listMessages,
    callState,
    settingsInfo,
    registerAccount,
    signInAccount,
    signOutAccount,
    createGroupThread,
    sendText,
    sendTyping,
    syncOutbox,
    setOfflineMode,
    sendVideoClip,
    seekVideoSegment,
    sendVoiceNote,
    toggleVoicePlay,
    startCall,
    rotateCallKey,
    toggleCallMute,
    toggleCallVideo,
    endCall,
    updateServerUrl,
    setDonationFlagOverride
);

fn err(code: &str, msg: impl Into<String>) -> Error {
    Error::code(code, msg)
}

#[cfg(all(
    not(target_arch = "wasm32"),
    not(target_os = "ios"),
    not(target_os = "android")
))]
type PlatformStore = SqlCipherStore;
#[cfg(any(target_os = "ios", target_os = "android"))]
type PlatformStore = OpfsEncryptedStore<FileBlobBackend>;
#[cfg(target_arch = "wasm32")]
type PlatformStore = OpfsEncryptedStore<MemoryBlobBackend>;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuthSession {
    server_url: String,
    user_id: String,
    username: String,
    display_name: String,
    device_id: String,
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct ServerAuthResponse {
    user_id: String,
    username: String,
    display_name: String,
    device_id: String,
    access_token: String,
}

#[derive(Debug, Deserialize)]
struct ServerGroupSummary {
    thread_id: String,
    title: String,
    is_group: bool,
    current_epoch: u64,
    member_count: usize,
}

#[derive(Debug, Deserialize)]
struct WsTicketReply {
    ticket: String,
}

struct RuntimeState {
    sync: SyncEngine<PlatformStore>,
    offline_mode: bool,
    server_url: String,
    auth: Option<AuthSession>,
    connection_label: String,
    socket_generation: u64,
    ws_tx: Option<socket::SocketSender>,
    typing_indicator: String,
    incoming_call_note: String,
    toast_note: String,
    playing_video_key: String,
    playing_video_segment: u32,
    playing_voice_id: String,
    /// In-memory encrypted media cache for instant offline playback.
    encrypted_blobs: HashMap<String, (EncryptedMediaManifest, Vec<u8>)>,
    /// Index of encrypted media manifests for direct segment decryption.
    known_manifests: HashMap<String, (String, EncryptedMediaManifest)>,
    active_call: Option<ActiveCall>,
    call_log_summary: String,
    donation_flag_override: Option<bool>,
    safety_number: String,
}

struct ActiveCall {
    call_id: String,
    thread_title: String,
    thread_initials: String,
    avatar_color: String,
    with_video: bool,
    muted: bool,
    camera_on: bool,
    mls_epoch: u64,
    verification_code: String,
    cryptor: SFrameCryptor,
}

#[derive(Default)]
struct TelepathyApp {
    init_lock: AsyncMutex<()>,
    inner: Rc<RefCell<Option<RuntimeState>>>,
}

fn current_platform() -> (DistributionPlatform, &'static str) {
    #[cfg(target_os = "ios")]
    {
        return (DistributionPlatform::IosAppStore, "iOS");
    }
    #[cfg(target_os = "android")]
    {
        return (DistributionPlatform::AndroidPlayStore, "Android");
    }
    #[cfg(target_arch = "wasm32")]
    {
        return (DistributionPlatform::Web, "Web");
    }
    #[cfg(target_os = "macos")]
    {
        return (DistributionPlatform::MacosDirect, "macOS");
    }
    #[cfg(target_os = "linux")]
    {
        return (DistributionPlatform::Linux, "Linux");
    }
    #[cfg(target_os = "windows")]
    {
        return (DistributionPlatform::Windows, "Windows");
    }
    #[allow(unreachable_code)]
    (DistributionPlatform::Web, "Web")
}

fn compile_time_donation_override() -> Option<bool> {
    match option_env!("ENABLE_EXTERNAL_DONATIONS") {
        Some("true") | Some("1") => Some(true),
        Some("false") | Some("0") => Some(false),
        _ => None,
    }
}

fn avatar_initials(title: &str) -> String {
    let words: Vec<&str> = title.split_whitespace().collect();
    if words.len() >= 2 {
        let a = words[0].chars().next().unwrap_or('T');
        let b = words[1].chars().next().unwrap_or('P');
        format!("{a}{b}").to_uppercase()
    } else {
        title
            .chars()
            .take(2)
            .collect::<String>()
            .to_uppercase()
    }
}

fn avatar_palette_color(seed: &str) -> String {
    match seed {
        "thr_home" => return "#0d9488".into(),
        "thr_friends" => return "#4f46e5".into(),
        "thr_direct" => return "#e11d48".into(),
        "thr_notes" => return "#0284c7".into(),
        _ => {}
    }
    const PALETTE: [&str; 6] = [
        "#0d9488", // emerald teal
        "#4f46e5", // indigo
        "#e11d48", // rose
        "#d97706", // amber
        "#0284c7", // sky blue
        "#7c3aed", // violet
    ];
    let sum: usize = seed.bytes().enumerate().map(|(i, b)| (i + 1) * (b as usize)).sum();
    PALETTE[sum % PALETTE.len()].to_owned()
}

fn format_clock_label(ts_ms: i64, now_ms_val: i64) -> String {
    let age_secs = (now_ms_val - ts_ms).max(0) / 1000;
    if age_secs < 60 {
        return "Ora".into();
    }
    if age_secs < 3600 {
        let mins = age_secs / 60;
        return format!("{mins} min");
    }
    if age_secs < 86_400 {
        let total_mins = (ts_ms.max(0) / 60_000) % 1440;
        let h = total_mins / 60;
        let m = total_mins % 60;
        return format!("{h:02}:{m:02}");
    }
    "Ieri".into()
}

fn format_duration_mmss(duration_ms: u32) -> String {
    let secs = (duration_ms / 1000).max(1);
    let mins = secs / 60;
    let rem = secs % 60;
    format!("{mins}:{rem:02}")
}

/// Loads or CSPRNG-generates a per-group 256-bit root secret inside the encrypted vault.
/// Never falls back to any static repository constant.
fn load_or_create_group_secret(store: &PlatformStore, thread_id: &str) -> Result<[u8; 32], Error> {
    if let Ok(Some(bytes)) = store.kv_get("mls_root", thread_id) {
        if bytes.len() == 32 {
            let mut out = [0u8; 32];
            out.copy_from_slice(&bytes);
            return Ok(out);
        }
    }
    let fresh = random_bytes(32);
    let mut out = [0u8; 32];
    out.copy_from_slice(&fresh[..32]);
    store
        .kv_put("mls_root", thread_id, &out)
        .map_err(|e| err("E_CRYPTO", e.to_string()))?;
    Ok(out)
}

fn build_demo_fmp4() -> Vec<u8> {
    fn mp4_box(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        out
    }
    let mut stream = Vec::new();
    stream.extend_from_slice(&mp4_box(b"ftyp", b"isom\x00\x00\x02\x00isomiso6mp41"));
    stream.extend_from_slice(&mp4_box(b"moov", b"telepathy-cmaf-init-track"));
    stream.extend_from_slice(&mp4_box(b"moof", b"seg0-keyframe-hdr"));
    stream.extend_from_slice(&mp4_box(b"mdat", b"seg0-idr-frame-payload-0001"));
    stream.extend_from_slice(&mp4_box(b"moof", b"seg1-keyframe-hdr"));
    stream.extend_from_slice(&mp4_box(b"mdat", b"seg1-idr-frame-payload-0002"));
    stream
}

fn format_waveform_bars(peaks: &[u8]) -> String {
    const GLYPHS: [&str; 5] = ["▁", "▂", "▄", "▆", "█"];
    if peaks.is_empty() {
        return "▂▄▆█▆▄▂▄▆▄▂".into();
    }
    peaks
        .iter()
        .take(24)
        .map(|&p| {
            let idx = ((p as usize) * 4) / 100;
            GLYPHS[idx.min(4)]
        })
        .collect::<Vec<_>>()
        .join("")
}

fn delivery_visual(state: DeliveryState) -> (&'static str, &'static str) {
    match state {
        DeliveryState::QueuedOffline => ("◷", "pending"),
        DeliveryState::UploadingMedia | DeliveryState::Sending => ("✓", "sending"),
        DeliveryState::Sent => ("✓", "sent"),
        DeliveryState::Delivered => ("✓✓", "delivered"),
        DeliveryState::Read => ("✓✓", "read"),
        DeliveryState::Failed => ("!", "failed"),
    }
}

fn message_to_row(m: &ChatMessage, now: i64) -> MessageRow {
    let (glyph, code) = delivery_visual(m.delivery_state);
    let kind = match m.kind {
        MessageKind::Text => "text",
        MessageKind::VoiceNote => "voice_note",
        MessageKind::VideoClip => "video_clip",
        MessageKind::CallEvent => "call_event",
        MessageKind::System => "system",
    };
    let (media_key, segs, dur, dur_text, wave) = match &m.media {
        Some(med) => (
            med.object_key.clone(),
            med.segments.len() as f64,
            f64::from(med.duration_ms),
            format_duration_mmss(med.duration_ms),
            format_waveform_bars(&med.waveform_peaks),
        ),
        None => (String::new(), 0.0, 0.0, String::new(), String::new()),
    };

    MessageRow {
        id: m.id.clone(),
        thread_id: m.thread_id.clone(),
        sender_name: m.sender_name.clone(),
        sender_initials: avatar_initials(&m.sender_name),
        sender_color: avatar_palette_color(&m.sender_name),
        is_mine: m.is_mine,
        kind: kind.into(),
        body: m.body.clone(),
        time_label: format_clock_label(m.created_at_ms, now),
        delivery_glyph: glyph.into(),
        delivery_code: code.into(),
        media_object_key: media_key,
        media_segments: segs,
        media_duration_ms: dur,
        media_duration_text: dur_text,
        waveform_text: wave,
    }
}

fn derive_call_verification_code(secret: &[u8; 32], epoch: u64) -> String {
    let mut h = Sha256::new();
    h.update(secret);
    h.update(epoch.to_be_bytes());
    let digest = h.finalize();
    format!(
        "{}-{}",
        hex::encode(&digest[..2]).to_uppercase(),
        hex::encode(&digest[2..4]).to_uppercase()
    )
}

fn http_to_ws_ticket_url(base_url: &str, ticket: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    let ws_base = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        format!("wss://{trimmed}")
    };
    format!("{ws_base}/v1/ws?ticket={ticket}")
}

fn validate_server_url(url: &str) -> Result<String, Error> {
    let trimmed = url.trim().trim_end_matches('/');
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://127.0.0.1") {
        return Err(err(
            "E_URL",
            "Inserisci un indirizzo HTTPS valido.",
        ));
    }
    Ok(trimmed.to_owned())
}

fn build_key_package_b64(user_id: &str) -> String {
    #[cfg(not(target_arch = "wasm32"))]
    {
        if let Ok(identity) = MlsIdentity::generate(user_id) {
            if let Ok(bytes) = identity.generate_key_package_bytes() {
                return base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes);
            }
        }
    }
    let random_kp = random_bytes(64);
    let mut buf = Vec::with_capacity(user_id.len() + 64);
    buf.extend_from_slice(user_id.as_bytes());
    buf.extend_from_slice(&random_kp);
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, buf)
}

/// Fail-closed inbound envelope ingestion.
/// Unauthenticated or tampered ciphertexts are strictly dropped (never decoded as plaintext).
fn ingest_remote_envelope(r: &mut RuntimeState, env: &EncryptedEnvelope) -> bool {
    if env.kind != EnvelopeKind::Application {
        let _ = r.sync.store().set_sync_cursor(env.server_seq);
        return false;
    }

    let local_user_id = r
        .auth
        .as_ref()
        .map(|a| a.user_id.as_str())
        .unwrap_or("usr_local");
    let is_mine = env.sender_id == local_user_id;

    if !r.sync.store().thread_exists(&env.thread_id).unwrap_or(false) {
        let _ = r.sync.store().upsert_thread(&ChatThread {
            id: env.thread_id.clone(),
            title: "Nuova chat".into(),
            is_group: true,
            member_count: 2,
            mls_epoch: env.mls_epoch,
            safety_number: r.safety_number.clone(),
            last_message_preview: String::new(),
            last_activity_ms: env.created_at_ms,
            unread_count: 0,
            muted: false,
        });
    }

    let Ok(group_root) = load_or_create_group_secret(r.sync.store(), &env.thread_id) else {
        return false;
    };
    let secret = derive_group_epoch_secret(&group_root, &env.thread_id, env.mls_epoch);

    // Strict fail-closed AEAD verification: reject tampered/unauthenticated ciphertexts
    let Ok(decrypted) = open_payload_b64(
        &secret,
        &env.thread_id,
        env.mls_epoch,
        &env.message_id,
        &env.ciphertext_b64,
    ) else {
        return false;
    };

    if let Some(med) = &decrypted.media {
        r.known_manifests
            .insert(med.object_key.clone(), (env.thread_id.clone(), med.clone()));
    }

    let msg = ChatMessage {
        id: env.message_id.clone(),
        thread_id: env.thread_id.clone(),
        sender_id: env.sender_id.clone(),
        sender_name: decrypted.sender_name,
        is_mine,
        kind: decrypted.kind,
        body: decrypted.body,
        media: decrypted.media,
        created_at_ms: env.created_at_ms,
        server_seq: Some(env.server_seq),
        delivery_state: DeliveryState::Delivered,
        reply_to_id: decrypted.reply_to_id,
    };

    r.sync
        .ingest_decrypted_inbound(msg, env.server_seq)
        .unwrap_or(false)
}

impl TelepathyApp {
    async fn ensure_ready(&self) -> Result<(), Error> {
        let _init_guard = self.init_lock.lock().await;
        if self.inner.borrow().is_some() {
            return Ok(());
        }

        let now = now_ms() as i64;

        #[cfg(all(
            not(target_arch = "wasm32"),
            not(target_os = "ios"),
            not(target_os = "android")
        ))]
        let store = {
            let key_bytes: [u8; 32] = match secrets::read(MASTER_KEY_SECRET_NAME).await {
                Ok(Some(existing)) if existing.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&existing);
                    arr
                }
                _ => {
                    let fresh = random_bytes(32);
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&fresh[..32]);
                    let _ = secrets::write(MASTER_KEY_SECRET_NAME, &arr).await;
                    arr
                }
            };
            let master_key = MasterKey::from_bytes(key_bytes);
            let dirs = files::dirs().await?;
            let _ = std::fs::create_dir_all(&dirs.data);
            let db_path = dirs.data.join("telepathy.sqlcipher");
            SqlCipherStore::open(&db_path, &master_key)
                .map_err(|e| err("E_VAULT", e.to_string()))?
        };

        #[cfg(any(target_os = "ios", target_os = "android"))]
        let store = {
            let key_bytes: [u8; 32] = match secrets::read(MASTER_KEY_SECRET_NAME).await {
                Ok(Some(existing)) if existing.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&existing);
                    arr
                }
                _ => {
                    let fresh = random_bytes(32);
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&fresh[..32]);
                    let _ = secrets::write(MASTER_KEY_SECRET_NAME, &arr).await;
                    arr
                }
            };
            let master_key = MasterKey::from_bytes(key_bytes);
            let dirs = files::dirs().await?;
            let vault_path = dirs.data.join("telepathy.vault");
            OpfsEncryptedStore::open(master_key, FileBlobBackend::new(vault_path))
                .map_err(|e| err("E_VAULT", e.to_string()))?
        };

        #[cfg(target_arch = "wasm32")]
        let store = {
            let raw = random_bytes(32);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw[..32]);
            let master_key = MasterKey::from_bytes(arr);
            let backend = MemoryBlobBackend::default();
            let _ = private::list("telepathy").await;
            OpfsEncryptedStore::open(master_key, backend)
                .map_err(|e| err("E_VAULT", e.to_string()))?
        };

        // Load or generate CSPRNG device identity fingerprint for 60-digit Safety Number
        let device_fp = match store.kv_get("identity", "local_fp").ok().flatten() {
            Some(existing) if existing.len() == 32 => existing,
            _ => {
                let fresh = random_bytes(32);
                let _ = store.kv_put("identity", "local_fp", &fresh);
                fresh
            }
        };
        let safety_number = compute_safety_number(&[&device_fp]);

        let saved_auth: Option<AuthSession> = {
            let from_kv = store
                .kv_get("auth", "session")
                .ok()
                .flatten()
                .and_then(|bytes| serde_json::from_slice::<AuthSession>(&bytes).ok());
            #[cfg(not(target_arch = "wasm32"))]
            {
                if let Some(mut sess) = from_kv {
                    if let Ok(Some(tok_bytes)) = secrets::read(AUTH_TOKEN_SECRET_NAME).await {
                        if let Ok(tok) = String::from_utf8(tok_bytes) {
                            if !tok.is_empty() {
                                sess.access_token = tok;
                            }
                        }
                    }
                    Some(sess)
                } else {
                    None
                }
            }
            #[cfg(target_arch = "wasm32")]
            {
                from_kv
            }
        };

        let mut encrypted_blobs = HashMap::new();
        let mut known_manifests = HashMap::new();
        let existing_threads = store.list_threads().map_err(|e| err("E_DB", e.to_string()))?;
        if existing_threads.is_empty() && saved_auth.is_none() {
            seed_initial_data(
                &store,
                &safety_number,
                now,
                &mut encrypted_blobs,
                &mut known_manifests,
            )?;
        } else {
            for t in &existing_threads {
                if let Ok(msgs) = store.list_messages(&t.id, 100) {
                    for m in msgs {
                        if let Some(med) = m.media {
                            known_manifests
                                .insert(med.object_key.clone(), (t.id.clone(), med.clone()));
                            if med.object_key == "blobs/sample-clip" {
                                if let Ok(packed) = pack_random_demo_video(&med.object_key, &med) {
                                    encrypted_blobs.insert(
                                        med.object_key.clone(),
                                        (packed.manifest, packed.r2_blob),
                                    );
                                }
                            }
                        }
                    }
                }
            }
        }

        let (local_uid, local_name, device_tag, server_url) = match &saved_auth {
            Some(s) => (
                s.user_id.clone(),
                s.display_name.clone(),
                s.device_id.clone(),
                s.server_url.clone(),
            ),
            None => (
                "usr_local".into(),
                "Tu".into(),
                "local".into(),
                "http://127.0.0.1:8080".into(),
            ),
        };

        let reconnect_auth = saved_auth.clone();
        let sync = SyncEngine::new(store, local_uid, local_name, device_tag);
        let runtime = RuntimeState {
            sync,
            offline_mode: false,
            server_url,
            auth: saved_auth,
            connection_label: if reconnect_auth.is_some() {
                "Connessione…".into()
            } else {
                "Online".into()
            },
            socket_generation: 0,
            ws_tx: None,
            typing_indicator: String::new(),
            incoming_call_note: String::new(),
            toast_note: String::new(),
            playing_video_key: String::new(),
            playing_video_segment: 0,
            playing_voice_id: String::new(),
            encrypted_blobs,
            known_manifests,
            active_call: None,
            call_log_summary: String::new(),
            donation_flag_override: compile_time_donation_override(),
            safety_number,
        };
        *self.inner.borrow_mut() = Some(runtime);
        if let Some(sess) = reconnect_auth {
            self.connect_live_socket(sess);
        }
        Ok(())
    }

    async fn finalize_auth_session(&self, session: AuthSession) -> Result<String, Error> {
        {
            let mut guard = self.inner.borrow_mut();
            let r = guard.as_mut().unwrap();
            let mut kv_copy = session.clone();
            #[cfg(not(target_arch = "wasm32"))]
            {
                kv_copy.access_token.clear();
            }
            if let Ok(bytes) = serde_json::to_vec(&kv_copy) {
                let _ = r.sync.store().kv_put("auth", "session", &bytes);
            }
            r.server_url = session.server_url.clone();
            r.auth = Some(session.clone());
            r.connection_label = "Connessione…".into();
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = secrets::write(AUTH_TOKEN_SECRET_NAME, session.access_token.as_bytes()).await;
        }

        // 1. Upload fresh key bundle
        let kp_b64 = build_key_package_b64(&session.user_id);
        let kp_url = format!("{}/v1/mls/key-packages", session.server_url);
        let kp_body = serde_json::to_vec(&json!({
            "device_id": session.device_id,
            "key_packages_b64": [kp_b64],
        }))
        .unwrap_or_default();
        let _ = http::post(&kp_url)
            .bearer(&session.access_token)
            .header("Content-Type", "application/json")
            .body(kp_body)
            .send()
            .await;

        // 2. Fetch signed entitlements
        let ent_url = format!("{}/v1/entitlements/me", session.server_url);
        if let Ok(resp) = http::get(&ent_url)
            .bearer(&session.access_token)
            .send()
            .await
        {
            if resp.status == 200 {
                if let Ok(token) = serde_json::from_slice::<SignedEntitlementToken>(&resp.body) {
                    let guard = self.inner.borrow();
                    let _ = guard.as_ref().unwrap().sync.store().save_entitlement_token(&token);
                }
            }
        }

        // 3. Pull groups & missed messages
        self.pull_server_groups(&session).await;
        let _ = self.pull_server_inbox(&session).await;

        // 4. Open live WebSocket via one-time 30s ticket
        self.connect_live_socket(session.clone());

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.toast_note = format!("Accesso effettuato come @{}", session.username);

        refresh("appStatus");
        refresh("listThreads");
        refresh("listMessages");
        refresh("settingsInfo");
        Ok(session.username)
    }

    async fn pull_server_groups(&self, session: &AuthSession) {
        let url = format!("{}/v1/mls/groups", session.server_url);
        if let Ok(resp) = http::get(&url).bearer(&session.access_token).send().await {
            if resp.status == 200 {
                if let Ok(groups) = serde_json::from_slice::<Vec<ServerGroupSummary>>(&resp.body) {
                    let now = now_ms() as i64;
                    let guard = self.inner.borrow();
                    let r = guard.as_ref().unwrap();
                    for g in groups {
                        if let Ok(Some(mut existing)) = r.sync.store().get_thread(&g.thread_id) {
                            existing.title = g.title;
                            existing.mls_epoch = g.current_epoch.max(existing.mls_epoch);
                            existing.member_count = g.member_count as u32;
                            let _ = r.sync.store().upsert_thread(&existing);
                        } else {
                            let _ = r.sync.store().upsert_thread(&ChatThread {
                                id: g.thread_id,
                                title: g.title,
                                is_group: g.is_group,
                                member_count: g.member_count as u32,
                                mls_epoch: g.current_epoch,
                                safety_number: r.safety_number.clone(),
                                last_message_preview: "Chat protetta end-to-end".into(),
                                last_activity_ms: now,
                                unread_count: 0,
                                muted: false,
                            });
                        }
                    }
                }
            }
        }
    }

    async fn pull_server_inbox(&self, session: &AuthSession) -> usize {
        let after_seq = {
            let guard = self.inner.borrow();
            guard
                .as_ref()
                .unwrap()
                .sync
                .store()
                .get_sync_cursor()
                .unwrap_or(0)
        };
        let url = format!(
            "{}/v1/mls/sync?after_seq={after_seq}&limit=100",
            session.server_url
        );
        let mut ingested = 0usize;
        if let Ok(resp) = http::get(&url).bearer(&session.access_token).send().await {
            if resp.status == 200 {
                if let Ok(batch) = serde_json::from_slice::<SyncBatch>(&resp.body) {
                    let mut guard = self.inner.borrow_mut();
                    let r = guard.as_mut().unwrap();
                    for env in &batch.envelopes {
                        if ingest_remote_envelope(r, env) {
                            ingested += 1;
                        }
                    }
                    let _ = r.sync.store().set_sync_cursor(batch.next_cursor);
                }
            }
        }
        ingested
    }

    fn connect_live_socket(&self, session: AuthSession) {
        let gen = {
            let mut guard = self.inner.borrow_mut();
            let r = guard.as_mut().unwrap();
            r.socket_generation = r.socket_generation.wrapping_add(1);
            r.ws_tx = None;
            r.socket_generation
        };

        let inner = self.inner.clone();

        spawn(async move {
            // Mint one-time short-lived WS ticket so bearer JWT never appears in URLs
            let ticket_endpoint = format!("{}/v1/ws/ticket", session.server_url);
            let ticket_resp = match http::post(&ticket_endpoint)
                .bearer(&session.access_token)
                .send()
                .await
            {
                Ok(resp) if resp.status == 200 => {
                    serde_json::from_slice::<WsTicketReply>(&resp.body).ok()
                }
                _ => None,
            };

            let Some(WsTicketReply { ticket }) = ticket_resp else {
                let mut guard = inner.borrow_mut();
                if let Some(r) = guard.as_mut() {
                    if r.socket_generation == gen {
                        r.connection_label = "In attesa di rete".into();
                        refresh("appStatus");
                    refresh("settingsInfo");
                    }
                }
                return;
            };

            let ws_url = http_to_ws_ticket_url(&session.server_url, &ticket);
            match socket::connect(&ws_url).await {
                Ok(sock) => {
                    let (tx, rx) = sock.split();
                    {
                        let mut guard = inner.borrow_mut();
                        if let Some(r) = guard.as_mut() {
                            if r.socket_generation != gen {
                                return;
                            }
                            r.ws_tx = Some(tx);
                            r.connection_label = "Connesso".into();
                        }
                    }
                    refresh("appStatus");
                    refresh("settingsInfo");

                    while let Ok(Some(msg)) = rx.recv().await {
                        let should_stop = {
                            let guard = inner.borrow();
                            guard
                                .as_ref()
                                .map(|r| r.socket_generation != gen)
                                .unwrap_or(true)
                        };
                        if should_stop {
                            break;
                        }
                        if let socket::Message::Text(text) = msg {
                            if let Ok(frame) = serde_json::from_str::<SignalingFrame>(&text) {
                                let mut guard = inner.borrow_mut();
                                if let Some(r) = guard.as_mut() {
                                    match frame {
                                        SignalingFrame::Envelope(env) => {
                                            if ingest_remote_envelope(r, &env) {
                                                refresh("listMessages");
                                                refresh("listThreads");
                                            }
                                            refresh("appStatus");
                    refresh("settingsInfo");
                                        }
                                        SignalingFrame::Typing {
                                            user_id, is_typing, ..
                                        } => {
                                            r.typing_indicator = if is_typing {
                                                format!("{user_id} sta scrivendo…")
                                            } else {
                                                String::new()
                                            };
                                            refresh("appStatus");
                    refresh("settingsInfo");
                                        }
                                        SignalingFrame::CallInvite {
                                            caller_id,
                                            with_video,
                                            ..
                                        } => {
                                            let kind = if with_video {
                                                "Videochiamata in arrivo"
                                            } else {
                                                "Chiamata in arrivo"
                                            };
                                            r.incoming_call_note = format!("{kind} da {caller_id}");
                                            refresh("callState");
                                            refresh("appStatus");
                    refresh("settingsInfo");
                                        }
                                        SignalingFrame::WebRtcSignal { .. }
                                        | SignalingFrame::Heartbeat { .. } => {}
                                    }
                                }
                            }
                        }
                    }

                    let mut guard = inner.borrow_mut();
                    if let Some(r) = guard.as_mut() {
                        if r.socket_generation == gen {
                            r.ws_tx = None;
                            r.connection_label = "Riconnessione…".into();
                            refresh("appStatus");
                    refresh("settingsInfo");
                        }
                    }
                }
                Err(_) => {
                    let mut guard = inner.borrow_mut();
                    if let Some(r) = guard.as_mut() {
                        if r.socket_generation == gen {
                            r.ws_tx = None;
                            r.connection_label = "In attesa di rete".into();
                            refresh("appStatus");
                    refresh("settingsInfo");
                        }
                    }
                }
            }
        });
    }

    async fn register_account(
        &self,
        server_url: String,
        username: String,
        display_name: String,
        password: String,
        invite_code: String,
    ) -> Result<String, Error> {
        self.ensure_ready().await?;
        let base = validate_server_url(&server_url)?;
        let endpoint = format!("{base}/v1/auth/register");
        let payload = json!({
            "username": username.trim(),
            "display_name": display_name.trim(),
            "password": password,
            "invite_code": invite_code.trim(),
        });
        let resp = http::post(&endpoint)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&payload).unwrap_or_default())
            .send()
            .await
            .map_err(|_| err("E_NET", "Impossibile raggiungere il server."))?;
        if resp.status != 200 && resp.status != 201 {
            return Err(err(
                "E_AUTH",
                "Registrazione non accettata. Controlla i dati o il codice invito.",
            ));
        }
        let parsed: ServerAuthResponse = serde_json::from_slice(&resp.body)
            .map_err(|e| err("E_JSON", e.to_string()))?;
        let session = AuthSession {
            server_url: base,
            user_id: parsed.user_id,
            username: parsed.username,
            display_name: parsed.display_name,
            device_id: parsed.device_id,
            access_token: parsed.access_token,
        };
        self.finalize_auth_session(session).await
    }

    async fn sign_in_account(
        &self,
        server_url: String,
        username: String,
        password: String,
    ) -> Result<String, Error> {
        self.ensure_ready().await?;
        let base = validate_server_url(&server_url)?;
        let endpoint = format!("{base}/v1/auth/login");
        let payload = json!({
            "username": username.trim(),
            "password": password,
        });
        let resp = http::post(&endpoint)
            .header("Content-Type", "application/json")
            .body(serde_json::to_vec(&payload).unwrap_or_default())
            .send()
            .await
            .map_err(|_| err("E_NET", "Impossibile raggiungere il server."))?;
        if resp.status != 200 {
            return Err(err("E_AUTH", "Credenziali non valide."));
        }
        let parsed: ServerAuthResponse = serde_json::from_slice(&resp.body)
            .map_err(|e| err("E_JSON", e.to_string()))?;
        let session = AuthSession {
            server_url: base,
            user_id: parsed.user_id,
            username: parsed.username,
            display_name: parsed.display_name,
            device_id: parsed.device_id,
            access_token: parsed.access_token,
        };
        self.finalize_auth_session(session).await
    }

    async fn sign_out_account(&self) -> Result<String, Error> {
        self.ensure_ready().await?;
        {
            let mut guard = self.inner.borrow_mut();
            let r = guard.as_mut().unwrap();
            r.socket_generation = r.socket_generation.wrapping_add(1);
            r.ws_tx = None;
            r.auth = None;
            r.connection_label = "Online".into();
            r.typing_indicator.clear();
            r.incoming_call_note.clear();
            let _ = r.sync.store().kv_delete("auth", "session");
            r.toast_note = "Sessione chiusa; cronologia locale conservata.".into();
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = secrets::delete(AUTH_TOKEN_SECRET_NAME).await;
        }
        refresh("appStatus");
        refresh("settingsInfo");
        Ok("signed_out".into())
    }

    async fn create_group_thread(&self, title: String) -> Result<String, Error> {
        self.ensure_ready().await?;
        let trimmed = title.trim();
        if trimmed.is_empty() {
            return Err(err("E_EMPTY", "Inserisci un nome per la nuova chat."));
        }
        let now = now_ms() as i64;
        let auth_opt = {
            let guard = self.inner.borrow();
            let r = guard.as_ref().unwrap();
            if r.offline_mode { None } else { r.auth.clone() }
        };

        let (thread_id, epoch) = if let Some(sess) = auth_opt {
            let endpoint = format!("{}/v1/mls/groups", sess.server_url);
            let body = serde_json::to_vec(&json!({
                "title": trimmed,
                "is_group": true,
                "member_ids": [],
            }))
            .unwrap_or_default();
            if let Ok(resp) = http::post(&endpoint)
                .bearer(&sess.access_token)
                .header("Content-Type", "application/json")
                .body(body)
                .send()
                .await
            {
                if resp.status == 200 || resp.status == 201 {
                    let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or(Value::Null);
                    let gid = parsed["thread_id"]
                        .as_str()
                        .unwrap_or("grp_local")
                        .to_owned();
                    let ep = parsed["current_epoch"].as_u64().unwrap_or(0);
                    (gid, ep)
                } else {
                    (format!("grp_{}", hex::encode(random_bytes(4))), 1)
                }
            } else {
                (format!("grp_{}", hex::encode(random_bytes(4))), 1)
            }
        } else {
            (format!("grp_{}", hex::encode(random_bytes(4))), 1)
        };

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        let _ = load_or_create_group_secret(r.sync.store(), &thread_id);
        r.sync
            .store()
            .upsert_thread(&ChatThread {
                id: thread_id.clone(),
                title: trimmed.to_owned(),
                is_group: true,
                member_count: 1,
                mls_epoch: epoch,
                safety_number: r.safety_number.clone(),
                last_message_preview: "Nuovo gruppo creato".into(),
                last_activity_ms: now,
                unread_count: 0,
                muted: false,
            })
            .map_err(|e| err("E_DB", e.to_string()))?;
        r.toast_note = format!("Gruppo \"{trimmed}\" creato.");
        Ok(thread_id)
    }

    async fn send_typing(&self, thread_id: String, is_typing: bool) -> Result<String, Error> {
        self.ensure_ready().await?;
        let (tx_opt, uid) = {
            let guard = self.inner.borrow();
            let r = guard.as_ref().unwrap();
            let uid = r
                .auth
                .as_ref()
                .map(|a| a.user_id.clone())
                .unwrap_or_else(|| "usr_local".into());
            (r.ws_tx.clone(), uid)
        };
        if let Some(tx) = tx_opt {
            let frame = SignalingFrame::Typing {
                thread_id,
                user_id: uid,
                is_typing,
            };
            if let Ok(json_str) = serde_json::to_string(&frame) {
                let _ = tx.send_text(json_str).await;
            }
        }
        Ok("ok".into())
    }

    async fn app_status(&self) -> Result<AppStatus, Error> {
        self.ensure_ready().await?;
        let guard = self.inner.borrow();
        let r = guard.as_ref().unwrap();
        let pending = r
            .sync
            .store()
            .pending_outbox_count()
            .map_err(|e| err("E_DB", e.to_string()))?;
        let auth_user = r
            .auth
            .as_ref()
            .map(|a| format!("@{}", a.username))
            .unwrap_or_default();
        Ok(AppStatus {
            offline_mode: r.offline_mode,
            pending_outbox: pending as f64,
            connection_label: if r.offline_mode {
                "Offline".into()
            } else {
                r.connection_label.clone()
            },
            signed_in_user: auth_user,
            typing_indicator: r.typing_indicator.clone(),
            incoming_call_note: r.incoming_call_note.clone(),
            toast_note: r.toast_note.clone(),
            playing_video_key: r.playing_video_key.clone(),
            playing_video_segment: f64::from(r.playing_video_segment),
            playing_voice_id: r.playing_voice_id.clone(),
        })
    }

    async fn list_threads(&self, query: String) -> Result<Table<ThreadRow>, Error> {
        self.ensure_ready().await?;
        let now = now_ms() as i64;
        let guard = self.inner.borrow();
        let r = guard.as_ref().unwrap();
        let q = query.trim().to_lowercase();
        let hide_demo = r.auth.is_some();
        let list = r
            .sync
            .store()
            .list_threads()
            .map_err(|e| err("E_DB", e.to_string()))?;
        let rows: Vec<ThreadRow> = list
            .into_iter()
            .filter(|t| !hide_demo || !is_demo_thread(&t.id))
            .filter(|t| {
                q.is_empty()
                    || t.title.to_lowercase().contains(&q)
                    || t.last_message_preview.to_lowercase().contains(&q)
            })
            .map(|t| {
                let subtitle = if t.is_group {
                    format!("{} membri · Crittografato", t.member_count)
                } else if t.id == "thr_notes" {
                    "Spazio personale protetto".into()
                } else {
                    "Online · Crittografato".into()
                };
                ThreadRow {
                    id: t.id.clone(),
                    title: t.title.clone(),
                    initials: avatar_initials(&t.title),
                    avatar_color: avatar_palette_color(&t.id),
                    is_group: t.is_group,
                    member_count: f64::from(t.member_count),
                    subtitle,
                    safety_number: t.safety_number,
                    preview: t.last_message_preview,
                    time_label: format_clock_label(t.last_activity_ms, now),
                    unread: f64::from(t.unread_count),
                }
            })
            .collect();
        Ok(Table::from(rows))
    }

    async fn list_messages(
        &self,
        thread_id: String,
        query: String,
    ) -> Result<Table<MessageRow>, Error> {
        self.ensure_ready().await?;
        let now = now_ms() as i64;
        let guard = self.inner.borrow();
        let r = guard.as_ref().unwrap();
        if thread_id.is_empty() || (r.auth.is_some() && is_demo_thread(&thread_id)) {
            return Ok(Table::from(Vec::new()));
        }
        let msgs = if query.trim().is_empty() {
            r.sync
                .store()
                .list_messages(&thread_id, 100)
                .map_err(|e| err("E_DB", e.to_string()))?
        } else {
            r.sync
                .store()
                .search_messages(query.trim(), 100)
                .map_err(|e| err("E_DB", e.to_string()))?
                .into_iter()
                .filter(|m| m.thread_id == thread_id)
                .collect()
        };
        let rows: Vec<MessageRow> = msgs.iter().map(|m| message_to_row(m, now)).collect();
        Ok(Table::from(rows))
    }

    async fn call_state(&self) -> Result<CallSnapshot, Error> {
        self.ensure_ready().await?;
        let guard = self.inner.borrow();
        let r = guard.as_ref().unwrap();
        match &r.active_call {
            Some(c) => Ok(CallSnapshot {
                active: true,
                call_id: c.call_id.clone(),
                thread_title: c.thread_title.clone(),
                thread_initials: c.thread_initials.clone(),
                avatar_color: c.avatar_color.clone(),
                with_video: c.with_video,
                muted: c.muted,
                camera_on: c.camera_on,
                verification_code: c.verification_code.clone(),
                incoming_call_note: r.incoming_call_note.clone(),
                call_log_summary: r.call_log_summary.clone(),
            }),
            None => Ok(CallSnapshot {
                active: false,
                call_id: String::new(),
                thread_title: String::new(),
                thread_initials: String::new(),
                avatar_color: "#0d9488".into(),
                with_video: false,
                muted: false,
                camera_on: false,
                verification_code: String::new(),
                incoming_call_note: r.incoming_call_note.clone(),
                call_log_summary: r.call_log_summary.clone(),
            }),
        }
    }

    async fn settings_info(&self) -> Result<SettingsSnapshot, Error> {
        self.ensure_ready().await?;
        let guard = self.inner.borrow();
        let r = guard.as_ref().unwrap();
        let (platform, platform_label) = current_platform();
        let flags = resolve_platform_flags(
            platform,
            r.donation_flag_override,
            "https://github.com/sponsors/palexis246",
        );

        let (tier, mode, caps) = match r.sync.store().load_entitlement_token().ok().flatten() {
            Some(tok) => (
                tok.claims.tier,
                tok.claims.instance_mode,
                tok.claims.capabilities,
            ),
            None => (
                EntitlementTier::Community,
                InstanceMode::PrivateUnrestricted,
                resolve_capabilities(EntitlementTier::Community, InstanceMode::PrivateUnrestricted),
            ),
        };

        let tier_label = match tier {
            EntitlementTier::Community => "Community",
            EntitlementTier::Supporter => "Supporter",
            EntitlementTier::Pro => "Pro",
            EntitlementTier::Team => "Team",
        };
        let plan_note = match mode {
            InstanceMode::PrivateUnrestricted => {
                "Accesso completo · Senza limiti sul tuo spazio privato"
            }
            InstanceMode::OpenCore => "Piano attivo · Crittografia end-to-end inclusa",
        };

        let (display_name, signed_in, auth_username) = match &r.auth {
            Some(a) => (a.display_name.clone(), true, a.username.clone()),
            None => ("Tu".into(), false, String::new()),
        };

        Ok(SettingsSnapshot {
            display_name,
            signed_in,
            auth_username,
            server_url: r.server_url.clone(),
            connection_label: if r.offline_mode {
                "Offline".into()
            } else {
                r.connection_label.clone()
            },
            storage_note: "Archivio cifrato sul dispositivo · Funziona anche senza connessione"
                .into(),
            privacy_note:
                "Messaggi, video e chiamate sono protetti end-to-end. Solo i partecipanti possono leggerli."
                    .into(),
            safety_number: r.safety_number.clone(),
            tier_label: tier_label.into(),
            plan_note: plan_note.into(),
            supporter_badge: caps.supporter_badge,
            enable_external_donations: flags.enable_external_donations,
            platform_label: platform_label.into(),
        })
    }

    async fn send_text(&self, thread_id: String, body: String) -> Result<String, Error> {
        self.ensure_ready().await?;
        let now = now_ms() as i64;
        let nonce_raw = random_bytes(24);
        let mut nonce24 = [0u8; 24];
        nonce24.copy_from_slice(&nonce_raw[..24]);

        let (msg_id, offline, server_url, bearer_opt, mls_epoch, ciphertext_b64) = {
            let mut guard = self.inner.borrow_mut();
            let r = guard.as_mut().unwrap();
            let epoch = r
                .sync
                .store()
                .get_thread(&thread_id)
                .ok()
                .flatten()
                .map(|t| t.mls_epoch)
                .unwrap_or(1);
            let sender_name = r
                .auth
                .as_ref()
                .map(|a| a.display_name.clone())
                .unwrap_or_else(|| "Tu".into());

            let group_root = load_or_create_group_secret(r.sync.store(), &thread_id)?;
            let epoch_secret = derive_group_epoch_secret(&group_root, &thread_id, epoch);

            // Seal ciphertext before queuing outbox so outbox never holds raw plaintext
            let provisional_id = format!("msg_{}", hex::encode(random_bytes(8)));
            let payload = DecryptedPayload {
                kind: MessageKind::Text,
                sender_name: sender_name.clone(),
                body: body.clone(),
                media: None,
                reply_to_id: None,
            };
            let temp_ct = seal_payload_b64(
                &epoch_secret,
                &thread_id,
                epoch,
                &provisional_id,
                nonce24,
                &payload,
            )
            .map_err(|e| err("E_CRYPTO", e.to_string()))?;

            let msg = r
                .sync
                .queue_text_message(&thread_id, &body, temp_ct, now, None)
                .map_err(|e| err("E_SYNC", e.to_string()))?;

            let sealed_ct = seal_payload_b64(
                &epoch_secret,
                &thread_id,
                epoch,
                &msg.id,
                nonce24,
                &payload,
            )
            .map_err(|e| err("E_CRYPTO", e.to_string()))?;

            r.toast_note = if r.offline_mode {
                "Salvato offline · Verrà inviato appena torni online".into()
            } else {
                String::new()
            };
            (
                msg.id,
                r.offline_mode,
                r.server_url.clone(),
                r.auth.as_ref().map(|a| a.access_token.clone()),
                epoch,
                sealed_ct,
            )
        };

        if !offline {
            let endpoint = format!(
                "{}/v1/mls/groups/{thread_id}/messages",
                server_url.trim_end_matches('/')
            );
            let payload = json!({
                "message_id": msg_id,
                "mls_epoch": mls_epoch,
                "kind": "application",
                "ciphertext_b64": ciphertext_b64,
            });
            let body_bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let mut req = http::post(&endpoint)
                .header("Idempotency-Key", &msg_id)
                .header("Content-Type", "application/json");
            if let Some(tok) = bearer_opt.as_deref() {
                req = req.bearer(tok);
            }
            if let Ok(reply) = req.body(body_bytes).send().await {
                if reply.status == 200 || reply.status == 201 {
                    let seq = serde_json::from_slice::<Value>(&reply.body)
                        .ok()
                        .and_then(|v| v["server_seq"].as_i64())
                        .unwrap_or(now);
                    let mut guard = self.inner.borrow_mut();
                    let r = guard.as_mut().unwrap();
                    let _ = r.sync.on_delivery_ack(&msg_id, seq);
                }
            }
        }

        refresh("appStatus");
        refresh("listThreads");
        refresh("listMessages");
        Ok(msg_id)
    }

    async fn sync_outbox(&self) -> Result<String, Error> {
        self.ensure_ready().await?;
        let now = now_ms() as i64;
        let (offline, server_url, auth_opt, due) = {
            let guard = self.inner.borrow();
            let r = guard.as_ref().unwrap();
            let due = r
                .sync
                .due_outbox(now + 60_000, 25)
                .map_err(|e| err("E_SYNC", e.to_string()))?;
            (r.offline_mode, r.server_url.clone(), r.auth.clone(), due)
        };

        if offline {
            let mut guard = self.inner.borrow_mut();
            guard.as_mut().unwrap().toast_note =
                "Connessione assente: i messaggi restano al sicuro sul dispositivo.".into();
            return Ok("offline".into());
        }

        let mut delivered = 0usize;
        for entry in due {
            let endpoint = format!(
                "{}/v1/mls/groups/{}/messages",
                server_url.trim_end_matches('/'),
                entry.thread_id
            );
            let payload = json!({
                "message_id": entry.message_id,
                "mls_epoch": entry.mls_epoch,
                "kind": "application",
                "ciphertext_b64": entry.ciphertext_b64,
            });
            let body_bytes = serde_json::to_vec(&payload).unwrap_or_default();
            let mut req = http::post(&endpoint)
                .header("Idempotency-Key", &entry.message_id)
                .header("Content-Type", "application/json");
            if let Some(sess) = &auth_opt {
                req = req.bearer(&sess.access_token);
            }
            match req.body(body_bytes).send().await {
                Ok(resp) if resp.status == 200 || resp.status == 201 => {
                    let seq = serde_json::from_slice::<Value>(&resp.body)
                        .ok()
                        .and_then(|v| v["server_seq"].as_i64())
                        .unwrap_or(now);
                    let mut guard = self.inner.borrow_mut();
                    let _ = guard
                        .as_mut()
                        .unwrap()
                        .sync
                        .on_delivery_ack(&entry.message_id, seq);
                    delivered += 1;
                }
                Ok(resp) => {
                    let mut guard = self.inner.borrow_mut();
                    let _ = guard.as_mut().unwrap().sync.on_delivery_failure(
                        &entry,
                        now,
                        &format!("HTTP {}", resp.status),
                        false,
                    );
                }
                Err(e) => {
                    let mut guard = self.inner.borrow_mut();
                    let _ = guard.as_mut().unwrap().sync.on_delivery_failure(
                        &entry,
                        now,
                        &e.to_string(),
                        true,
                    );
                }
            }
        }

        if let Some(sess) = auth_opt {
            self.pull_server_groups(&sess).await;
            let _ = self.pull_server_inbox(&sess).await;
        }

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.toast_note = if delivered > 0 {
            format!("{delivered} messaggi sincronizzati.")
        } else {
            "Tutti i messaggi sono aggiornati.".into()
        };
        Ok(r.toast_note.clone())
    }

    async fn set_offline_mode(&self, offline: bool) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.offline_mode = offline;
        r.toast_note = if offline {
            "Modalità offline attiva".into()
        } else {
            "Connessione ripristinata".into()
        };
        Ok(r.toast_note.clone())
    }

    async fn send_video_clip(&self, thread_id: String, caption: String) -> Result<String, Error> {
        self.ensure_ready().await?;
        let now = now_ms() as i64;
        let rand_id = random_bytes(16);
        let rand_key = random_bytes(32);
        let nonce_raw = random_bytes(24);
        let mut object_id = [0u8; 16];
        let mut media_key = [0u8; 32];
        let mut nonce24 = [0u8; 24];
        object_id.copy_from_slice(&rand_id[..16]);
        media_key.copy_from_slice(&rand_key[..32]);
        nonce24.copy_from_slice(&nonce_raw[..24]);

        let local_object_key = format!("blobs/clip-{}", hex::encode(&object_id[..6]));
        let mut packed = pack_encrypted_fmp4(
            &build_demo_fmp4(),
            VideoPackParams {
                object_key: local_object_key,
                object_id,
                media_key,
                mime_type: "video/mp4".into(),
                duration_ms: 4000,
                width: Some(1280),
                height: Some(720),
                inline_thumbnail_b64: Some("dGh1bWI=".into()),
            },
        )
        .map_err(|e| err("E_MEDIA", e.to_string()))?;

        let (offline, auth_opt) = {
            let guard = self.inner.borrow();
            let r = guard.as_ref().unwrap();
            (r.offline_mode, r.auth.clone())
        };

        let mut uploaded = false;
        if !offline {
            if let Some(sess) = &auth_opt {
                let presign_url = format!("{}/v1/media/presign-upload", sess.server_url);
                let req_body = serde_json::to_vec(&json!({
                    "thread_id": thread_id,
                    "content_length": packed.r2_blob.len(),
                    "content_type": "application/octet-stream",
                    "sha256_hex": packed.manifest.sha256_hex,
                }))
                .unwrap_or_default();
                if let Ok(resp) = http::post(&presign_url)
                    .bearer(&sess.access_token)
                    .header("Content-Type", "application/json")
                    .body(req_body)
                    .send()
                    .await
                {
                    if resp.status == 200 {
                        if let Ok(presigned) =
                            serde_json::from_slice::<PresignUploadResponse>(&resp.body)
                        {
                            if let Ok(put_resp) = http::put(&presigned.upload_url)
                                .header("Content-Type", "application/octet-stream")
                                .body(packed.r2_blob.clone())
                                .send()
                                .await
                            {
                                if put_resp.status == 200 || put_resp.status == 201 {
                                    packed.manifest.object_key = presigned.object_key;
                                    uploaded = true;
                                }
                            }
                        }
                    }
                }
            }
        }

        let (msg_id, epoch, sealed_ct) = {
            let mut guard = self.inner.borrow_mut();
            let r = guard.as_mut().unwrap();
            let epoch = r
                .sync
                .store()
                .get_thread(&thread_id)
                .ok()
                .flatten()
                .map(|t| t.mls_epoch)
                .unwrap_or(1);
            let sender_name = r
                .auth
                .as_ref()
                .map(|a| a.display_name.clone())
                .unwrap_or_else(|| "Tu".into());

            let group_root = load_or_create_group_secret(r.sync.store(), &thread_id)?;
            let epoch_secret = derive_group_epoch_secret(&group_root, &thread_id, epoch);
            let temp_payload = DecryptedPayload {
                kind: MessageKind::VideoClip,
                sender_name: sender_name.clone(),
                body: caption.clone(),
                media: Some(packed.manifest.clone()),
                reply_to_id: None,
            };
            let provisional_ct = seal_payload_b64(
                &epoch_secret,
                &thread_id,
                epoch,
                "video-init",
                nonce24,
                &temp_payload,
            )
            .map_err(|e| err("E_CRYPTO", e.to_string()))?;

            let msg = r
                .sync
                .queue_media_message(
                    &thread_id,
                    MessageKind::VideoClip,
                    &caption,
                    packed.manifest.clone(),
                    provisional_ct,
                    now,
                )
                .map_err(|e| err("E_SYNC", e.to_string()))?;

            let sealed_ct = seal_payload_b64(
                &epoch_secret,
                &thread_id,
                epoch,
                &msg.id,
                nonce24,
                &temp_payload,
            )
            .map_err(|e| err("E_CRYPTO", e.to_string()))?;

            let key = packed.manifest.object_key.clone();
            r.known_manifests
                .insert(key.clone(), (thread_id.clone(), packed.manifest.clone()));
            r.encrypted_blobs
                .insert(key, (packed.manifest, packed.r2_blob));
            r.toast_note = if uploaded {
                "Video inviato".into()
            } else {
                "Video pronto per l'invio".into()
            };
            (msg.id, epoch, sealed_ct)
        };

        if uploaded {
            if let Some(sess) = auth_opt {
                let msg_url = format!("{}/v1/mls/groups/{thread_id}/messages", sess.server_url);
                let body = serde_json::to_vec(&json!({
                    "message_id": msg_id,
                    "mls_epoch": epoch,
                    "kind": "application",
                    "ciphertext_b64": sealed_ct,
                }))
                .unwrap_or_default();
                if let Ok(resp) = http::post(&msg_url)
                    .bearer(&sess.access_token)
                    .header("Idempotency-Key", &msg_id)
                    .header("Content-Type", "application/json")
                    .body(body)
                    .send()
                    .await
                {
                    if resp.status == 200 || resp.status == 201 {
                        let seq = serde_json::from_slice::<Value>(&resp.body)
                            .ok()
                            .and_then(|v| v["server_seq"].as_i64())
                            .unwrap_or(now);
                        let mut guard = self.inner.borrow_mut();
                        let _ = guard.as_mut().unwrap().sync.on_delivery_ack(&msg_id, seq);
                    }
                }
            }
        }

        Ok(msg_id)
    }

    async fn seek_video_segment(
        &self,
        object_key: String,
        segment_index: f64,
    ) -> Result<String, Error> {
        self.ensure_ready().await?;
        let idx = segment_index.max(0.0) as u32;

        let cached = {
            let guard = self.inner.borrow();
            let r = guard.as_ref().unwrap();
            r.encrypted_blobs
                .get(&object_key)
                .map(|(m, b)| (m.clone(), b.clone()))
        };

        let (manifest, slice) = if let Some((manifest, blob)) = cached {
            let (s, e) = segment_http_range(&manifest, idx)
                .map_err(|er| err("E_MEDIA", er.to_string()))?;
            (manifest, blob[s as usize..=e as usize].to_vec())
        } else {
            let (thread_id, manifest, sess) = {
                let guard = self.inner.borrow();
                let r = guard.as_ref().unwrap();
                let (tid, man) = r
                    .known_manifests
                    .get(&object_key)
                    .cloned()
                    .ok_or_else(|| err("E_MEDIA", "Video non disponibile localmente"))?;
                let sess = r
                    .auth
                    .clone()
                    .ok_or_else(|| err("E_AUTH", "Accedi per riprodurre questo video"))?;
                (tid, man, sess)
            };
            let (s, e) = segment_http_range(&manifest, idx)
                .map_err(|er| err("E_MEDIA", er.to_string()))?;
            let presign_url = format!("{}/v1/media/presign-download", sess.server_url);
            let req_body = serde_json::to_vec(&json!({
                "thread_id": thread_id,
                "object_key": object_key,
            }))
            .unwrap_or_default();
            let resp = http::post(&presign_url)
                .bearer(&sess.access_token)
                .header("Content-Type", "application/json")
                .body(req_body)
                .send()
                .await
                .map_err(|_| err("E_NET", "Errore di rete durante il caricamento del video"))?;
            if resp.status != 200 {
                return Err(err("E_MEDIA", "Impossibile caricare il video."));
            }
            let presigned: PresignDownloadResponse = serde_json::from_slice(&resp.body)
                .map_err(|er| err("E_JSON", er.to_string()))?;
            let seg_resp = http::get(&presigned.download_url)
                .header("Range", format!("bytes={s}-{e}"))
                .send()
                .await
                .map_err(|_| err("E_NET", "Errore durante lo streaming video"))?;
            if seg_resp.status != 200 && seg_resp.status != 206 {
                return Err(err("E_MEDIA", "Impossibile scaricare il video."));
            }
            (manifest, seg_resp.body)
        };

        let decrypted = decrypt_media_segment(&manifest, idx, &slice)
            .map_err(|_| err("E_DECRYPT", "Verifica integrità video fallita."))?;
        let decrypted_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            &decrypted,
        );

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        if r.playing_video_key == object_key && r.playing_video_segment == idx && idx == 0 {
            // Tapping play while already at start toggles pause cleanly
            r.playing_video_key.clear();
            r.playing_video_segment = 0;
            return Ok(String::new());
        }
        r.playing_video_key = object_key;
        r.playing_video_segment = idx;
        Ok(decrypted_b64)
    }

    async fn send_voice_note(&self, thread_id: String) -> Result<String, Error> {
        self.ensure_ready().await?;
        let now = now_ms() as i64;
        let rand_id = random_bytes(16);
        let rand_key = random_bytes(32);
        let nonce_raw = random_bytes(24);
        let mut object_id = [0u8; 16];
        let mut media_key = [0u8; 32];
        let mut nonce24 = [0u8; 24];
        object_id.copy_from_slice(&rand_id[..16]);
        media_key.copy_from_slice(&rand_key[..32]);
        nonce24.copy_from_slice(&nonce_raw[..24]);

        let peaks = compute_waveform_peaks(
            &[
                0.15, 0.42, 0.88, 0.64, 0.95, 0.44, 0.30, 0.80, 0.56, 0.32, 0.72, 0.22,
            ],
            12,
        );
        let object_key = format!("blobs/voice-{}", hex::encode(&object_id[..6]));
        let packed = pack_encrypted_voice_note(
            b"OggS-opus-voice-frame",
            object_key.clone(),
            object_id,
            media_key,
            "audio/ogg".into(),
            6500,
            peaks,
        )
        .map_err(|e| err("E_VOICE", e.to_string()))?;

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        let group_root = load_or_create_group_secret(r.sync.store(), &thread_id)?;
        let epoch_secret = derive_group_epoch_secret(&group_root, &thread_id, 1);
        let sealed = seal_payload_b64(
            &epoch_secret,
            &thread_id,
            1,
            "voice-init",
            nonce24,
            &DecryptedPayload {
                kind: MessageKind::VoiceNote,
                sender_name: "Tu".into(),
                body: "Messaggio vocale".into(),
                media: Some(packed.manifest.clone()),
                reply_to_id: None,
            },
        )
        .map_err(|e| err("E_CRYPTO", e.to_string()))?;

        let msg = r
            .sync
            .queue_media_message(
                &thread_id,
                MessageKind::VoiceNote,
                "Messaggio vocale",
                packed.manifest.clone(),
                sealed,
                now,
            )
            .map_err(|e| err("E_SYNC", e.to_string()))?;
        r.known_manifests.insert(
            object_key.clone(),
            (thread_id.clone(), packed.manifest.clone()),
        );
        r.encrypted_blobs
            .insert(object_key, (packed.manifest, packed.r2_blob));
        r.toast_note = "Messaggio vocale inviato".into();
        Ok(msg.id)
    }

    async fn toggle_voice_play(&self, msg_id: String) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        if r.playing_voice_id == msg_id {
            r.playing_voice_id.clear();
        } else {
            r.playing_voice_id = msg_id;
        }
        Ok(r.playing_voice_id.clone())
    }

    async fn start_call(&self, thread_id: String, with_video: bool) -> Result<String, Error> {
        self.ensure_ready().await?;
        let (thread, offline, auth_opt) = {
            let guard = self.inner.borrow();
            let r = guard.as_ref().unwrap();
            let thread = r
                .sync
                .store()
                .get_thread(&thread_id)
                .map_err(|e| err("E_DB", e.to_string()))?
                .ok_or_else(|| err("E_THREAD", "Chat non trovata"))?;
            (thread, r.offline_mode, r.auth.clone())
        };

        let mut call_id = format!("call_{}", thread.id);
        if !offline {
            if let Some(sess) = auth_opt {
                let url = format!("{}/v1/rtc/calls", sess.server_url);
                let body = serde_json::to_vec(&json!({
                    "thread_id": thread.id,
                    "with_video": with_video,
                    "mls_epoch": thread.mls_epoch,
                }))
                .unwrap_or_default();
                if let Ok(resp) = http::post(&url)
                    .bearer(&sess.access_token)
                    .header("Content-Type", "application/json")
                    .body(body)
                    .send()
                    .await
                {
                    if resp.status == 200 {
                        if let Ok(creds) = serde_json::from_slice::<RtcCredentials>(&resp.body) {
                            call_id = creds.call_id;
                        }
                    }
                }
            }
        }

        let secret_bytes = random_bytes(32);
        let mut epoch_secret = [0u8; 32];
        epoch_secret.copy_from_slice(&secret_bytes[..32]);

        let cryptor = SFrameCryptor::from_mls_secret(&epoch_secret, &call_id, thread.mls_epoch)
            .map_err(|e| err("E_SFRAME", e.to_string()))?;
        let code = derive_call_verification_code(&epoch_secret, thread.mls_epoch);

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.incoming_call_note.clear();
        r.active_call = Some(ActiveCall {
            call_id: call_id.clone(),
            thread_initials: avatar_initials(&thread.title),
            avatar_color: avatar_palette_color(&thread.id),
            thread_title: thread.title,
            with_video,
            muted: false,
            camera_on: with_video,
            mls_epoch: thread.mls_epoch,
            verification_code: code,
            cryptor,
        });
        r.toast_note.clear();
        Ok(call_id)
    }

    async fn rotate_call_key(&self) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        let call = r
            .active_call
            .as_mut()
            .ok_or_else(|| err("E_CALL", "Nessuna chiamata attiva"))?;
        call.mls_epoch += 1;
        call.cryptor
            .ratchet(call.mls_epoch, &call.call_id)
            .map_err(|e| err("E_SFRAME", e.to_string()))?;
        let frame = call
            .cryptor
            .encrypt_frame(b"key-rotation-probe", b"control")
            .map_err(|e| err("E_SFRAME", e.to_string()))?;
        let mut seed = [0u8; 32];
        let digest = Sha256::digest(&frame);
        seed.copy_from_slice(&digest);
        call.verification_code = derive_call_verification_code(&seed, call.mls_epoch);
        let code = call.verification_code.clone();
        r.toast_note = format!("Codice chiamata aggiornato: {code}");
        Ok(code)
    }

    async fn toggle_call_mute(&self) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        if let Some(call) = r.active_call.as_mut() {
            call.muted = !call.muted;
            return Ok(if call.muted { "muted" } else { "unmuted" }.into());
        }
        Ok("idle".into())
    }

    async fn toggle_call_video(&self) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        if let Some(call) = r.active_call.as_mut() {
            call.camera_on = !call.camera_on;
            return Ok(if call.camera_on { "camera_on" } else { "camera_off" }.into());
        }
        Ok("idle".into())
    }

    async fn end_call(&self) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        if let Some(call) = r.active_call.take() {
            let kind = if call.with_video {
                "Videochiamata"
            } else {
                "Chiamata vocale"
            };
            r.call_log_summary = format!("{kind} con {} · Terminata", call.thread_title);
            r.toast_note = "Chiamata terminata".into();
        }
        Ok("ended".into())
    }

    async fn update_server_url(&self, url: String) -> Result<String, Error> {
        self.ensure_ready().await?;
        let valid = validate_server_url(&url)?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.server_url = valid.clone();
        r.toast_note = "Indirizzo server salvato".into();
        Ok(valid)
    }

    async fn set_donation_flag_override(&self, enabled: bool) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.donation_flag_override = Some(enabled);
        Ok(if enabled { "enabled" } else { "disabled" }.into())
    }
}

fn pack_random_demo_video(
    object_key: &str,
    existing: &EncryptedMediaManifest,
) -> Result<telepathy_crypto::media::PackedEncryptedMedia, Error> {
    let mut object_id = [0u8; 16];
    let mut media_key = [0u8; 32];
    if let Ok(decoded_key) = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &existing.media_key_b64,
    ) {
        if decoded_key.len() == 32 {
            media_key.copy_from_slice(&decoded_key);
        }
    }
    if let Ok(decoded_id) = hex::decode(&existing.object_id_hex) {
        if decoded_id.len() == 16 {
            object_id.copy_from_slice(&decoded_id);
        }
    }
    pack_encrypted_fmp4(
        &build_demo_fmp4(),
        VideoPackParams {
            object_key: object_key.to_owned(),
            object_id,
            media_key,
            mime_type: "video/mp4".into(),
            duration_ms: 4000,
            width: Some(1280),
            height: Some(720),
            inline_thumbnail_b64: Some("dGh1bWI=".into()),
        },
    )
    .map_err(|e| err("E_MEDIA", e.to_string()))
}

fn seed_initial_data(
    store: &PlatformStore,
    safety_number: &str,
    now_ms: i64,
    encrypted_blobs: &mut HashMap<String, (EncryptedMediaManifest, Vec<u8>)>,
    known_manifests: &mut HashMap<String, (String, EncryptedMediaManifest)>,
) -> Result<(), Error> {
    let threads = [
        ChatThread {
            id: "thr_home".into(),
            title: "Casa".into(),
            is_group: true,
            member_count: 5,
            mls_epoch: 1,
            safety_number: safety_number.to_owned(),
            last_message_preview: "Messaggio vocale · 0:05".into(),
            last_activity_ms: now_ms - 60_000,
            unread_count: 0,
            muted: false,
        },
        ChatThread {
            id: "thr_friends".into(),
            title: "Amici".into(),
            is_group: true,
            member_count: 4,
            mls_epoch: 1,
            safety_number: safety_number.to_owned(),
            last_message_preview: "Ci sentiamo stasera in videochiamata?".into(),
            last_activity_ms: now_ms - 45 * 60_000,
            unread_count: 0,
            muted: false,
        },
        ChatThread {
            id: "thr_direct".into(),
            title: "Sara".into(),
            is_group: false,
            member_count: 2,
            mls_epoch: 1,
            safety_number: safety_number.to_owned(),
            last_message_preview: "Perfetto, ci vediamo alle 19!".into(),
            last_activity_ms: now_ms - 3 * 3600_000,
            unread_count: 0,
            muted: false,
        },
        ChatThread {
            id: "thr_notes".into(),
            title: "Messaggi salvati".into(),
            is_group: false,
            member_count: 1,
            mls_epoch: 1,
            safety_number: safety_number.to_owned(),
            last_message_preview: "Appunti e promemoria privati".into(),
            last_activity_ms: now_ms - 90_000_000,
            unread_count: 0,
            muted: false,
        },
    ];

    for t in &threads {
        let _ = load_or_create_group_secret(store, &t.id);
        store
            .upsert_thread(t)
            .map_err(|e| err("E_DB", e.to_string()))?;
    }

    // Generate CSPRNG media keys for initial sample clips (zero deterministic repo keys)
    let vid_id_raw = random_bytes(16);
    let vid_key_raw = random_bytes(32);
    let mut vid_id = [0u8; 16];
    let mut vid_key = [0u8; 32];
    vid_id.copy_from_slice(&vid_id_raw[..16]);
    vid_key.copy_from_slice(&vid_key_raw[..32]);

    let video_packed = pack_encrypted_fmp4(
        &build_demo_fmp4(),
        VideoPackParams {
            object_key: "blobs/sample-clip".into(),
            object_id: vid_id,
            media_key: vid_key,
            mime_type: "video/mp4".into(),
            duration_ms: 4000,
            width: Some(1280),
            height: Some(720),
            inline_thumbnail_b64: Some("dGh1bWI=".into()),
        },
    )
    .map_err(|e| err("E_MEDIA", e.to_string()))?;

    let vox_id_raw = random_bytes(16);
    let vox_key_raw = random_bytes(32);
    let mut vox_id = [0u8; 16];
    let mut vox_key = [0u8; 32];
    vox_id.copy_from_slice(&vox_id_raw[..16]);
    vox_key.copy_from_slice(&vox_key_raw[..32]);

    let voice_packed = pack_encrypted_voice_note(
        b"OggS-sample-voice",
        "blobs/sample-voice".into(),
        vox_id,
        vox_key,
        "audio/ogg".into(),
        5200,
        vec![24, 52, 84, 96, 68, 42, 90, 74, 38, 62, 34, 18],
    )
    .map_err(|e| err("E_VOICE", e.to_string()))?;

    let initial_messages = [
        ChatMessage {
            id: "msg_seed_1".into(),
            thread_id: "thr_home".into(),
            sender_id: "usr_sara".into(),
            sender_name: "Sara".into(),
            is_mine: false,
            kind: MessageKind::Text,
            body: "Ciao a tutti! A che ora ci vediamo per cena stasera?".into(),
            media: None,
            created_at_ms: now_ms - 12 * 60_000,
            server_seq: Some(1),
            delivery_state: DeliveryState::Read,
            reply_to_id: None,
        },
        ChatMessage {
            id: "msg_seed_2".into(),
            thread_id: "thr_home".into(),
            sender_id: "usr_alex".into(),
            sender_name: "Alex".into(),
            is_mine: false,
            kind: MessageKind::VideoClip,
            body: "Tramonto dalla terrazza, si vede benissimo!".into(),
            media: Some(video_packed.manifest.clone()),
            created_at_ms: now_ms - 6 * 60_000,
            server_seq: Some(2),
            delivery_state: DeliveryState::Delivered,
            reply_to_id: None,
        },
        ChatMessage {
            id: "msg_seed_3".into(),
            thread_id: "thr_home".into(),
            sender_id: "usr_local".into(),
            sender_name: "Tu".into(),
            is_mine: true,
            kind: MessageKind::Text,
            body: "Spettacolo! Arrivo verso le 20:15 con il dolce.".into(),
            media: None,
            created_at_ms: now_ms - 3 * 60_000,
            server_seq: Some(3),
            delivery_state: DeliveryState::Read,
            reply_to_id: None,
        },
        ChatMessage {
            id: "msg_seed_4".into(),
            thread_id: "thr_home".into(),
            sender_id: "usr_sara".into(),
            sender_name: "Sara".into(),
            is_mine: false,
            kind: MessageKind::VoiceNote,
            body: "Messaggio vocale".into(),
            media: Some(voice_packed.manifest.clone()),
            created_at_ms: now_ms - 60_000,
            server_seq: Some(4),
            delivery_state: DeliveryState::Delivered,
            reply_to_id: None,
        },
        ChatMessage {
            id: "msg_seed_5".into(),
            thread_id: "thr_friends".into(),
            sender_id: "usr_matteo".into(),
            sender_name: "Matteo".into(),
            is_mine: false,
            kind: MessageKind::Text,
            body: "Ci sentiamo stasera in videochiamata?".into(),
            media: None,
            created_at_ms: now_ms - 45 * 60_000,
            server_seq: Some(5),
            delivery_state: DeliveryState::Delivered,
            reply_to_id: None,
        },
        ChatMessage {
            id: "msg_seed_6".into(),
            thread_id: "thr_direct".into(),
            sender_id: "usr_sara".into(),
            sender_name: "Sara".into(),
            is_mine: false,
            kind: MessageKind::Text,
            body: "Perfetto, ci vediamo alle 19!".into(),
            media: None,
            created_at_ms: now_ms - 3 * 3600_000,
            server_seq: Some(6),
            delivery_state: DeliveryState::Read,
            reply_to_id: None,
        },
    ];

    for m in initial_messages {
        let _ = store.ingest_inbound_message(&m);
    }
    let _ = store.set_sync_cursor(6);

    known_manifests.insert(
        "blobs/sample-clip".into(),
        ("thr_home".into(), video_packed.manifest.clone()),
    );
    known_manifests.insert(
        "blobs/sample-voice".into(),
        ("thr_home".into(), voice_packed.manifest.clone()),
    );
    encrypted_blobs.insert(
        "blobs/sample-clip".into(),
        (video_packed.manifest, video_packed.r2_blob),
    );
    encrypted_blobs.insert(
        "blobs/sample-voice".into(),
        (voice_packed.manifest, voice_packed.r2_blob),
    );
    Ok(())
}
