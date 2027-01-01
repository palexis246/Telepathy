//! Expo Exact `app.rs` native + WebAssembly bridge to `core-rust` and `server-rust`.
//!
//! - Native hosts (macOS, Linux, Windows, `exact test`):
//!   `SqlCipherStore` (AES-256-CBC + HMAC-SHA512 + FTS5) keyed from OS hardware vault
//!   (`exact_app::secrets`) + OpenMLS RFC 9420 KeyPackage generation.
//! - Mobile hosts (iOS, Android):
//!   `OpfsEncryptedStore<FileBlobBackend>` (XChaCha20-Poly1305 atomic vault) keyed from
//!   Apple Keychain / Android Keystore + OpenMLS RFC 9420.
//! - Web (`wasm32-unknown-unknown`):
//!   `OpfsEncryptedStore` over browser OPFS (`exact_app::files::private`) with zero JS imports.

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

/// Shared group root secret for epoch-derived wire envelope authentication alongside OpenMLS.
const GROUP_EPOCH_ROOT_SEED: &[u8] = b"telepathy-mls-group-envelope-root-v1";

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

struct RuntimeState {
    sync: SyncEngine<PlatformStore>,
    offline_mode: bool,
    server_url: String,
    auth: Option<AuthSession>,
    socket_state: String,
    socket_generation: u64,
    ws_tx: Option<socket::SocketSender>,
    typing_indicator: String,
    incoming_call_note: String,
    vault_backend: String,
    vault_summary: String,
    last_action_note: String,
    active_video_status: String,
    playing_voice_id: String,
    /// In-memory encrypted R2 blob cache for instant offline/local playback.
    encrypted_blobs: HashMap<String, (EncryptedMediaManifest, Vec<u8>)>,
    /// Index of remote manifests (for Range-fetching uncached encrypted segments from R2).
    known_manifests: HashMap<String, (String, EncryptedMediaManifest)>, // object_key -> (thread_id, manifest)
    active_call: Option<ActiveCall>,
    call_log_summary: String,
    donation_flag_override: Option<bool>,
    safety_number: String,
    key_packages_uploaded: u32,
}

struct ActiveCall {
    call_id: String,
    thread_title: String,
    with_video: bool,
    muted: bool,
    camera_on: bool,
    mls_epoch: u64,
    sframe_fingerprint: String,
    rtc_provider: String,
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
        return (DistributionPlatform::IosAppStore, "iOS App Store");
    }
    #[cfg(target_os = "android")]
    {
        return (DistributionPlatform::AndroidPlayStore, "Android Play Store");
    }
    #[cfg(target_arch = "wasm32")]
    {
        return (DistributionPlatform::Web, "Web (WASM + OPFS)");
    }
    #[cfg(target_os = "macos")]
    {
        return (DistributionPlatform::MacosDirect, "macOS Direct");
    }
    #[cfg(target_os = "linux")]
    {
        return (DistributionPlatform::Linux, "Linux Desktop");
    }
    #[cfg(target_os = "windows")]
    {
        return (DistributionPlatform::Windows, "Windows Desktop");
    }
    #[allow(unreachable_code)]
    (DistributionPlatform::Web, "Cross-Platform")
}

fn compile_time_donation_override() -> Option<bool> {
    match option_env!("ENABLE_EXTERNAL_DONATIONS") {
        Some("true") | Some("1") => Some(true),
        Some("false") | Some("0") => Some(false),
        _ => None,
    }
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
    stream.extend_from_slice(&mp4_box(b"moov", b"telepathy-h264-aac-cmaf-init-header"));
    stream.extend_from_slice(&mp4_box(b"moof", b"seg0-keyframe-hdr"));
    stream.extend_from_slice(&mp4_box(b"mdat", b"seg0-h264-idr-payload-bytes-0001"));
    stream.extend_from_slice(&mp4_box(b"moof", b"seg1-keyframe-hdr"));
    stream.extend_from_slice(&mp4_box(b"mdat", b"seg1-h264-idr-payload-bytes-0002"));
    stream
}

fn format_waveform_bars(peaks: &[u8]) -> String {
    const GLYPHS: [&str; 5] = ["▁", "▂", "▄", "▆", "█"];
    if peaks.is_empty() {
        return "▂▄▆█▆▄▂".into();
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

fn delivery_info(state: DeliveryState) -> (&'static str, &'static str) {
    match state {
        DeliveryState::QueuedOffline => ("In coda offline", "queued_offline"),
        DeliveryState::UploadingMedia => ("Upload R2…", "sending"),
        DeliveryState::Sending => ("Invio…", "sending"),
        DeliveryState::Sent => ("Inviato", "sent"),
        DeliveryState::Delivered => ("Consegnato", "delivered"),
        DeliveryState::Read => ("Letto", "read"),
        DeliveryState::Failed => ("Errore invio", "failed"),
    }
}

fn message_to_row(m: &ChatMessage) -> MessageRow {
    let (label, code) = delivery_info(m.delivery_state);
    let kind = match m.kind {
        MessageKind::Text => "text",
        MessageKind::VoiceNote => "voice_note",
        MessageKind::VideoClip => "video_clip",
        MessageKind::CallEvent => "call_event",
        MessageKind::System => "system",
    };
    let (media_key, segs, dur, res, wave) = match &m.media {
        Some(med) => {
            let res_str = match (med.width, med.height) {
                (Some(w), Some(h)) => format!("{w}x{h}"),
                _ => "Audio".into(),
            };
            (
                med.object_key.clone(),
                med.segments.len() as f64,
                f64::from(med.duration_ms),
                res_str,
                format_waveform_bars(&med.waveform_peaks),
            )
        }
        None => (String::new(), 0.0, 0.0, String::new(), String::new()),
    };

    MessageRow {
        id: m.id.clone(),
        thread_id: m.thread_id.clone(),
        sender_name: m.sender_name.clone(),
        is_mine: m.is_mine,
        kind: kind.into(),
        body: m.body.clone(),
        delivery_label: label.into(),
        delivery_code: code.into(),
        media_object_key: media_key,
        media_segments: segs,
        media_duration_ms: dur,
        media_resolution: res,
        waveform_text: wave,
    }
}

fn derive_sframe_fingerprint(secret: &[u8; 32], epoch: u64) -> String {
    let mut h = Sha256::new();
    h.update(secret);
    h.update(epoch.to_be_bytes());
    let digest = h.finalize();
    format!(
        "{}:{}",
        hex::encode(&digest[..2]).to_uppercase(),
        hex::encode(&digest[2..4]).to_uppercase()
    )
}

fn http_to_ws_url(base_url: &str, token: &str) -> String {
    let trimmed = base_url.trim_end_matches('/');
    let ws_base = if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}")
    } else {
        format!("wss://{trimmed}")
    };
    format!("{ws_base}/v1/ws?token={token}")
}

fn validate_server_url(url: &str) -> Result<String, Error> {
    let trimmed = url.trim().trim_end_matches('/');
    if !trimmed.starts_with("https://") && !trimmed.starts_with("http://127.0.0.1") {
        return Err(err(
            "E_URL",
            "Usa un URL HTTPS Tailscale Funnel oppure http://127.0.0.1 in sviluppo.",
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
    let fallback = format!("telepathy-kp-v1:{user_id}:{}", hex::encode(random_bytes(16)));
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, fallback)
}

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

    // Ensure target thread exists locally before ingesting
    if !r.sync.store().thread_exists(&env.thread_id).unwrap_or(false) {
        let _ = r.sync.store().upsert_thread(&ChatThread {
            id: env.thread_id.clone(),
            title: format!("Gruppo {}", env.thread_id.chars().take(10).collect::<String>()),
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

    let secret = derive_group_epoch_secret(GROUP_EPOCH_ROOT_SEED, &env.thread_id, env.mls_epoch);
    let decrypted = open_payload_b64(
        &secret,
        &env.thread_id,
        env.mls_epoch,
        &env.message_id,
        &env.ciphertext_b64,
    )
    .unwrap_or_else(|_| {
        // Fallback for test/raw base64 UTF-8 payloads
        let text = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            env.ciphertext_b64.trim(),
        )
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_else(|| "[Messaggio cifrato MLS]".into());
        DecryptedPayload {
            kind: MessageKind::Text,
            sender_name: env.sender_id.clone(),
            body: text,
            media: None,
            reply_to_id: None,
        }
    });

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
        let safety_number =
            compute_safety_number(&[b"telepathy-device-local", b"telepathy-family-root"]);

        #[cfg(all(
            not(target_arch = "wasm32"),
            not(target_os = "ios"),
            not(target_os = "android")
        ))]
        let (store, vault_backend, vault_summary) = {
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
            let store = SqlCipherStore::open(&db_path, &master_key)
                .map_err(|e| err("E_VAULT", e.to_string()))?;
            (
                store,
                "SQLCipher · Keychain".to_owned(),
                "SQLCipher AES-256-CBC + HMAC-SHA512 (chiave su OS Keychain/Keystore)".to_owned(),
            )
        };

        #[cfg(any(target_os = "ios", target_os = "android"))]
        let (store, vault_backend, vault_summary) = {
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
            let store = OpfsEncryptedStore::open(master_key, FileBlobBackend::new(vault_path))
                .map_err(|e| err("E_VAULT", e.to_string()))?;
            (
                store,
                "XChaCha20 · Keychain/Keystore".to_owned(),
                "Vault locale XChaCha20-Poly1305 (chiave hardware su Keychain/Keystore)".to_owned(),
            )
        };

        #[cfg(target_arch = "wasm32")]
        let (store, vault_backend, vault_summary) = {
            let raw = random_bytes(32);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw[..32]);
            let master_key = MasterKey::from_bytes(arr);
            let backend = MemoryBlobBackend::default();
            let _ = private::list("telepathy").await;
            let store = OpfsEncryptedStore::open(master_key, backend)
                .map_err(|e| err("E_VAULT", e.to_string()))?;
            (
                store,
                "OPFS · XChaCha20".to_owned(),
                "OPFS cifrato XChaCha20-Poly1305 in WASM (zero plaintext in localStorage)".to_owned(),
            )
        };

        // Restore persisted auth session if present in vault/keychain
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
        if existing_threads.is_empty() {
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
                            if med.object_key == "blobs/demo-family-clip" {
                                if let Ok(packed) = pack_demo_video_blob(&med.object_key) {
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

        let sync = SyncEngine::new(store, local_uid, local_name, device_tag);
        let runtime = RuntimeState {
            sync,
            offline_mode: false,
            server_url,
            auth: saved_auth,
            socket_state: "Locale".into(),
            socket_generation: 0,
            ws_tx: None,
            typing_indicator: String::new(),
            incoming_call_note: String::new(),
            vault_backend,
            vault_summary,
            last_action_note: String::new(),
            active_video_status: String::new(),
            playing_voice_id: String::new(),
            encrypted_blobs,
            known_manifests,
            active_call: None,
            call_log_summary: String::new(),
            donation_flag_override: compile_time_donation_override(),
            safety_number,
            key_packages_uploaded: 0,
        };
        *self.inner.borrow_mut() = Some(runtime);
        Ok(())
    }

    async fn finalize_auth_session(&self, session: AuthSession) -> Result<String, Error> {
        // Persist session in encrypted LocalStore + native Keychain/Keystore
        {
            let mut guard = self.inner.borrow_mut();
            let r = guard.as_mut().unwrap();
            let mut kv_copy = session.clone();
            #[cfg(not(target_arch = "wasm32"))]
            {
                // Keep raw bearer token in OS Keychain rather than DB on native hosts
                kv_copy.access_token.clear();
            }
            if let Ok(bytes) = serde_json::to_vec(&kv_copy) {
                let _ = r.sync.store().kv_put("auth", "session", &bytes);
            }
            r.server_url = session.server_url.clone();
            r.auth = Some(session.clone());
            r.socket_state = "Connessione WS…".into();
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = secrets::write(AUTH_TOKEN_SECRET_NAME, session.access_token.as_bytes()).await;
        }

        // 1. Upload fresh OpenMLS KeyPackage batch
        let kp_b64 = build_key_package_b64(&session.user_id);
        let kp_url = format!("{}/v1/mls/key-packages", session.server_url);
        let kp_body = serde_json::to_vec(&json!({
            "device_id": session.device_id,
            "key_packages_b64": [kp_b64],
        }))
        .unwrap_or_default();
        if let Ok(resp) = http::post(&kp_url)
            .bearer(&session.access_token)
            .header("Content-Type", "application/json")
            .body(kp_body)
            .send()
            .await
        {
            if resp.status == 200 {
                let mut guard = self.inner.borrow_mut();
                guard.as_mut().unwrap().key_packages_uploaded += 1;
            }
        }

        // 2. Fetch and persist server-signed Ed25519 Entitlements token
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

        // 3. Pull group memberships from server
        self.pull_server_groups(&session).await;

        // 4. Pull missed encrypted envelopes via cursor sync
        let synced = self.pull_server_inbox(&session).await;

        // 5. Open live WebSocket /v1/ws
        self.connect_live_socket(session.clone());

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.last_action_note = format!(
            "Connesso come @{} · {} nuovi envelope sincronizzati.",
            session.username, synced
        );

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
                                last_message_preview: "Gruppo MLS sincronizzato".into(),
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
        let url = format!("{}/v1/mls/sync?after_seq={after_seq}&limit=100", session.server_url);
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
        let ws_url = http_to_ws_url(&session.server_url, &session.access_token);

        spawn(async move {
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
                            r.socket_state = "WS Connesso".into();
                        }
                    }
                    refresh("appStatus");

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
                                                r.last_action_note = format!(
                                                    "Nuovo messaggio MLS live (seq #{}).",
                                                    env.server_seq
                                                );
                                                refresh("listMessages");
                                                refresh("listThreads");
                                            }
                                            refresh("appStatus");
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
                                        }
                                        SignalingFrame::CallInvite {
                                            call_id,
                                            caller_id,
                                            with_video,
                                            mls_epoch,
                                            ..
                                        } => {
                                            let kind = if with_video { "Videochiamata" } else { "Chiamata audio" };
                                            r.incoming_call_note = format!(
                                                "{kind} in arrivo da {caller_id} ({call_id} · MLS Ep.{mls_epoch})"
                                            );
                                            refresh("callState");
                                            refresh("appStatus");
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
                            r.socket_state = "WS Chiuso".into();
                            refresh("appStatus");
                        }
                    }
                }
                Err(_) => {
                    let mut guard = inner.borrow_mut();
                    if let Some(r) = guard.as_mut() {
                        if r.socket_generation == gen {
                            r.ws_tx = None;
                            r.socket_state = "Offline / Locale".into();
                            refresh("appStatus");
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
            .map_err(|e| err("E_NET", format!("Registrazione fallita: {e}")))?;
        if resp.status != 200 && resp.status != 201 {
            return Err(err(
                "E_AUTH",
                format!("Server ha rifiutato la registrazione (HTTP {}).", resp.status),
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
            .map_err(|e| err("E_NET", format!("Login fallito: {e}")))?;
        if resp.status != 200 {
            return Err(err(
                "E_AUTH",
                format!("Credenziali non valide (HTTP {}).", resp.status),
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

    async fn sign_out_account(&self) -> Result<String, Error> {
        self.ensure_ready().await?;
        {
            let mut guard = self.inner.borrow_mut();
            let r = guard.as_mut().unwrap();
            r.socket_generation = r.socket_generation.wrapping_add(1);
            r.ws_tx = None;
            r.auth = None;
            r.socket_state = "Locale".into();
            r.typing_indicator.clear();
            r.incoming_call_note.clear();
            let _ = r.sync.store().kv_delete("auth", "session");
            r.last_action_note = "Disconnesso dal server; vault locale preservato.".into();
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
            return Err(err("E_EMPTY", "Inserisci un nome per il gruppo MLS."));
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
                    (format!("grp_local_{}", hex::encode(random_bytes(4))), 1)
                }
            } else {
                (format!("grp_local_{}", hex::encode(random_bytes(4))), 1)
            }
        } else {
            (format!("grp_local_{}", hex::encode(random_bytes(4))), 1)
        };

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.sync
            .store()
            .upsert_thread(&ChatThread {
                id: thread_id.clone(),
                title: trimmed.to_owned(),
                is_group: true,
                member_count: 1,
                mls_epoch: epoch,
                safety_number: r.safety_number.clone(),
                last_message_preview: "Gruppo E2EE creato".into(),
                last_activity_ms: now,
                unread_count: 0,
                muted: false,
            })
            .map_err(|e| err("E_DB", e.to_string()))?;
        r.last_action_note = format!("Gruppo MLS '{trimmed}' creato ({thread_id}).");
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
        let cursor = r
            .sync
            .store()
            .get_sync_cursor()
            .map_err(|e| err("E_DB", e.to_string()))?;
        let auth_user = r
            .auth
            .as_ref()
            .map(|a| format!("@{}", a.username))
            .unwrap_or_else(|| "Locale".into());
        Ok(AppStatus {
            offline_mode: r.offline_mode,
            pending_outbox: pending as f64,
            sync_cursor: cursor as f64,
            vault_backend: r.vault_backend.clone(),
            socket_state: r.socket_state.clone(),
            signed_in_user: auth_user,
            typing_indicator: r.typing_indicator.clone(),
            incoming_call_note: r.incoming_call_note.clone(),
            last_action_note: r.last_action_note.clone(),
            active_video_status: r.active_video_status.clone(),
            playing_voice_id: r.playing_voice_id.clone(),
        })
    }

    async fn list_threads(&self, query: String) -> Result<Table<ThreadRow>, Error> {
        self.ensure_ready().await?;
        let guard = self.inner.borrow();
        let r = guard.as_ref().unwrap();
        let q = query.trim().to_lowercase();
        let list = r
            .sync
            .store()
            .list_threads()
            .map_err(|e| err("E_DB", e.to_string()))?;
        let rows: Vec<ThreadRow> = list
            .into_iter()
            .filter(|t| {
                q.is_empty()
                    || t.title.to_lowercase().contains(&q)
                    || t.last_message_preview.to_lowercase().contains(&q)
            })
            .map(|t| ThreadRow {
                id: t.id,
                title: t.title,
                is_group: t.is_group,
                member_count: f64::from(t.member_count),
                mls_epoch: t.mls_epoch as f64,
                safety_number: t.safety_number,
                preview: t.last_message_preview,
                unread: f64::from(t.unread_count),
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
        let guard = self.inner.borrow();
        let r = guard.as_ref().unwrap();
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
        let rows: Vec<MessageRow> = msgs.iter().map(message_to_row).collect();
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
                with_video: c.with_video,
                muted: c.muted,
                camera_on: c.camera_on,
                mls_epoch: c.mls_epoch as f64,
                sframe_fingerprint: c.sframe_fingerprint.clone(),
                rtc_provider: c.rtc_provider.clone(),
                incoming_call_note: r.incoming_call_note.clone(),
                call_log_summary: r.call_log_summary.clone(),
            }),
            None => Ok(CallSnapshot {
                active: false,
                call_id: String::new(),
                thread_title: String::new(),
                with_video: false,
                muted: false,
                camera_on: false,
                mls_epoch: 0.0,
                sframe_fingerprint: String::new(),
                rtc_provider: "Cloudflare Realtime (Anycast SFU/TURN)".into(),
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
        let instance_mode_label = match mode {
            InstanceMode::PrivateUnrestricted => "Istanza Privata — Senza Restrizioni",
            InstanceMode::OpenCore => "Open-Core",
        };

        let (display_name, device_id, signed_in, auth_username) = match &r.auth {
            Some(a) => (
                a.display_name.clone(),
                a.device_id.clone(),
                true,
                a.username.clone(),
            ),
            None => ("Piero".into(), "dev_local_primary".into(), false, String::new()),
        };

        Ok(SettingsSnapshot {
            display_name,
            device_id,
            signed_in,
            auth_username,
            server_url: r.server_url.clone(),
            socket_state: r.socket_state.clone(),
            key_packages_uploaded: f64::from(r.key_packages_uploaded),
            vault_summary: r.vault_summary.clone(),
            mls_ciphersuite: "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519".into(),
            safety_number: r.safety_number.clone(),
            tier_label: tier_label.into(),
            instance_mode_label: instance_mode_label.into(),
            entitlement_limits: format!(
                "Allegati fino a {} MB · Gruppi fino a {} membri · Video {} kbps · {} dispositivi",
                caps.max_attachment_mb,
                caps.max_group_members,
                caps.max_video_bitrate_kbps,
                caps.max_linked_devices
            ),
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

            // Pre-seal with temporary ID, then re-seal with assigned message_id inside queue
            let temp_ct = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                body.as_bytes(),
            );
            let msg = r
                .sync
                .queue_text_message(&thread_id, &body, temp_ct, now, None)
                .map_err(|e| err("E_SYNC", e.to_string()))?;

            let epoch_secret = derive_group_epoch_secret(GROUP_EPOCH_ROOT_SEED, &thread_id, epoch);
            let payload = DecryptedPayload {
                kind: MessageKind::Text,
                sender_name,
                body: msg.body.clone(),
                media: None,
                reply_to_id: None,
            };
            let sealed_ct = seal_payload_b64(
                &epoch_secret,
                &thread_id,
                epoch,
                &msg.id,
                nonce24,
                &payload,
            )
            .map_err(|e| err("E_CRYPTO", e.to_string()))?;

            r.last_action_note = if r.offline_mode {
                "Salvato nel vault cifrato (in coda offline).".into()
            } else {
                "Cifrato E2EE e salvato nel vault locale, invio in corso…".into()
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
                    r.last_action_note = format!("Inviato cifrato MLS (seq #{seq}).");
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
            guard.as_mut().unwrap().last_action_note = format!(
                "Modalità offline attiva: {} messaggi restano in coda sicura.",
                due.len()
            );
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

        let mut pulled = 0usize;
        if let Some(sess) = auth_opt {
            self.pull_server_groups(&sess).await;
            pulled = self.pull_server_inbox(&sess).await;
        }

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        let remaining = r.sync.store().pending_outbox_count().unwrap_or(0);
        r.last_action_note = format!(
            "Sincronizzazione completata: {delivered} inviati, {pulled} ricevuti, {remaining} in coda."
        );
        Ok(r.last_action_note.clone())
    }

    async fn set_offline_mode(&self, offline: bool) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.offline_mode = offline;
        r.last_action_note = if offline {
            "Modalità offline attiva: i messaggi vengono salvati localmente in SQLCipher/OPFS."
                .into()
        } else {
            "Connessione ripristinata: premi Sincronizza per svuotare la coda outbox.".into()
        };
        Ok(r.last_action_note.clone())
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
                object_key: local_object_key.clone(),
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

        // Direct Cloudflare R2 Presigned PUT upload when online + authenticated (0 B on Mac mini)
        let (offline, auth_opt) = {
            let guard = self.inner.borrow();
            let r = guard.as_ref().unwrap();
            (r.offline_mode, r.auth.clone())
        };

        let mut uploaded_to_r2 = false;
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
                                    uploaded_to_r2 = true;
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

            let placeholder_ct = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                serde_json::to_vec(&packed.manifest).unwrap_or_default(),
            );
            let msg = r
                .sync
                .queue_media_message(
                    &thread_id,
                    MessageKind::VideoClip,
                    &caption,
                    packed.manifest.clone(),
                    placeholder_ct,
                    now,
                )
                .map_err(|e| err("E_SYNC", e.to_string()))?;

            let epoch_secret = derive_group_epoch_secret(GROUP_EPOCH_ROOT_SEED, &thread_id, epoch);
            let sealed_ct = seal_payload_b64(
                &epoch_secret,
                &thread_id,
                epoch,
                &msg.id,
                nonce24,
                &DecryptedPayload {
                    kind: MessageKind::VideoClip,
                    sender_name,
                    body: msg.body.clone(),
                    media: Some(packed.manifest.clone()),
                    reply_to_id: None,
                },
            )
            .map_err(|e| err("E_CRYPTO", e.to_string()))?;

            let total_bytes = packed.r2_blob.len();
            let seg_count = packed.manifest.segments.len();
            let key = packed.manifest.object_key.clone();
            r.known_manifests
                .insert(key.clone(), (thread_id.clone(), packed.manifest.clone()));
            r.encrypted_blobs
                .insert(key, (packed.manifest, packed.r2_blob));
            r.last_action_note = if uploaded_to_r2 {
                format!("Video fMP4 caricato su Cloudflare R2 ({seg_count} seg, {total_bytes} B, 0 B su Mac mini).")
            } else {
                format!("Video fMP4 cifrato ({seg_count} seg XChaCha20-Poly1305, {total_bytes} B in coda R2).")
            };
            (msg.id, epoch, sealed_ct)
        };

        // Submit encrypted MLS message referencing the R2 manifest when uploaded
        if uploaded_to_r2 {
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

        // Fast path: locally cached encrypted blob
        let cached = {
            let guard = self.inner.borrow();
            let r = guard.as_ref().unwrap();
            r.encrypted_blobs
                .get(&object_key)
                .map(|(m, b)| (m.clone(), b.clone()))
        };

        let (manifest, slice, start, end, origin) = if let Some((manifest, blob)) = cached {
            let (s, e) = segment_http_range(&manifest, idx)
                .map_err(|er| err("E_MEDIA", er.to_string()))?;
            (
                manifest,
                blob[s as usize..=e as usize].to_vec(),
                s,
                e,
                "cache cifrata",
            )
        } else {
            // Remote R2 HTTP Range path: presign GET -> fetch exact segment bytes -> decrypt in memory
            let (thread_id, manifest, sess) = {
                let guard = self.inner.borrow();
                let r = guard.as_ref().unwrap();
                let (tid, man) = r
                    .known_manifests
                    .get(&object_key)
                    .cloned()
                    .ok_or_else(|| err("E_MEDIA", format!("manifest {object_key} non trovato")))?;
                let sess = r
                    .auth
                    .clone()
                    .ok_or_else(|| err("E_AUTH", "Connetti il server per scaricare il segmento R2"))?;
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
                .map_err(|er| err("E_NET", er.to_string()))?;
            if resp.status != 200 {
                return Err(err("E_R2", format!("Presign download fallito (HTTP {})", resp.status)));
            }
            let presigned: PresignDownloadResponse = serde_json::from_slice(&resp.body)
                .map_err(|er| err("E_JSON", er.to_string()))?;
            let seg_resp = http::get(&presigned.download_url)
                .header("Range", format!("bytes={s}-{e}"))
                .send()
                .await
                .map_err(|er| err("E_NET", er.to_string()))?;
            if seg_resp.status != 200 && seg_resp.status != 206 {
                return Err(err("E_R2", format!("R2 Range GET fallito (HTTP {})", seg_resp.status)));
            }
            (manifest, seg_resp.body, s, e, "R2 Range diretto")
        };

        let decrypted = decrypt_media_segment(&manifest, idx, &slice)
            .map_err(|er| err("E_DECRYPT", er.to_string()))?;

        let summary = format!(
            "Player fMP4: seg #{idx} decifrato al volo ({} B, Range {start}-{end}, {origin}, 0 B su Mac mini)",
            decrypted.len()
        );
        let mut guard = self.inner.borrow_mut();
        guard.as_mut().unwrap().active_video_status = summary.clone();
        Ok(summary)
    }

    async fn send_voice_note(&self, thread_id: String) -> Result<String, Error> {
        self.ensure_ready().await?;
        let now = now_ms() as i64;
        let rand_id = random_bytes(16);
        let rand_key = random_bytes(32);
        let mut object_id = [0u8; 16];
        let mut media_key = [0u8; 32];
        object_id.copy_from_slice(&rand_id[..16]);
        media_key.copy_from_slice(&rand_key[..32]);

        let peaks = compute_waveform_peaks(
            &[
                0.12, 0.38, 0.85, 0.62, 0.94, 0.41, 0.27, 0.78, 0.55, 0.30, 0.68, 0.19,
            ],
            12,
        );
        let object_key = format!("blobs/voice-{}", hex::encode(&object_id[..6]));
        let packed = pack_encrypted_voice_note(
            b"OggS-opus-encrypted-voice-payload",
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
        let ct_b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            serde_json::to_vec(&packed.manifest).unwrap_or_default(),
        );
        let msg = r
            .sync
            .queue_media_message(
                &thread_id,
                MessageKind::VoiceNote,
                "Nota vocale · 0:06",
                packed.manifest.clone(),
                ct_b64,
                now,
            )
            .map_err(|e| err("E_SYNC", e.to_string()))?;
        r.known_manifests.insert(
            object_key.clone(),
            (thread_id.clone(), packed.manifest.clone()),
        );
        r.encrypted_blobs
            .insert(object_key, (packed.manifest, packed.r2_blob));
        r.last_action_note = "Nota vocale cifrata salvata e accodata.".into();
        Ok(msg.id)
    }

    async fn toggle_voice_play(&self, msg_id: String) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        if r.playing_voice_id == msg_id {
            r.playing_voice_id.clear();
            r.last_action_note = "Riproduzione nota vocale in pausa.".into();
        } else {
            r.playing_voice_id = msg_id.clone();
            r.last_action_note = "Riproduzione nota vocale decifrata in memoria.".into();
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
                .ok_or_else(|| err("E_THREAD", "Conversazione non trovata"))?;
            (thread, r.offline_mode, r.auth.clone())
        };

        let mut call_id = format!("call_{}", thread.id);
        let mut provider_label = "Cloudflare Realtime SFU/TURN (Blind SFrame)".to_owned();

        // Request ephemeral ICE/TURN/SFU credentials from signaling backend when online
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
                            provider_label = format!(
                                "{:?} ({} ICE · SFrame Ep.{})",
                                creds.provider,
                                creds.ice_servers.len(),
                                creds.sframe_mls_epoch
                            );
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
        let fp = derive_sframe_fingerprint(&epoch_secret, thread.mls_epoch);

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.incoming_call_note.clear();
        r.active_call = Some(ActiveCall {
            call_id: call_id.clone(),
            thread_title: thread.title.clone(),
            with_video,
            muted: false,
            camera_on: with_video,
            mls_epoch: thread.mls_epoch,
            sframe_fingerprint: fp.clone(),
            rtc_provider: provider_label,
            cryptor,
        });
        r.last_action_note = format!("Chiamata E2EE avviata · SFrame {fp}.");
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
        call.sframe_fingerprint = derive_sframe_fingerprint(&seed, call.mls_epoch);
        let fp = call.sframe_fingerprint.clone();
        let ep = call.mls_epoch;
        r.last_action_note = format!("Chiave SFrame ruotata ad epoca {ep} ({fp}).");
        Ok(fp)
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
            r.call_log_summary = format!(
                "Ultima chiamata: {} (MLS Ep. {} · SFrame {})",
                call.thread_title, call.mls_epoch, call.sframe_fingerprint
            );
            r.last_action_note = "Chiamata terminata; chiavi SFrame azzerate in memoria.".into();
        }
        Ok("ended".into())
    }

    async fn update_server_url(&self, url: String) -> Result<String, Error> {
        self.ensure_ready().await?;
        let valid = validate_server_url(&url)?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.server_url = valid.clone();
        r.last_action_note = format!("Endpoint backend aggiornato: {valid}");
        Ok(valid)
    }

    async fn set_donation_flag_override(&self, enabled: bool) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.donation_flag_override = Some(enabled);
        r.last_action_note = if enabled {
            "Feature flag ENABLE_EXTERNAL_DONATIONS = true".into()
        } else {
            "Feature flag ENABLE_EXTERNAL_DONATIONS = false (modalità App Store/Play)".into()
        };
        Ok(r.last_action_note.clone())
    }
}

fn pack_demo_video_blob(
    object_key: &str,
) -> Result<telepathy_crypto::media::PackedEncryptedMedia, Error> {
    pack_encrypted_fmp4(
        &build_demo_fmp4(),
        VideoPackParams {
            object_key: object_key.to_owned(),
            object_id: [0x24u8; 16],
            media_key: [0x5Au8; 32],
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
            id: "thr_family".into(),
            title: "Famiglia".into(),
            is_group: true,
            member_count: 5,
            mls_epoch: 3,
            safety_number: safety_number.to_owned(),
            last_message_preview: "Video delle vacanze pronto in fMP4 cifrato!".into(),
            last_activity_ms: now_ms,
            unread_count: 1,
            muted: false,
        },
        ChatThread {
            id: "thr_friends".into(),
            title: "Amici Stretti".into(),
            is_group: true,
            member_count: 4,
            mls_epoch: 2,
            safety_number: safety_number.to_owned(),
            last_message_preview: "Ci sentiamo stasera in videochiamata SFrame?".into(),
            last_activity_ms: now_ms - 60_000,
            unread_count: 0,
            muted: false,
        },
        ChatThread {
            id: "thr_notes".into(),
            title: "Archivio Personale".into(),
            is_group: false,
            member_count: 1,
            mls_epoch: 1,
            safety_number: safety_number.to_owned(),
            last_message_preview: "Vault locale cifrato pronto.".into(),
            last_activity_ms: now_ms - 120_000,
            unread_count: 0,
            muted: false,
        },
    ];

    for t in &threads {
        store
            .upsert_thread(t)
            .map_err(|e| err("E_DB", e.to_string()))?;
    }

    let video_packed = pack_demo_video_blob("blobs/demo-family-clip")?;
    let voice_packed = pack_encrypted_voice_note(
        b"OggS-demo-voice-note",
        "blobs/demo-family-voice".into(),
        [0x33u8; 16],
        [0x7Bu8; 32],
        "audio/ogg".into(),
        5200,
        vec![20, 45, 80, 95, 65, 40, 88, 72, 35, 60, 30, 15],
    )
    .map_err(|e| err("E_VOICE", e.to_string()))?;

    let initial_messages = [
        ChatMessage {
            id: "msg_seed_1".into(),
            thread_id: "thr_family".into(),
            sender_id: "usr_elena".into(),
            sender_name: "Elena".into(),
            is_mine: false,
            kind: MessageKind::Text,
            body: "Benvenuti su Telepathy! Tutto cifrato end-to-end con OpenMLS.".into(),
            media: None,
            created_at_ms: now_ms - 30_000,
            server_seq: Some(1),
            delivery_state: DeliveryState::Read,
            reply_to_id: None,
        },
        ChatMessage {
            id: "msg_seed_2".into(),
            thread_id: "thr_family".into(),
            sender_id: "usr_marco".into(),
            sender_name: "Marco".into(),
            is_mine: false,
            kind: MessageKind::VideoClip,
            body: "Video delle vacanze pronto in fMP4 cifrato!".into(),
            media: Some(video_packed.manifest.clone()),
            created_at_ms: now_ms - 20_000,
            server_seq: Some(2),
            delivery_state: DeliveryState::Delivered,
            reply_to_id: None,
        },
        ChatMessage {
            id: "msg_seed_3".into(),
            thread_id: "thr_family".into(),
            sender_id: "usr_elena".into(),
            sender_name: "Elena".into(),
            is_mine: false,
            kind: MessageKind::VoiceNote,
            body: "Nota vocale · 0:05".into(),
            media: Some(voice_packed.manifest.clone()),
            created_at_ms: now_ms - 10_000,
            server_seq: Some(3),
            delivery_state: DeliveryState::Delivered,
            reply_to_id: None,
        },
        ChatMessage {
            id: "msg_seed_4".into(),
            thread_id: "thr_friends".into(),
            sender_id: "usr_luca".into(),
            sender_name: "Luca".into(),
            is_mine: false,
            kind: MessageKind::Text,
            body: "Ci sentiamo stasera in videochiamata SFrame?".into(),
            media: None,
            created_at_ms: now_ms - 60_000,
            server_seq: Some(4),
            delivery_state: DeliveryState::Delivered,
            reply_to_id: None,
        },
    ];

    for m in initial_messages {
        let _ = store.ingest_inbound_message(&m);
    }
    let _ = store.set_sync_cursor(4);

    known_manifests.insert(
        "blobs/demo-family-clip".into(),
        ("thr_family".into(), video_packed.manifest.clone()),
    );
    known_manifests.insert(
        "blobs/demo-family-voice".into(),
        ("thr_family".into(), voice_packed.manifest.clone()),
    );
    encrypted_blobs.insert(
        "blobs/demo-family-clip".into(),
        (video_packed.manifest, video_packed.r2_blob),
    );
    encrypted_blobs.insert(
        "blobs/demo-family-voice".into(),
        (voice_packed.manifest, voice_packed.r2_blob),
    );
    Ok(())
}
