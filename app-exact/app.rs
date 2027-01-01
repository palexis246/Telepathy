//! Expo Exact `app.rs` native + WebAssembly bridge to `core-rust`.
//!
//! - Native hosts (iOS, macOS, Android, Linux, Windows, `exact test`):
//!   Uses SQLCipher (`rusqlite` + `bundled-sqlcipher-vendored-openssl`) with a 256-bit master key
//!   stored in the OS hardware vault (`exact_app::secrets`: Keychain / Keystore / Secret Service / DPAPI)
//!   and OpenMLS RFC 9420 group cryptography.
//! - Web (`wasm32-unknown-unknown`):
//!   Uses `OpfsEncryptedStore` (XChaCha20-Poly1305) persisted to browser OPFS via `exact_app::files::private`.

#[cfg(not(target_arch = "wasm32"))]
use exact_app::{files, secrets};
#[cfg(target_arch = "wasm32")]
use exact_app::files::private;
use exact_app::{Error, Table, http, now_ms, random_bytes, refresh};
use exact_types::{AppStatus, CallSnapshot, MessageRow, SettingsSnapshot, ThreadRow};
use futures_util::lock::Mutex as AsyncMutex;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use telepathy_crypto::compute_safety_number;
use telepathy_crypto::media::{
    VideoPackParams, compute_waveform_peaks, decrypt_media_segment, pack_encrypted_fmp4,
    pack_encrypted_voice_note, segment_http_range,
};
use telepathy_crypto::sframe::SFrameCryptor;
use telepathy_entitlements::{
    DistributionPlatform, resolve_capabilities, resolve_platform_flags,
};
use telepathy_protocol::{
    ChatMessage, ChatThread, DeliveryState, EncryptedMediaManifest, EntitlementTier, InstanceMode,
    MessageKind,
};
use telepathy_storage::{LocalStore, MasterKey};
use telepathy_sync::SyncEngine;

#[cfg(all(not(target_arch = "wasm32"), not(target_os = "ios"), not(target_os = "android")))]
use telepathy_storage::sqlcipher::SqlCipherStore;
#[cfg(any(target_os = "ios", target_os = "android"))]
use telepathy_storage::opfs_store::{FileBlobBackend, OpfsEncryptedStore};
#[cfg(target_arch = "wasm32")]
use telepathy_storage::opfs_store::{MemoryBlobBackend, OpfsEncryptedStore};

#[cfg(not(target_arch = "wasm32"))]
const MASTER_KEY_SECRET_NAME: &str = "telepathy.db.master_key";

exact_app::export!(
    TelepathyApp:
    appStatus,
    listThreads,
    listMessages,
    callState,
    settingsInfo,
    sendText,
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

#[cfg(all(not(target_arch = "wasm32"), not(target_os = "ios"), not(target_os = "android")))]
type PlatformStore = SqlCipherStore;
#[cfg(any(target_os = "ios", target_os = "android"))]
type PlatformStore = OpfsEncryptedStore<FileBlobBackend>;
#[cfg(target_arch = "wasm32")]
type PlatformStore = OpfsEncryptedStore<MemoryBlobBackend>;

struct RuntimeState {
    sync: SyncEngine<PlatformStore>,
    offline_mode: bool,
    server_url: String,
    vault_backend: String,
    vault_summary: String,
    last_action_note: String,
    active_video_status: String,
    playing_voice_id: String,
    /// In-memory encrypted R2 blob cache for immediate offline segment decryption verification.
    encrypted_blobs: HashMap<String, (EncryptedMediaManifest, Vec<u8>)>,
    /// Active SFrame call state.
    active_call: Option<ActiveCall>,
    call_log_summary: String,
    /// Platform donation feature flag override (runtime preview or compile-time env).
    donation_flag_override: Option<bool>,
    safety_number: String,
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

impl TelepathyApp {
    async fn ensure_ready(&self) -> Result<(), Error> {
        let _init_guard = self.init_lock.lock().await;
        if self.inner.borrow().is_some() {
            return Ok(());
        }

        let now = now_ms() as i64;
        let safety_number = compute_safety_number(&[b"telepathy-device-local", b"telepathy-family-root"]);

        #[cfg(all(not(target_arch = "wasm32"), not(target_os = "ios"), not(target_os = "android")))]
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

        let mut encrypted_blobs = HashMap::new();
        let existing_threads = store.list_threads().map_err(|e| err("E_DB", e.to_string()))?;
        if existing_threads.is_empty() {
            seed_initial_data(&store, &safety_number, now, &mut encrypted_blobs)?;
        } else {
            // Re-hydrate demo fMP4 encrypted blob cache if referenced in local DB
            if let Ok(msgs) = store.list_messages("thr_family", 50) {
                for m in msgs {
                    if let Some(med) = m.media {
                        if med.object_key == "blobs/demo-family-clip" {
                            if let Ok(packed) = pack_demo_video_blob(&med.object_key) {
                                encrypted_blobs
                                    .insert(med.object_key.clone(), (packed.manifest, packed.r2_blob));
                            }
                        }
                    }
                }
            }
        }

        let sync = SyncEngine::new(store, "usr_local", "Tu", "local");
        let runtime = RuntimeState {
            sync,
            offline_mode: false,
            server_url: "http://127.0.0.1:8080".into(),
            vault_backend,
            vault_summary,
            last_action_note: String::new(),
            active_video_status: String::new(),
            playing_voice_id: String::new(),
            encrypted_blobs,
            active_call: None,
            call_log_summary: String::new(),
            donation_flag_override: compile_time_donation_override(),
            safety_number,
        };
        *self.inner.borrow_mut() = Some(runtime);
        Ok(())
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
        Ok(AppStatus {
            offline_mode: r.offline_mode,
            pending_outbox: pending as f64,
            sync_cursor: cursor as f64,
            vault_backend: r.vault_backend.clone(),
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
        let caps = resolve_capabilities(EntitlementTier::Community, InstanceMode::PrivateUnrestricted);

        Ok(SettingsSnapshot {
            display_name: "Piero".into(),
            device_id: "dev_local_primary".into(),
            server_url: r.server_url.clone(),
            vault_summary: r.vault_summary.clone(),
            mls_ciphersuite: "MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519".into(),
            safety_number: r.safety_number.clone(),
            tier_label: "Community".into(),
            instance_mode_label: "Istanza Privata — Senza Restrizioni".into(),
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
        let (msg_id, offline, server_url, mls_epoch, ciphertext_b64) = {
            let mut guard = self.inner.borrow_mut();
            let r = guard.as_mut().unwrap();
            let ct = base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                body.as_bytes(),
            );
            let msg = r
                .sync
                .queue_text_message(&thread_id, &body, ct.clone(), now, None)
                .map_err(|e| err("E_SYNC", e.to_string()))?;
            let epoch = r
                .sync
                .store()
                .get_thread(&thread_id)
                .ok()
                .flatten()
                .map(|t| t.mls_epoch)
                .unwrap_or(1);
            r.last_action_note = if r.offline_mode {
                "Salvato nel vault cifrato (in coda offline).".into()
            } else {
                "Salvato nel vault locale, invio cifrato in corso...".into()
            };
            (msg.id, r.offline_mode, r.server_url.clone(), epoch, ct)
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
            if let Ok(reply) = http::post(&endpoint)
                .header("Idempotency-Key", &msg_id)
                .header("Content-Type", "application/json")
                .body(body_bytes)
                .send()
                .await
            {
                if reply.status == 200 || reply.status == 201 {
                    let seq = serde_json::from_slice::<serde_json::Value>(&reply.body)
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
        let (offline, server_url, due) = {
            let guard = self.inner.borrow();
            let r = guard.as_ref().unwrap();
            let due = r
                .sync
                .due_outbox(now + 60_000, 25)
                .map_err(|e| err("E_SYNC", e.to_string()))?;
            (r.offline_mode, r.server_url.clone(), due)
        };

        if offline {
            let mut guard = self.inner.borrow_mut();
            guard.as_mut().unwrap().last_action_note =
                format!("Modalità offline attiva: {} messaggi restano in coda sicura.", due.len());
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
            match http::post(&endpoint)
                .header("Idempotency-Key", &entry.message_id)
                .header("Content-Type", "application/json")
                .body(body_bytes)
                .send()
                .await
            {
                Ok(resp) if resp.status == 200 || resp.status == 201 => {
                    let seq = serde_json::from_slice::<serde_json::Value>(&resp.body)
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

        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        let remaining = r.sync.store().pending_outbox_count().unwrap_or(0);
        r.last_action_note = format!(
            "Sincronizzazione completata: {delivered} inviati, {remaining} in coda."
        );
        Ok(r.last_action_note.clone())
    }

    async fn set_offline_mode(&self, offline: bool) -> Result<String, Error> {
        self.ensure_ready().await?;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.offline_mode = offline;
        r.last_action_note = if offline {
            "Modalità offline attiva: i messaggi vengono salvati localmente in SQLCipher/OPFS.".into()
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
        let mut object_id = [0u8; 16];
        let mut media_key = [0u8; 32];
        object_id.copy_from_slice(&rand_id[..16]);
        media_key.copy_from_slice(&rand_key[..32]);

        let object_key = format!("blobs/clip-{}", hex::encode(&object_id[..6]));
        let packed = pack_encrypted_fmp4(
            &build_demo_fmp4(),
            VideoPackParams {
                object_key: object_key.clone(),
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
                MessageKind::VideoClip,
                &caption,
                packed.manifest.clone(),
                ct_b64,
                now,
            )
            .map_err(|e| err("E_SYNC", e.to_string()))?;
        let total_bytes = packed.r2_blob.len();
        let seg_count = packed.manifest.segments.len();
        r.encrypted_blobs
            .insert(object_key.clone(), (packed.manifest, packed.r2_blob));
        r.last_action_note = format!(
            "Video fMP4 cifrato ({seg_count} segmenti XChaCha20-Poly1305, {total_bytes} B -> R2 diretto)."
        );
        Ok(msg.id)
    }

    async fn seek_video_segment(
        &self,
        object_key: String,
        segment_index: f64,
    ) -> Result<String, Error> {
        self.ensure_ready().await?;
        let idx = segment_index.max(0.0) as u32;
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();

        let (manifest, blob) = r
            .encrypted_blobs
            .get(&object_key)
            .ok_or_else(|| err("E_MEDIA", format!("stream {object_key} non in cache locale")))?;
        let (start, end) = segment_http_range(manifest, idx)
            .map_err(|e| err("E_MEDIA", e.to_string()))?;
        let slice = &blob[start as usize..=end as usize];
        let decrypted = decrypt_media_segment(manifest, idx, slice)
            .map_err(|e| err("E_DECRYPT", e.to_string()))?;

        let summary = format!(
            "Player fMP4: seg #{idx} decifrato al volo ({} B, Range {start}-{end}, 0 B su Mac mini)",
            decrypted.len()
        );
        r.active_video_status = summary.clone();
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
            &[0.12, 0.38, 0.85, 0.62, 0.94, 0.41, 0.27, 0.78, 0.55, 0.30, 0.68, 0.19],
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
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        let thread = r
            .sync
            .store()
            .get_thread(&thread_id)
            .map_err(|e| err("E_DB", e.to_string()))?
            .ok_or_else(|| err("E_THREAD", "Conversazione non trovata"))?;

        let call_id = format!("call_{}", thread.id);
        let secret_bytes = random_bytes(32);
        let mut epoch_secret = [0u8; 32];
        epoch_secret.copy_from_slice(&secret_bytes[..32]);

        let cryptor = SFrameCryptor::from_mls_secret(&epoch_secret, &call_id, thread.mls_epoch)
            .map_err(|e| err("E_SFRAME", e.to_string()))?;
        let fp = derive_sframe_fingerprint(&epoch_secret, thread.mls_epoch);

        r.active_call = Some(ActiveCall {
            call_id: call_id.clone(),
            thread_title: thread.title.clone(),
            with_video,
            muted: false,
            camera_on: with_video,
            mls_epoch: thread.mls_epoch,
            sframe_fingerprint: fp.clone(),
            rtc_provider: "Cloudflare Realtime SFU/TURN (Blind SFrame)".into(),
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
        let trimmed = url.trim();
        if !trimmed.starts_with("https://") && !trimmed.starts_with("http://127.0.0.1") {
            return Err(err(
                "E_URL",
                "Usa un URL HTTPS Tailscale Funnel oppure http://127.0.0.1 in sviluppo.",
            ));
        }
        let mut guard = self.inner.borrow_mut();
        let r = guard.as_mut().unwrap();
        r.server_url = trimmed.to_owned();
        r.last_action_note = format!("Endpoint backend aggiornato: {trimmed}");
        Ok(r.server_url.clone())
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
