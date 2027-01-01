//! Offline-first outbox/inbox synchronization engine.
//!
//! Guarantees:
//! - Optimistic UI writes hit `LocalStore` immediately before network I/O.
//! - Outbox retries use capped exponential backoff (1s -> 2s -> 4s -> 8s -> 16s -> 30s).
//! - Server inbox ingestion deduplicates by `MessageId` and advances `server_seq` strictly monotonically.

use std::sync::atomic::{AtomicU64, Ordering};

use telepathy_protocol::{
    ChatMessage, DeliveryState, EncryptedMediaManifest, MessageId, MessageKind, OutboxEntry,
    ThreadId,
};
use telepathy_storage::{LocalStore, StorageError};
use thiserror::Error;

const MAX_BACKOFF_MS: i64 = 30_000;
const BASE_BACKOFF_MS: i64 = 1_000;

static LOCAL_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("thread not found: {0}")]
    ThreadNotFound(String),
    #[error("message payload is empty")]
    EmptyMessage,
}

/// Generates a time-ordered unique identifier (`msg_<hex_ts_ms>_<seq>`) suitable for
/// idempotent retries across native and WASM environments without OS RNG dependencies.
pub fn next_message_id(now_ms: i64, device_tag: &str) -> MessageId {
    let seq = LOCAL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let ts = now_ms.max(0) as u64;
    format!("msg_{ts:012x}_{device_tag}_{seq:06x}")
}

/// Computes capped exponential backoff in milliseconds for retry attempt `attempts`.
pub fn compute_backoff_ms(attempts: u32) -> i64 {
    let shift = attempts.min(5);
    let delay = BASE_BACKOFF_MS.saturating_mul(1i64 << shift);
    delay.min(MAX_BACKOFF_MS)
}

/// Offline-first message & outbox coordinator operating over any `LocalStore`.
pub struct SyncEngine<S: LocalStore> {
    store: S,
    local_user_id: String,
    local_display_name: String,
    device_tag: String,
}

impl<S: LocalStore> SyncEngine<S> {
    pub fn new(
        store: S,
        local_user_id: impl Into<String>,
        local_display_name: impl Into<String>,
        device_tag: impl Into<String>,
    ) -> Self {
        Self {
            store,
            local_user_id: local_user_id.into(),
            local_display_name: local_display_name.into(),
            device_tag: device_tag.into(),
        }
    }

    pub fn store(&self) -> &S {
        &self.store
    }

    /// Composes a text message offline-first, persisting both local message and encrypted outbox record.
    pub fn queue_text_message(
        &self,
        thread_id: &ThreadId,
        body: &str,
        ciphertext_b64: String,
        now_ms: i64,
        reply_to_id: Option<MessageId>,
    ) -> Result<ChatMessage, SyncError> {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            return Err(SyncError::EmptyMessage);
        }
        let thread = self
            .store
            .get_thread(thread_id)?
            .ok_or_else(|| SyncError::ThreadNotFound(thread_id.clone()))?;

        let msg_id = next_message_id(now_ms, &self.device_tag);
        let message = ChatMessage {
            id: msg_id.clone(),
            thread_id: thread_id.clone(),
            sender_id: self.local_user_id.clone(),
            sender_name: self.local_display_name.clone(),
            is_mine: true,
            kind: MessageKind::Text,
            body: trimmed.to_owned(),
            media: None,
            created_at_ms: now_ms,
            server_seq: None,
            delivery_state: DeliveryState::QueuedOffline,
            reply_to_id,
        };
        let outbox = OutboxEntry {
            message_id: msg_id,
            thread_id: thread_id.clone(),
            ciphertext_b64,
            mls_epoch: thread.mls_epoch,
            attempts: 0,
            next_retry_at_ms: now_ms,
            created_at_ms: now_ms,
            last_error: None,
        };
        self.store.enqueue_outbound_message(&message, &outbox)?;
        Ok(message)
    }

    /// Composes a video clip or voice note message referencing an encrypted Cloudflare R2 manifest.
    pub fn queue_media_message(
        &self,
        thread_id: &ThreadId,
        kind: MessageKind,
        caption: &str,
        manifest: EncryptedMediaManifest,
        ciphertext_b64: String,
        now_ms: i64,
    ) -> Result<ChatMessage, SyncError> {
        let thread = self
            .store
            .get_thread(thread_id)?
            .ok_or_else(|| SyncError::ThreadNotFound(thread_id.clone()))?;

        let msg_id = next_message_id(now_ms, &self.device_tag);
        let body = if caption.trim().is_empty() {
            match kind {
                MessageKind::VideoClip => "Video cifrato".to_owned(),
                MessageKind::VoiceNote => "Nota vocale".to_owned(),
                _ => caption.to_owned(),
            }
        } else {
            caption.trim().to_owned()
        };

        let message = ChatMessage {
            id: msg_id.clone(),
            thread_id: thread_id.clone(),
            sender_id: self.local_user_id.clone(),
            sender_name: self.local_display_name.clone(),
            is_mine: true,
            kind,
            body,
            media: Some(manifest),
            created_at_ms: now_ms,
            server_seq: None,
            delivery_state: DeliveryState::QueuedOffline,
            reply_to_id: None,
        };
        let outbox = OutboxEntry {
            message_id: msg_id,
            thread_id: thread_id.clone(),
            ciphertext_b64,
            mls_epoch: thread.mls_epoch,
            attempts: 0,
            next_retry_at_ms: now_ms,
            created_at_ms: now_ms,
            last_error: None,
        };
        self.store.enqueue_outbound_message(&message, &outbox)?;
        Ok(message)
    }

    /// Collects outbox entries eligible for immediate transmission.
    pub fn due_outbox(&self, now_ms: i64, batch_size: usize) -> Result<Vec<OutboxEntry>, SyncError> {
        Ok(self.store.list_due_outbox(now_ms, batch_size)?)
    }

    /// Records successful server acknowledgement and clears the outbox record.
    pub fn on_delivery_ack(
        &self,
        message_id: &MessageId,
        server_seq: i64,
    ) -> Result<(), SyncError> {
        self.store.mark_outbox_sent(message_id, server_seq)?;
        self.store.set_sync_cursor(server_seq)?;
        Ok(())
    }

    /// Records a transient offline/network failure and schedules exponential backoff.
    pub fn on_delivery_failure(
        &self,
        entry: &OutboxEntry,
        now_ms: i64,
        error: &str,
        is_offline: bool,
    ) -> Result<i64, SyncError> {
        let backoff = compute_backoff_ms(entry.attempts);
        let next_retry = now_ms.saturating_add(backoff);
        let state = if is_offline {
            DeliveryState::QueuedOffline
        } else {
            DeliveryState::Failed
        };
        self.store
            .schedule_outbox_retry(&entry.message_id, next_retry, error, state)?;
        Ok(next_retry)
    }

    /// Applies a decrypted inbound message idempotently and advances the sync cursor.
    pub fn ingest_decrypted_inbound(
        &self,
        message: ChatMessage,
        server_seq: i64,
    ) -> Result<bool, SyncError> {
        let inserted = self.store.ingest_inbound_message(&message)?;
        self.store.set_sync_cursor(server_seq)?;
        Ok(inserted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use telepathy_protocol::ChatThread;
    use telepathy_storage::MasterKey;
    use telepathy_storage::opfs_store::{MemoryBlobBackend, OpfsEncryptedStore};

    #[test]
    fn offline_outbox_retry_backoff_and_idempotent_ack() {
        let store =
            OpfsEncryptedStore::open(MasterKey::from_bytes([0x12u8; 32]), MemoryBlobBackend::default())
                .unwrap();
        store
            .upsert_thread(&ChatThread {
                id: "thr_1".into(),
                title: "Casa".into(),
                is_group: false,
                member_count: 2,
                mls_epoch: 3,
                safety_number: "00001 00002".into(),
                last_message_preview: String::new(),
                last_activity_ms: 100,
                unread_count: 0,
                muted: false,
            })
            .unwrap();

        let engine = SyncEngine::new(store, "usr_piero", "Piero", "mac");
        let msg = engine
            .queue_text_message(&"thr_1".into(), "Arrivo tra 5 minuti", "Y3Q=".into(), 1_000, None)
            .unwrap();
        assert_eq!(msg.delivery_state, DeliveryState::QueuedOffline);

        let due = engine.due_outbox(1_000, 10).unwrap();
        assert_eq!(due.len(), 1);

        // Simulate offline failure: backoff 1000ms -> due at 2000ms
        let next = engine
            .on_delivery_failure(&due[0], 1_000, "no network", true)
            .unwrap();
        assert_eq!(next, 2_000);
        assert!(engine.due_outbox(1_500, 10).unwrap().is_empty());

        let due_again = engine.due_outbox(2_000, 10).unwrap();
        assert_eq!(due_again.len(), 1);
        assert_eq!(due_again[0].attempts, 1);

        // Server ack clears outbox and advances cursor
        engine.on_delivery_ack(&msg.id, 77).unwrap();
        assert_eq!(engine.store().pending_outbox_count().unwrap(), 0);
        assert_eq!(engine.store().get_sync_cursor().unwrap(), 77);
    }
}
