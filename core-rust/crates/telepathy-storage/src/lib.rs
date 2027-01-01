//! Offline-first encrypted local storage abstraction (single source of truth for the UI).
//!
//! - Native platforms (iOS, Android, macOS, Linux, Windows): `SqlCipherStore` (`rusqlite` + SQLCipher + FTS5)
//! - Web (`wasm32-unknown-unknown`): `OpfsEncryptedStore` (XChaCha20-Poly1305 sealed state over OPFS)

pub mod opfs_store;
#[cfg(feature = "sqlcipher")]
pub mod sqlcipher;

use telepathy_protocol::{
    ChatMessage, ChatThread, DeliveryState, MessageId, OutboxEntry, SignedEntitlementToken,
    ThreadId,
};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Database(String),
    #[error("encryption or integrity check failed: {0}")]
    Crypto(String),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid master key: {0}")]
    InvalidKey(String),
    #[error("i/o error: {0}")]
    Io(String),
}

/// 256-bit local storage encryption master key, zeroized automatically on drop.
///
/// On native platforms, this key is generated once and kept inside the OS hardware vault
/// (`exact_app::secrets`: Apple Keychain, Android Keystore, Secret Service, DPAPI/TPM).
/// On Web, it is derived in memory from a Passkey PRF or Argon2id passphrase.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(hex_str: &str) -> Result<Self, StorageError> {
        let mut raw =
            hex::decode(hex_str.trim()).map_err(|e| StorageError::InvalidKey(e.to_string()))?;
        if raw.len() != 32 {
            raw.zeroize();
            return Err(StorageError::InvalidKey(format!(
                "expected 32-byte key (64 hex chars), got {} bytes",
                raw.len()
            )));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&raw);
        raw.zeroize();
        Ok(Self(key))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Formats as SQLCipher raw hex key literal `x'<64-hex>'`.
    pub fn to_sqlcipher_pragma_key(&self) -> String {
        format!("x'{}'", hex::encode(self.0))
    }
}

/// Unified encrypted persistence interface implemented by SQLCipher (native) and OPFS (Web).
pub trait LocalStore {
    /// Creates or updates a conversation thread summary.
    fn upsert_thread(&self, thread: &ChatThread) -> Result<(), StorageError>;

    /// Lists threads ordered by most recent activity descending.
    fn list_threads(&self) -> Result<Vec<ChatThread>, StorageError>;

    /// Fetches a single thread by identifier.
    fn get_thread(&self, thread_id: &str) -> Result<Option<ChatThread>, StorageError>;

    /// Atomically persists an outgoing optimistic message AND queues its encrypted outbox record.
    fn enqueue_outbound_message(
        &self,
        message: &ChatMessage,
        outbox: &OutboxEntry,
    ) -> Result<(), StorageError>;

    /// Idempotently ingests an incoming decrypted message and updates the thread preview & unread count.
    fn ingest_inbound_message(&self, message: &ChatMessage) -> Result<bool, StorageError>;

    /// Returns paginated messages for a thread ordered chronologically (oldest -> newest).
    fn list_messages(
        &self,
        thread_id: &str,
        limit: usize,
    ) -> Result<Vec<ChatMessage>, StorageError>;

    /// Full-text search across locally decrypted messages (FTS5 inside SQLCipher on native).
    fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<ChatMessage>, StorageError>;

    /// Marks all unread messages in a thread as read locally.
    fn mark_thread_read(&self, thread_id: &str) -> Result<(), StorageError>;

    /// Returns outbox entries due for delivery at or before `now_ms`.
    fn list_due_outbox(
        &self,
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<OutboxEntry>, StorageError>;

    /// Counts all pending outbox items across threads (for offline status indicators).
    fn pending_outbox_count(&self) -> Result<usize, StorageError>;

    /// Marks an outbox item delivered to the server, assigns `server_seq`, and removes it from outbox.
    fn mark_outbox_sent(
        &self,
        message_id: &MessageId,
        server_seq: i64,
    ) -> Result<(), StorageError>;

    /// Records a transient failure and updates retry attempt count and backoff timestamp.
    fn schedule_outbox_retry(
        &self,
        message_id: &MessageId,
        next_retry_at_ms: i64,
        error: &str,
        state: DeliveryState,
    ) -> Result<(), StorageError>;

    /// Updates delivery/read state for an existing message.
    fn update_delivery_state(
        &self,
        message_id: &MessageId,
        state: DeliveryState,
    ) -> Result<(), StorageError>;

    /// Reads the monotonic server synchronization cursor (`last_seq`).
    fn get_sync_cursor(&self) -> Result<i64, StorageError>;

    /// Advances the server synchronization cursor monotonically.
    fn set_sync_cursor(&self, seq: i64) -> Result<(), StorageError>;

    /// Stores an opaque encrypted key-value record (MLS group state, identity keys, etc.).
    fn kv_put(&self, namespace: &str, key: &str, value: &[u8]) -> Result<(), StorageError>;

    /// Reads an opaque key-value record.
    fn kv_get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError>;

    /// Deletes a key-value record.
    fn kv_delete(&self, namespace: &str, key: &str) -> Result<(), StorageError>;

    /// Persists the latest server-signed entitlement token for offline verification.
    fn save_entitlement_token(&self, token: &SignedEntitlementToken) -> Result<(), StorageError> {
        let bytes = serde_json::to_vec(token)
            .map_err(|e| StorageError::Serialization(e.to_string()))?;
        self.kv_put("entitlements", "active_token", &bytes)
    }

    /// Loads the cached server-signed entitlement token.
    fn load_entitlement_token(&self) -> Result<Option<SignedEntitlementToken>, StorageError> {
        match self.kv_get("entitlements", "active_token")? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| StorageError::Serialization(e.to_string())),
            None => Ok(None),
        }
    }

    /// Helper for checking whether a thread exists.
    fn thread_exists(&self, thread_id: &ThreadId) -> Result<bool, StorageError> {
        Ok(self.get_thread(thread_id)?.is_some())
    }
}
