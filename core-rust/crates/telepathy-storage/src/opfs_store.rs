//! Portable XChaCha20-Poly1305 encrypted local store for Web (`wasm32-unknown-unknown` + OPFS)
//! and lightweight tests. Compiles with zero C dependencies and zero JavaScript imports.

use std::collections::BTreeMap;
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use telepathy_protocol::{ChatMessage, ChatThread, DeliveryState, MessageId, OutboxEntry};

use crate::{LocalStore, MasterKey, StorageError};

const BLOB_MAGIC: &[u8; 8] = b"TPOPFS01";

/// Backing byte persistence interface (implemented over `exact_app::files::private` OPFS on Web).
pub trait BlobBackend: Send + Sync {
    fn read_blob(&self) -> Result<Option<Vec<u8>>, StorageError>;
    fn write_blob(&self, bytes: &[u8]) -> Result<(), StorageError>;
}

/// In-memory blob backend for tests and ephemeral browser sessions.
#[derive(Default)]
pub struct MemoryBlobBackend {
    inner: Mutex<Option<Vec<u8>>>,
}

impl BlobBackend for MemoryBlobBackend {
    fn read_blob(&self) -> Result<Option<Vec<u8>>, StorageError> {
        let guard = self
            .inner
            .lock()
            .map_err(|_| StorageError::Io("blob mutex poisoned".into()))?;
        Ok(guard.clone())
    }

    fn write_blob(&self, bytes: &[u8]) -> Result<(), StorageError> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| StorageError::Io("blob mutex poisoned".into()))?;
        *guard = Some(bytes.to_vec());
        Ok(())
    }
}

/// Atomic file-backed blob backend for native mobile/desktop targets when SQLCipher C/OpenSSL
/// cross-compilation is disabled. Writes XChaCha20-Poly1305 ciphertext via `.tmp` + rename.
#[cfg(not(target_arch = "wasm32"))]
pub struct FileBlobBackend {
    path: std::path::PathBuf,
}

#[cfg(not(target_arch = "wasm32"))]
impl FileBlobBackend {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl BlobBackend for FileBlobBackend {
    fn read_blob(&self) -> Result<Option<Vec<u8>>, StorageError> {
        match std::fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StorageError::Io(e.to_string())),
        }
    }

    fn write_blob(&self, bytes: &[u8]) -> Result<(), StorageError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| StorageError::Io(e.to_string()))?;
        }
        let tmp = self.path.with_extension("vault.tmp");
        std::fs::write(&tmp, bytes).map_err(|e| StorageError::Io(e.to_string()))?;
        std::fs::rename(&tmp, &self.path).map_err(|e| StorageError::Io(e.to_string()))?;
        Ok(())
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct StoreSnapshot {
    revision: u64,
    sync_cursor: i64,
    threads: BTreeMap<String, ChatThread>,
    messages: BTreeMap<String, ChatMessage>,
    outbox: BTreeMap<String, OutboxEntry>,
    kv: BTreeMap<String, Vec<u8>>,
}

/// Encrypted in-memory + sealed-blob store using XChaCha20-Poly1305.
///
/// Every mutation increments `revision`, derives a unique 192-bit nonce from
/// `SHA-256(key || revision || plaintext_hash)` so no external OS RNG call is required
/// inside sandboxed WASM environments while guaranteeing nonce uniqueness on every change.
pub struct OpfsEncryptedStore<B: BlobBackend> {
    master_key: MasterKey,
    backend: B,
    state: Mutex<StoreSnapshot>,
}

impl<B: BlobBackend> OpfsEncryptedStore<B> {
    pub fn open(master_key: MasterKey, backend: B) -> Result<Self, StorageError> {
        let snapshot = match backend.read_blob()? {
            Some(sealed) => decrypt_snapshot(&master_key, &sealed)?,
            None => StoreSnapshot::default(),
        };
        Ok(Self {
            master_key,
            backend,
            state: Mutex::new(snapshot),
        })
    }

    fn with_mut<R>(
        &self,
        f: impl FnOnce(&mut StoreSnapshot) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Database("store mutex poisoned".into()))?;
        let res = f(&mut guard)?;
        guard.revision = guard.revision.wrapping_add(1);
        let sealed = encrypt_snapshot(&self.master_key, &guard)?;
        self.backend.write_blob(&sealed)?;
        Ok(res)
    }

    fn with_ref<R>(
        &self,
        f: impl FnOnce(&StoreSnapshot) -> Result<R, StorageError>,
    ) -> Result<R, StorageError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| StorageError::Database("store mutex poisoned".into()))?;
        f(&guard)
    }
}

fn encrypt_snapshot(key: &MasterKey, snap: &StoreSnapshot) -> Result<Vec<u8>, StorageError> {
    let plaintext =
        serde_json::to_vec(snap).map_err(|e| StorageError::Serialization(e.to_string()))?;

    let mut nonce_hasher = Sha256::new();
    nonce_hasher.update(b"telepathy-opfs-nonce-v1");
    nonce_hasher.update(key.as_bytes());
    nonce_hasher.update(snap.revision.to_be_bytes());
    nonce_hasher.update(Sha256::digest(&plaintext));
    let digest = nonce_hasher.finalize();
    let mut nonce_bytes = [0u8; 24];
    nonce_bytes.copy_from_slice(&digest[..24]);

    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce_bytes),
            Payload {
                msg: &plaintext,
                aad: BLOB_MAGIC,
            },
        )
        .map_err(|_| StorageError::Crypto("OPFS snapshot encryption failed".into()))?;

    let mut out = Vec::with_capacity(8 + 24 + ciphertext.len());
    out.extend_from_slice(BLOB_MAGIC);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

fn decrypt_snapshot(key: &MasterKey, sealed: &[u8]) -> Result<StoreSnapshot, StorageError> {
    if sealed.len() < 8 + 24 + 16 || &sealed[..8] != BLOB_MAGIC {
        return Err(StorageError::Crypto("corrupt OPFS vault header".into()));
    }
    let nonce = XNonce::from_slice(&sealed[8..32]);
    let ciphertext = &sealed[32..];
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: BLOB_MAGIC,
            },
        )
        .map_err(|_| StorageError::Crypto("OPFS vault authentication failed".into()))?;

    serde_json::from_slice(&plaintext).map_err(|e| StorageError::Serialization(e.to_string()))
}

fn kv_compound_key(namespace: &str, key: &str) -> String {
    format!("{namespace}\u{001f}{key}")
}

impl<B: BlobBackend> LocalStore for OpfsEncryptedStore<B> {
    fn upsert_thread(&self, thread: &ChatThread) -> Result<(), StorageError> {
        self.with_mut(|s| {
            s.threads.insert(thread.id.clone(), thread.clone());
            Ok(())
        })
    }

    fn list_threads(&self) -> Result<Vec<ChatThread>, StorageError> {
        self.with_ref(|s| {
            let mut list: Vec<ChatThread> = s.threads.values().cloned().collect();
            list.sort_by(|a, b| b.last_activity_ms.cmp(&a.last_activity_ms));
            Ok(list)
        })
    }

    fn get_thread(&self, thread_id: &str) -> Result<Option<ChatThread>, StorageError> {
        self.with_ref(|s| Ok(s.threads.get(thread_id).cloned()))
    }

    fn enqueue_outbound_message(
        &self,
        message: &ChatMessage,
        outbox: &OutboxEntry,
    ) -> Result<(), StorageError> {
        self.with_mut(|s| {
            s.messages.insert(message.id.clone(), message.clone());
            s.outbox.insert(outbox.message_id.clone(), outbox.clone());
            if let Some(t) = s.threads.get_mut(&message.thread_id) {
                t.last_message_preview = message.body.clone();
                t.last_activity_ms = t.last_activity_ms.max(message.created_at_ms);
            }
            Ok(())
        })
    }

    fn ingest_inbound_message(&self, message: &ChatMessage) -> Result<bool, StorageError> {
        self.with_mut(|s| {
            if s.messages.contains_key(&message.id) {
                return Ok(false);
            }
            s.messages.insert(message.id.clone(), message.clone());
            if let Some(t) = s.threads.get_mut(&message.thread_id) {
                t.last_message_preview = message.body.clone();
                t.last_activity_ms = t.last_activity_ms.max(message.created_at_ms);
                if !message.is_mine {
                    t.unread_count = t.unread_count.saturating_add(1);
                }
            }
            Ok(true)
        })
    }

    fn list_messages(
        &self,
        thread_id: &str,
        limit: usize,
    ) -> Result<Vec<ChatMessage>, StorageError> {
        self.with_ref(|s| {
            let mut msgs: Vec<ChatMessage> = s
                .messages
                .values()
                .filter(|m| m.thread_id == thread_id)
                .cloned()
                .collect();
            msgs.sort_by(|a, b| a.created_at_ms.cmp(&b.created_at_ms).then(a.id.cmp(&b.id)));
            if msgs.len() > limit {
                msgs = msgs.split_off(msgs.len() - limit);
            }
            Ok(msgs)
        })
    }

    fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<ChatMessage>, StorageError> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Ok(Vec::new());
        }
        self.with_ref(|s| {
            let mut hits: Vec<ChatMessage> = s
                .messages
                .values()
                .filter(|m| m.body.to_lowercase().contains(&needle))
                .cloned()
                .collect();
            hits.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
            hits.truncate(limit);
            Ok(hits)
        })
    }

    fn mark_thread_read(&self, thread_id: &str) -> Result<(), StorageError> {
        self.with_mut(|s| {
            if let Some(t) = s.threads.get_mut(thread_id) {
                t.unread_count = 0;
            }
            Ok(())
        })
    }

    fn list_due_outbox(
        &self,
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<OutboxEntry>, StorageError> {
        self.with_ref(|s| {
            let mut due: Vec<OutboxEntry> = s
                .outbox
                .values()
                .filter(|o| o.next_retry_at_ms <= now_ms)
                .cloned()
                .collect();
            due.sort_by(|a, b| {
                a.next_retry_at_ms
                    .cmp(&b.next_retry_at_ms)
                    .then(a.created_at_ms.cmp(&b.created_at_ms))
            });
            due.truncate(limit);
            Ok(due)
        })
    }

    fn pending_outbox_count(&self) -> Result<usize, StorageError> {
        self.with_ref(|s| Ok(s.outbox.len()))
    }

    fn mark_outbox_sent(
        &self,
        message_id: &MessageId,
        server_seq: i64,
    ) -> Result<(), StorageError> {
        self.with_mut(|s| {
            s.outbox.remove(message_id);
            if let Some(msg) = s.messages.get_mut(message_id) {
                msg.server_seq = Some(server_seq);
                msg.delivery_state = DeliveryState::Sent;
            }
            Ok(())
        })
    }

    fn schedule_outbox_retry(
        &self,
        message_id: &MessageId,
        next_retry_at_ms: i64,
        error: &str,
        state: DeliveryState,
    ) -> Result<(), StorageError> {
        self.with_mut(|s| {
            if let Some(entry) = s.outbox.get_mut(message_id) {
                entry.attempts = entry.attempts.saturating_add(1);
                entry.next_retry_at_ms = next_retry_at_ms;
                entry.last_error = Some(error.to_owned());
            }
            if let Some(msg) = s.messages.get_mut(message_id) {
                msg.delivery_state = state;
            }
            Ok(())
        })
    }

    fn update_delivery_state(
        &self,
        message_id: &MessageId,
        state: DeliveryState,
    ) -> Result<(), StorageError> {
        self.with_mut(|s| {
            if let Some(msg) = s.messages.get_mut(message_id) {
                msg.delivery_state = state;
            }
            Ok(())
        })
    }

    fn get_sync_cursor(&self) -> Result<i64, StorageError> {
        self.with_ref(|s| Ok(s.sync_cursor))
    }

    fn set_sync_cursor(&self, seq: i64) -> Result<(), StorageError> {
        self.with_mut(|s| {
            if seq > s.sync_cursor {
                s.sync_cursor = seq;
            }
            Ok(())
        })
    }

    fn kv_put(&self, namespace: &str, key: &str, value: &[u8]) -> Result<(), StorageError> {
        self.with_mut(|s| {
            s.kv.insert(kv_compound_key(namespace, key), value.to_vec());
            Ok(())
        })
    }

    fn kv_get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.with_ref(|s| Ok(s.kv.get(&kv_compound_key(namespace, key)).cloned()))
    }

    fn kv_delete(&self, namespace: &str, key: &str) -> Result<(), StorageError> {
        self.with_mut(|s| {
            s.kv.remove(&kv_compound_key(namespace, key));
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opfs_store_seals_ciphertext_and_rejects_wrong_key() {
        let key = MasterKey::from_bytes([0x55u8; 32]);
        let wrong = MasterKey::from_bytes([0x66u8; 32]);
        let backend = MemoryBlobBackend::default();

        let store = OpfsEncryptedStore::open(key.clone(), backend).unwrap();
        store
            .kv_put("mls", "group_1", b"secret-treekem-state")
            .unwrap();

        let sealed = store.backend.read_blob().unwrap().unwrap();
        assert!(!sealed.windows(7).any(|w| w == b"treekem"));

        // Reopen with wrong key must fail
        let bad_backend = MemoryBlobBackend::default();
        bad_backend.write_blob(&sealed).unwrap();
        assert!(OpfsEncryptedStore::open(wrong, bad_backend).is_err());

        // Reopen with right key restores data
        let ok_backend = MemoryBlobBackend::default();
        ok_backend.write_blob(&sealed).unwrap();
        let reopened = OpfsEncryptedStore::open(key, ok_backend).unwrap();
        assert_eq!(
            reopened.kv_get("mls", "group_1").unwrap().as_deref(),
            Some(&b"secret-treekem-state"[..])
        );
    }
}
