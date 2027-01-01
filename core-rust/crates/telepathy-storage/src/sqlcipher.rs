//! Native encrypted SQLite storage backed by SQLCipher (`rusqlite` + `bundled-sqlcipher-vendored-openssl`).
//!
//! Features:
//! - Full-database AES-256-CBC + HMAC-SHA512 page encryption with 256k PBKDF2 iterations
//! - WAL mode for concurrent reads during background sync
//! - Encrypted FTS5 full-text message search
//! - Atomic transactions linking optimistic messages to persistent outbox entries

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};
use telepathy_protocol::{
    ChatMessage, ChatThread, DeliveryState, EncryptedMediaManifest, MessageId, MessageKind,
    OutboxEntry,
};

use crate::{LocalStore, MasterKey, StorageError};

const SCHEMA_V1: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS threads (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    is_group INTEGER NOT NULL,
    member_count INTEGER NOT NULL,
    mls_epoch INTEGER NOT NULL,
    safety_number TEXT NOT NULL,
    last_message_preview TEXT NOT NULL,
    last_activity_ms INTEGER NOT NULL,
    unread_count INTEGER NOT NULL DEFAULT 0,
    muted INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_threads_activity ON threads(last_activity_ms DESC);

CREATE TABLE IF NOT EXISTS messages (
    id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL,
    sender_id TEXT NOT NULL,
    sender_name TEXT NOT NULL,
    is_mine INTEGER NOT NULL,
    kind TEXT NOT NULL,
    body TEXT NOT NULL,
    media_json TEXT,
    created_at_ms INTEGER NOT NULL,
    server_seq INTEGER,
    delivery_state TEXT NOT NULL,
    reply_to_id TEXT,
    FOREIGN KEY(thread_id) REFERENCES threads(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_messages_thread_time
    ON messages(thread_id, created_at_ms ASC, id ASC);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    message_id UNINDEXED,
    thread_id UNINDEXED,
    body,
    tokenize='unicode61'
);

CREATE TABLE IF NOT EXISTS outbox (
    message_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    mls_epoch INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at_ms INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    last_error TEXT
);

CREATE INDEX IF NOT EXISTS idx_outbox_retry ON outbox(next_retry_at_ms ASC);

CREATE TABLE IF NOT EXISTS kv_store (
    namespace TEXT NOT NULL,
    key TEXT NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY(namespace, key)
);
"#;

pub struct SqlCipherStore {
    conn: Mutex<Connection>,
}

impl SqlCipherStore {
    /// Opens or creates a SQLCipher-encrypted database on disk.
    pub fn open(path: impl AsRef<Path>, master_key: &MasterKey) -> Result<Self, StorageError> {
        let conn = Connection::open(path).map_err(|e| StorageError::Database(e.to_string()))?;
        Self::configure_and_migrate(conn, master_key)
    }

    /// Opens an in-memory SQLCipher-encrypted database (ideal for deterministic unit tests).
    pub fn open_in_memory(master_key: &MasterKey) -> Result<Self, StorageError> {
        let conn =
            Connection::open_in_memory().map_err(|e| StorageError::Database(e.to_string()))?;
        Self::configure_and_migrate(conn, master_key)
    }

    fn configure_and_migrate(
        conn: Connection,
        master_key: &MasterKey,
    ) -> Result<Self, StorageError> {
        let key_pragma = master_key.to_sqlcipher_pragma_key();
        conn.pragma_update(None, "key", key_pragma)
            .map_err(|e| StorageError::Crypto(format!("SQLCipher PRAGMA key failed: {e}")))?;
        conn.pragma_update(None, "cipher_page_size", 4096i64)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;
        conn.pragma_update(None, "kdf_iter", 256_000i64)
            .map_err(|e| StorageError::Crypto(e.to_string()))?;
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");

        // Verify decryption key validity immediately by reading sqlite_master.
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
            .map_err(|e| {
                StorageError::Crypto(format!("failed to unlock SQLCipher database: {e}"))
            })?;

        conn.execute_batch(SCHEMA_V1)
            .map_err(|e| StorageError::Database(format!("migration v1 failed: {e}")))?;
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations(version, applied_at_ms) VALUES(1, 0)",
            [],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StorageError> {
        self.conn
            .lock()
            .map_err(|_| StorageError::Database("mutex poisoned".into()))
    }
}

fn kind_to_str(kind: MessageKind) -> &'static str {
    match kind {
        MessageKind::Text => "text",
        MessageKind::VoiceNote => "voice_note",
        MessageKind::VideoClip => "video_clip",
        MessageKind::CallEvent => "call_event",
        MessageKind::System => "system",
    }
}

fn str_to_kind(s: &str) -> MessageKind {
    match s {
        "voice_note" => MessageKind::VoiceNote,
        "video_clip" => MessageKind::VideoClip,
        "call_event" => MessageKind::CallEvent,
        "system" => MessageKind::System,
        _ => MessageKind::Text,
    }
}

fn state_to_str(state: DeliveryState) -> &'static str {
    match state {
        DeliveryState::QueuedOffline => "queued_offline",
        DeliveryState::UploadingMedia => "uploading_media",
        DeliveryState::Sending => "sending",
        DeliveryState::Sent => "sent",
        DeliveryState::Delivered => "delivered",
        DeliveryState::Read => "read",
        DeliveryState::Failed => "failed",
    }
}

fn str_to_state(s: &str) -> DeliveryState {
    match s {
        "queued_offline" => DeliveryState::QueuedOffline,
        "uploading_media" => DeliveryState::UploadingMedia,
        "sending" => DeliveryState::Sending,
        "sent" => DeliveryState::Sent,
        "delivered" => DeliveryState::Delivered,
        "read" => DeliveryState::Read,
        "failed" => DeliveryState::Failed,
        _ => DeliveryState::QueuedOffline,
    }
}

fn map_message_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChatMessage> {
    let kind_str: String = row.get(5)?;
    let media_json: Option<String> = row.get(7)?;
    let state_str: String = row.get(10)?;
    let media: Option<EncryptedMediaManifest> = media_json
        .as_deref()
        .and_then(|raw| serde_json::from_str(raw).ok());

    Ok(ChatMessage {
        id: row.get(0)?,
        thread_id: row.get(1)?,
        sender_id: row.get(2)?,
        sender_name: row.get(3)?,
        is_mine: row.get::<_, i64>(4)? != 0,
        kind: str_to_kind(&kind_str),
        body: row.get(6)?,
        media,
        created_at_ms: row.get(8)?,
        server_seq: row.get(9)?,
        delivery_state: str_to_state(&state_str),
        reply_to_id: row.get(11)?,
    })
}

fn map_thread_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ChatThread> {
    Ok(ChatThread {
        id: row.get(0)?,
        title: row.get(1)?,
        is_group: row.get::<_, i64>(2)? != 0,
        member_count: row.get::<_, i64>(3)? as u32,
        mls_epoch: row.get::<_, i64>(4)? as u64,
        safety_number: row.get(5)?,
        last_message_preview: row.get(6)?,
        last_activity_ms: row.get(7)?,
        unread_count: row.get::<_, i64>(8)? as u32,
        muted: row.get::<_, i64>(9)? != 0,
    })
}

impl LocalStore for SqlCipherStore {
    fn upsert_thread(&self, thread: &ChatThread) -> Result<(), StorageError> {
        let conn = self.lock()?;
        conn.execute(
            r#"
            INSERT INTO threads (
                id, title, is_group, member_count, mls_epoch, safety_number,
                last_message_preview, last_activity_ms, unread_count, muted
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(id) DO UPDATE SET
                title = excluded.title,
                is_group = excluded.is_group,
                member_count = excluded.member_count,
                mls_epoch = excluded.mls_epoch,
                safety_number = excluded.safety_number,
                last_message_preview = excluded.last_message_preview,
                last_activity_ms = excluded.last_activity_ms,
                unread_count = excluded.unread_count,
                muted = excluded.muted
            "#,
            params![
                thread.id,
                thread.title,
                i64::from(thread.is_group),
                i64::from(thread.member_count),
                thread.mls_epoch as i64,
                thread.safety_number,
                thread.last_message_preview,
                thread.last_activity_ms,
                i64::from(thread.unread_count),
                i64::from(thread.muted),
            ],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn list_threads(&self) -> Result<Vec<ChatThread>, StorageError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, title, is_group, member_count, mls_epoch, safety_number, \
                 last_message_preview, last_activity_ms, unread_count, muted \
                 FROM threads ORDER BY last_activity_ms DESC",
            )
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let rows = stmt
            .query_map([], map_thread_row)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| StorageError::Database(e.to_string()))
    }

    fn get_thread(&self, thread_id: &str) -> Result<Option<ChatThread>, StorageError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT id, title, is_group, member_count, mls_epoch, safety_number, \
             last_message_preview, last_activity_ms, unread_count, muted \
             FROM threads WHERE id = ?1",
            params![thread_id],
            map_thread_row,
        )
        .optional()
        .map_err(|e| StorageError::Database(e.to_string()))
    }

    fn enqueue_outbound_message(
        &self,
        message: &ChatMessage,
        outbox: &OutboxEntry,
    ) -> Result<(), StorageError> {
        let mut conn = self.lock()?;
        let media_json = message
            .media
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| StorageError::Serialization(e.to_string()))?;

        let tx = conn
            .transaction()
            .map_err(|e| StorageError::Database(e.to_string()))?;

        tx.execute(
            r#"
            INSERT INTO messages (
                id, thread_id, sender_id, sender_name, is_mine, kind, body,
                media_json, created_at_ms, server_seq, delivery_state, reply_to_id
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
            params![
                message.id,
                message.thread_id,
                message.sender_id,
                message.sender_name,
                i64::from(message.is_mine),
                kind_to_str(message.kind),
                message.body,
                media_json,
                message.created_at_ms,
                message.server_seq,
                state_to_str(message.delivery_state),
                message.reply_to_id,
            ],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;

        tx.execute(
            "INSERT INTO messages_fts (message_id, thread_id, body) VALUES (?1, ?2, ?3)",
            params![message.id, message.thread_id, message.body],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;

        tx.execute(
            r#"
            INSERT INTO outbox (
                message_id, thread_id, ciphertext_b64, mls_epoch, attempts,
                next_retry_at_ms, created_at_ms, last_error
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            "#,
            params![
                outbox.message_id,
                outbox.thread_id,
                outbox.ciphertext_b64,
                outbox.mls_epoch as i64,
                i64::from(outbox.attempts),
                outbox.next_retry_at_ms,
                outbox.created_at_ms,
                outbox.last_error,
            ],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;

        tx.execute(
            "UPDATE threads SET last_message_preview = ?1, last_activity_ms = ?2 WHERE id = ?3",
            params![message.body, message.created_at_ms, message.thread_id],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;

        tx.commit()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn ingest_inbound_message(&self, message: &ChatMessage) -> Result<bool, StorageError> {
        let mut conn = self.lock()?;
        let media_json = message
            .media
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| StorageError::Serialization(e.to_string()))?;

        let tx = conn
            .transaction()
            .map_err(|e| StorageError::Database(e.to_string()))?;

        let inserted = tx
            .execute(
                r#"
                INSERT OR IGNORE INTO messages (
                    id, thread_id, sender_id, sender_name, is_mine, kind, body,
                    media_json, created_at_ms, server_seq, delivery_state, reply_to_id
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                "#,
                params![
                    message.id,
                    message.thread_id,
                    message.sender_id,
                    message.sender_name,
                    i64::from(message.is_mine),
                    kind_to_str(message.kind),
                    message.body,
                    media_json,
                    message.created_at_ms,
                    message.server_seq,
                    state_to_str(message.delivery_state),
                    message.reply_to_id,
                ],
            )
            .map_err(|e| StorageError::Database(e.to_string()))?;

        if inserted == 0 {
            tx.commit()
                .map_err(|e| StorageError::Database(e.to_string()))?;
            return Ok(false);
        }

        tx.execute(
            "INSERT INTO messages_fts (message_id, thread_id, body) VALUES (?1, ?2, ?3)",
            params![message.id, message.thread_id, message.body],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;

        let unread_delta = if message.is_mine { 0i64 } else { 1i64 };
        tx.execute(
            "UPDATE threads SET last_message_preview = ?1, \
             last_activity_ms = MAX(last_activity_ms, ?2), \
             unread_count = unread_count + ?3 WHERE id = ?4",
            params![
                message.body,
                message.created_at_ms,
                unread_delta,
                message.thread_id
            ],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;

        tx.commit()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(true)
    }

    fn list_messages(
        &self,
        thread_id: &str,
        limit: usize,
    ) -> Result<Vec<ChatMessage>, StorageError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, thread_id, sender_id, sender_name, is_mine, kind, body, \
                 media_json, created_at_ms, server_seq, delivery_state, reply_to_id \
                 FROM (SELECT * FROM messages WHERE thread_id = ?1 \
                       ORDER BY created_at_ms DESC, id DESC LIMIT ?2) \
                 ORDER BY created_at_ms ASC, id ASC",
            )
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![thread_id, limit as i64], map_message_row)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| StorageError::Database(e.to_string()))
    }

    fn search_messages(&self, query: &str, limit: usize) -> Result<Vec<ChatMessage>, StorageError> {
        let trimmed = query.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT m.id, m.thread_id, m.sender_id, m.sender_name, m.is_mine, m.kind, \
                 m.body, m.media_json, m.created_at_ms, m.server_seq, m.delivery_state, m.reply_to_id \
                 FROM messages_fts f \
                 JOIN messages m ON m.id = f.message_id \
                 WHERE messages_fts MATCH ?1 \
                 ORDER BY m.created_at_ms DESC LIMIT ?2",
            )
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![trimmed, limit as i64], map_message_row)
            .map_err(|e| StorageError::Database(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| StorageError::Database(e.to_string()))
    }

    fn mark_thread_read(&self, thread_id: &str) -> Result<(), StorageError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE threads SET unread_count = 0 WHERE id = ?1",
            params![thread_id],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn list_due_outbox(
        &self,
        now_ms: i64,
        limit: usize,
    ) -> Result<Vec<OutboxEntry>, StorageError> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT message_id, thread_id, ciphertext_b64, mls_epoch, attempts, \
                 next_retry_at_ms, created_at_ms, last_error \
                 FROM outbox WHERE next_retry_at_ms <= ?1 \
                 ORDER BY next_retry_at_ms ASC, created_at_ms ASC LIMIT ?2",
            )
            .map_err(|e| StorageError::Database(e.to_string()))?;
        let rows = stmt
            .query_map(params![now_ms, limit as i64], |row| {
                Ok(OutboxEntry {
                    message_id: row.get(0)?,
                    thread_id: row.get(1)?,
                    ciphertext_b64: row.get(2)?,
                    mls_epoch: row.get::<_, i64>(3)? as u64,
                    attempts: row.get::<_, i64>(4)? as u32,
                    next_retry_at_ms: row.get(5)?,
                    created_at_ms: row.get(6)?,
                    last_error: row.get(7)?,
                })
            })
            .map_err(|e| StorageError::Database(e.to_string()))?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(|e| StorageError::Database(e.to_string()))
    }

    fn pending_outbox_count(&self) -> Result<usize, StorageError> {
        let conn = self.lock()?;
        let count: i64 = conn
            .query_row("SELECT count(*) FROM outbox", [], |r| r.get(0))
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(count as usize)
    }

    fn mark_outbox_sent(
        &self,
        message_id: &MessageId,
        server_seq: i64,
    ) -> Result<(), StorageError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        tx.execute("DELETE FROM outbox WHERE message_id = ?1", params![message_id])
            .map_err(|e| StorageError::Database(e.to_string()))?;
        tx.execute(
            "UPDATE messages SET server_seq = ?1, delivery_state = ?2 WHERE id = ?3",
            params![server_seq, state_to_str(DeliveryState::Sent), message_id],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;
        tx.commit()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn schedule_outbox_retry(
        &self,
        message_id: &MessageId,
        next_retry_at_ms: i64,
        error: &str,
        state: DeliveryState,
    ) -> Result<(), StorageError> {
        let mut conn = self.lock()?;
        let tx = conn
            .transaction()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        tx.execute(
            "UPDATE outbox SET attempts = attempts + 1, next_retry_at_ms = ?1, last_error = ?2 \
             WHERE message_id = ?3",
            params![next_retry_at_ms, error, message_id],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;
        tx.execute(
            "UPDATE messages SET delivery_state = ?1 WHERE id = ?2",
            params![state_to_str(state), message_id],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;
        tx.commit()
            .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn update_delivery_state(
        &self,
        message_id: &MessageId,
        state: DeliveryState,
    ) -> Result<(), StorageError> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE messages SET delivery_state = ?1 WHERE id = ?2",
            params![state_to_str(state), message_id],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn get_sync_cursor(&self) -> Result<i64, StorageError> {
        match self.kv_get("sync", "cursor")? {
            Some(bytes) if bytes.len() == 8 => {
                let arr: [u8; 8] = bytes.try_into().unwrap();
                Ok(i64::from_be_bytes(arr))
            }
            _ => Ok(0),
        }
    }

    fn set_sync_cursor(&self, seq: i64) -> Result<(), StorageError> {
        let current = self.get_sync_cursor()?;
        if seq > current {
            self.kv_put("sync", "cursor", &seq.to_be_bytes())?;
        }
        Ok(())
    }

    fn kv_put(&self, namespace: &str, key: &str, value: &[u8]) -> Result<(), StorageError> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO kv_store (namespace, key, value) VALUES (?1, ?2, ?3) \
             ON CONFLICT(namespace, key) DO UPDATE SET value = excluded.value",
            params![namespace, key, value],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }

    fn kv_get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let conn = self.lock()?;
        conn.query_row(
            "SELECT value FROM kv_store WHERE namespace = ?1 AND key = ?2",
            params![namespace, key],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StorageError::Database(e.to_string()))
    }

    fn kv_delete(&self, namespace: &str, key: &str) -> Result<(), StorageError> {
        let conn = self.lock()?;
        conn.execute(
            "DELETE FROM kv_store WHERE namespace = ?1 AND key = ?2",
            params![namespace, key],
        )
        .map_err(|e| StorageError::Database(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_thread() -> ChatThread {
        ChatThread {
            id: "thr_family".into(),
            title: "Famiglia".into(),
            is_group: true,
            member_count: 5,
            mls_epoch: 1,
            safety_number: "12345 67890".into(),
            last_message_preview: String::new(),
            last_activity_ms: 1_000,
            unread_count: 0,
            muted: false,
        }
    }

    #[test]
    fn sqlcipher_encrypted_disk_db_rejects_wrong_key_and_supports_fts5() {
        let dir = std::env::temp_dir().join(format!(
            "telepathy_sqlcipher_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("vault.sqlcipher");

        let right_key = MasterKey::from_bytes([0x33u8; 32]);
        let wrong_key = MasterKey::from_bytes([0x44u8; 32]);

        {
            let store = SqlCipherStore::open(&db_path, &right_key).unwrap();
            store.upsert_thread(&sample_thread()).unwrap();

            let msg = ChatMessage {
                id: "msg_001".into(),
                thread_id: "thr_family".into(),
                sender_id: "usr_me".into(),
                sender_name: "Piero".into(),
                is_mine: true,
                kind: MessageKind::Text,
                body: "Cena domenica ore 20 con video delle vacanze".into(),
                media: None,
                created_at_ms: 2_000,
                server_seq: None,
                delivery_state: DeliveryState::QueuedOffline,
                reply_to_id: None,
            };
            let outbox = OutboxEntry {
                message_id: msg.id.clone(),
                thread_id: msg.thread_id.clone(),
                ciphertext_b64: "Y2lwaGVydGV4dA==".into(),
                mls_epoch: 1,
                attempts: 0,
                next_retry_at_ms: 2_000,
                created_at_ms: 2_000,
                last_error: None,
            };
            store.enqueue_outbound_message(&msg, &outbox).unwrap();
            assert_eq!(store.pending_outbox_count().unwrap(), 1);

            let hits = store.search_messages("vacanze", 10).unwrap();
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].id, "msg_001");
        }

        // Raw file bytes on disk MUST NOT contain plaintext message text.
        let raw_disk = std::fs::read(&db_path).unwrap();
        assert!(!raw_disk.windows(7).any(|w| w == b"vacanze"));

        // Opening with wrong key must fail immediately.
        assert!(SqlCipherStore::open(&db_path, &wrong_key).is_err());

        // Re-opening with right key restores persisted messages and outbox cleanly.
        let reopened = SqlCipherStore::open(&db_path, &right_key).unwrap();
        assert_eq!(reopened.pending_outbox_count().unwrap(), 1);
        reopened.mark_outbox_sent(&"msg_001".into(), 42).unwrap();
        assert_eq!(reopened.pending_outbox_count().unwrap(), 0);
        let msgs = reopened.list_messages("thr_family", 20).unwrap();
        assert_eq!(msgs[0].delivery_state, DeliveryState::Sent);
        assert_eq!(msgs[0].server_seq, Some(42));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
