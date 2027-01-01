//! Backend repository abstraction supporting PostgreSQL 17 (production Mac mini)
//! and an in-memory store (deterministic integration tests & local rapid dev).

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::Utc;
use sqlx::{PgPool, Row};
use telepathy_protocol::{
    ClaimKeyPackageResponse, EncryptedEnvelope, EntitlementTier, EnvelopeKind, SubmitCommitResponse,
    SubmitMessageResponse, SyncBatch,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RepoError {
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("MLS epoch conflict: expected {expected}, current is {current}")]
    EpochConflict { expected: u64, current: u64 },
    #[error("database error: {0}")]
    Database(String),
}

#[derive(Debug, Clone)]
pub struct UserRecord {
    pub id: String,
    pub username: String,
    pub display_name: String,
    pub password_hash: String,
    pub tier: EntitlementTier,
}

#[derive(Debug, Clone)]
pub struct GroupRecord {
    pub id: String,
    pub title: String,
    pub is_group: bool,
    pub current_epoch: u64,
    pub members: Vec<String>,
}

#[async_trait]
pub trait ServerRepo: Send + Sync {
    async fn create_user(&self, user: UserRecord) -> Result<(), RepoError>;
    async fn find_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, RepoError>;
    async fn find_user_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, RepoError>;

    async fn register_push_token(
        &self,
        user_id: &str,
        device_id: &str,
        platform: &str,
        push_provider: Option<&str>,
        push_token: Option<&str>,
        voip_token: Option<&str>,
    ) -> Result<(), RepoError>;

    async fn upload_key_packages(
        &self,
        user_id: &str,
        device_id: &str,
        packages_b64: &[String],
    ) -> Result<usize, RepoError>;

    async fn claim_key_package(&self, user_id: &str) -> Result<ClaimKeyPackageResponse, RepoError>;

    async fn create_group(
        &self,
        group_id: &str,
        title: &str,
        is_group: bool,
        creator_id: &str,
        member_ids: &[String],
    ) -> Result<GroupRecord, RepoError>;

    async fn list_groups_for_user(&self, user_id: &str) -> Result<Vec<GroupRecord>, RepoError>;

    async fn is_group_member(&self, group_id: &str, user_id: &str) -> Result<bool, RepoError>;

    async fn submit_commit(
        &self,
        group_id: &str,
        sender_id: &str,
        expected_epoch: u64,
        commit_b64: &str,
        welcome_b64: Option<&str>,
        added_user_ids: &[String],
    ) -> Result<(SubmitCommitResponse, EncryptedEnvelope), RepoError>;

    async fn submit_message(
        &self,
        group_id: &str,
        sender_id: &str,
        message_id: &str,
        mls_epoch: u64,
        kind: EnvelopeKind,
        ciphertext_b64: &str,
    ) -> Result<(SubmitMessageResponse, Option<EncryptedEnvelope>), RepoError>;

    async fn sync_envelopes(
        &self,
        user_id: &str,
        after_seq: i64,
        limit: usize,
    ) -> Result<SyncBatch, RepoError>;

    async fn record_media_object(
        &self,
        object_key: &str,
        group_id: &str,
        uploader_id: &str,
        content_length: u64,
        content_type: &str,
        sha256_hex: Option<&str>,
    ) -> Result<(), RepoError>;

    async fn verify_media_access(
        &self,
        object_key: &str,
        group_id: &str,
        user_id: &str,
    ) -> Result<(), RepoError>;
}

// =============================================================================
// In-Memory Repository (Integration Tests & Ephemeral Dev)
// =============================================================================

#[derive(Default)]
struct MemState {
    users_by_id: HashMap<String, UserRecord>,
    users_by_name: HashMap<String, String>,
    key_packages: HashMap<String, VecDeque<(String, String)>>, // user_id -> [(device_id, kp)]
    groups: HashMap<String, GroupRecord>,
    envelopes: Vec<EncryptedEnvelope>,
    seen_message_ids: HashMap<String, i64>,
    media_objects: HashMap<String, String>, // object_key -> group_id
    push_tokens: HashMap<String, (String, Option<String>, Option<String>)>,
}

#[derive(Default)]
pub struct InMemoryServerRepo {
    state: Mutex<MemState>,
}

#[async_trait]
impl ServerRepo for InMemoryServerRepo {
    async fn create_user(&self, user: UserRecord) -> Result<(), RepoError> {
        let mut s = self.state.lock().unwrap();
        let uname = user.username.to_lowercase();
        if s.users_by_name.contains_key(&uname) {
            return Err(RepoError::AlreadyExists(format!("username {uname}")));
        }
        s.users_by_name.insert(uname, user.id.clone());
        s.users_by_id.insert(user.id.clone(), user);
        Ok(())
    }

    async fn find_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, RepoError> {
        let s = self.state.lock().unwrap();
        let uname = username.to_lowercase();
        Ok(s.users_by_name
            .get(&uname)
            .and_then(|id| s.users_by_id.get(id))
            .cloned())
    }

    async fn find_user_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, RepoError> {
        let s = self.state.lock().unwrap();
        Ok(s.users_by_id.get(user_id).cloned())
    }

    async fn register_push_token(
        &self,
        _user_id: &str,
        device_id: &str,
        platform: &str,
        _push_provider: Option<&str>,
        push_token: Option<&str>,
        voip_token: Option<&str>,
    ) -> Result<(), RepoError> {
        let mut s = self.state.lock().unwrap();
        s.push_tokens.insert(
            device_id.to_owned(),
            (
                platform.to_owned(),
                push_token.map(ToOwned::to_owned),
                voip_token.map(ToOwned::to_owned),
            ),
        );
        Ok(())
    }

    async fn upload_key_packages(
        &self,
        user_id: &str,
        device_id: &str,
        packages_b64: &[String],
    ) -> Result<usize, RepoError> {
        let mut s = self.state.lock().unwrap();
        let q = s.key_packages.entry(user_id.to_owned()).or_default();
        for kp in packages_b64 {
            q.push_back((device_id.to_owned(), kp.clone()));
        }
        Ok(packages_b64.len())
    }

    async fn claim_key_package(&self, user_id: &str) -> Result<ClaimKeyPackageResponse, RepoError> {
        let mut s = self.state.lock().unwrap();
        let q = s
            .key_packages
            .get_mut(user_id)
            .ok_or_else(|| RepoError::NotFound(format!("no key packages for {user_id}")))?;
        let (device_id, key_package_b64) = q
            .pop_front()
            .ok_or_else(|| RepoError::NotFound(format!("key packages exhausted for {user_id}")))?;
        Ok(ClaimKeyPackageResponse {
            user_id: user_id.to_owned(),
            device_id,
            key_package_b64,
        })
    }

    async fn create_group(
        &self,
        group_id: &str,
        title: &str,
        is_group: bool,
        creator_id: &str,
        member_ids: &[String],
    ) -> Result<GroupRecord, RepoError> {
        let mut s = self.state.lock().unwrap();
        if s.groups.contains_key(group_id) {
            return Err(RepoError::AlreadyExists(group_id.to_owned()));
        }
        let mut set: HashSet<String> = member_ids.iter().cloned().collect();
        set.insert(creator_id.to_owned());
        let mut members: Vec<String> = set.into_iter().collect();
        members.sort();
        let rec = GroupRecord {
            id: group_id.to_owned(),
            title: title.to_owned(),
            is_group,
            current_epoch: 0,
            members,
        };
        s.groups.insert(group_id.to_owned(), rec.clone());
        Ok(rec)
    }

    async fn list_groups_for_user(&self, user_id: &str) -> Result<Vec<GroupRecord>, RepoError> {
        let s = self.state.lock().unwrap();
        let mut out: Vec<GroupRecord> = s
            .groups
            .values()
            .filter(|g| g.members.iter().any(|m| m == user_id))
            .cloned()
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    async fn is_group_member(&self, group_id: &str, user_id: &str) -> Result<bool, RepoError> {
        let s = self.state.lock().unwrap();
        Ok(s.groups
            .get(group_id)
            .is_some_and(|g| g.members.iter().any(|m| m == user_id)))
    }

    async fn submit_commit(
        &self,
        group_id: &str,
        sender_id: &str,
        expected_epoch: u64,
        commit_b64: &str,
        welcome_b64: Option<&str>,
        added_user_ids: &[String],
    ) -> Result<(SubmitCommitResponse, EncryptedEnvelope), RepoError> {
        let mut s = self.state.lock().unwrap();
        let group = s
            .groups
            .get_mut(group_id)
            .ok_or_else(|| RepoError::NotFound(group_id.to_owned()))?;
        if !group.members.iter().any(|m| m == sender_id) {
            return Err(RepoError::Forbidden("not a group member".into()));
        }
        if group.current_epoch != expected_epoch {
            return Err(RepoError::EpochConflict {
                expected: expected_epoch,
                current: group.current_epoch,
            });
        }
        group.current_epoch += 1;
        let new_epoch = group.current_epoch;
        for uid in added_user_ids {
            if !group.members.iter().any(|m| m == uid) {
                group.members.push(uid.clone());
            }
        }

        let now_ms = Utc::now().timestamp_millis();
        let seq = (s.envelopes.len() as i64) + 1;
        let commit_env = EncryptedEnvelope {
            server_seq: seq,
            message_id: format!("commit_{group_id}_{new_epoch}"),
            thread_id: group_id.to_owned(),
            sender_id: sender_id.to_owned(),
            mls_epoch: new_epoch,
            kind: EnvelopeKind::Commit,
            ciphertext_b64: commit_b64.to_owned(),
            created_at_ms: now_ms,
        };
        s.envelopes.push(commit_env.clone());

        if let Some(welcome) = welcome_b64 {
            let w_seq = (s.envelopes.len() as i64) + 1;
            s.envelopes.push(EncryptedEnvelope {
                server_seq: w_seq,
                message_id: format!("welcome_{group_id}_{new_epoch}"),
                thread_id: group_id.to_owned(),
                sender_id: sender_id.to_owned(),
                mls_epoch: new_epoch,
                kind: EnvelopeKind::Welcome,
                ciphertext_b64: welcome.to_owned(),
                created_at_ms: now_ms,
            });
        }

        Ok((
            SubmitCommitResponse {
                thread_id: group_id.to_owned(),
                new_epoch,
                server_seq: seq,
            },
            commit_env,
        ))
    }

    async fn submit_message(
        &self,
        group_id: &str,
        sender_id: &str,
        message_id: &str,
        mls_epoch: u64,
        kind: EnvelopeKind,
        ciphertext_b64: &str,
    ) -> Result<(SubmitMessageResponse, Option<EncryptedEnvelope>), RepoError> {
        let mut s = self.state.lock().unwrap();
        let group = s
            .groups
            .get(group_id)
            .ok_or_else(|| RepoError::NotFound(group_id.to_owned()))?;
        if !group.members.iter().any(|m| m == sender_id) {
            return Err(RepoError::Forbidden("not a group member".into()));
        }

        if let Some(&existing_seq) = s.seen_message_ids.get(message_id) {
            return Ok((
                SubmitMessageResponse {
                    message_id: message_id.to_owned(),
                    server_seq: existing_seq,
                    deduplicated: true,
                },
                None,
            ));
        }

        let seq = (s.envelopes.len() as i64) + 1;
        let env = EncryptedEnvelope {
            server_seq: seq,
            message_id: message_id.to_owned(),
            thread_id: group_id.to_owned(),
            sender_id: sender_id.to_owned(),
            mls_epoch,
            kind,
            ciphertext_b64: ciphertext_b64.to_owned(),
            created_at_ms: Utc::now().timestamp_millis(),
        };
        s.seen_message_ids.insert(message_id.to_owned(), seq);
        s.envelopes.push(env.clone());

        Ok((
            SubmitMessageResponse {
                message_id: message_id.to_owned(),
                server_seq: seq,
                deduplicated: false,
            },
            Some(env),
        ))
    }

    async fn sync_envelopes(
        &self,
        user_id: &str,
        after_seq: i64,
        limit: usize,
    ) -> Result<SyncBatch, RepoError> {
        let s = self.state.lock().unwrap();
        let member_groups: HashSet<&str> = s
            .groups
            .values()
            .filter(|g| g.members.iter().any(|m| m == user_id))
            .map(|g| g.id.as_str())
            .collect();

        let filtered: Vec<EncryptedEnvelope> = s
            .envelopes
            .iter()
            .filter(|e| e.server_seq > after_seq && member_groups.contains(e.thread_id.as_str()))
            .cloned()
            .collect();

        let has_more = filtered.len() > limit;
        let page: Vec<EncryptedEnvelope> = filtered.into_iter().take(limit).collect();
        let next_cursor = page.last().map(|e| e.server_seq).unwrap_or(after_seq);

        Ok(SyncBatch {
            envelopes: page,
            next_cursor,
            has_more,
        })
    }

    async fn record_media_object(
        &self,
        object_key: &str,
        group_id: &str,
        uploader_id: &str,
        _content_length: u64,
        _content_type: &str,
        _sha256_hex: Option<&str>,
    ) -> Result<(), RepoError> {
        let mut s = self.state.lock().unwrap();
        let is_member = s
            .groups
            .get(group_id)
            .is_some_and(|g| g.members.iter().any(|m| m == uploader_id));
        if !is_member {
            return Err(RepoError::Forbidden("not a group member".into()));
        }
        s.media_objects
            .insert(object_key.to_owned(), group_id.to_owned());
        Ok(())
    }

    async fn verify_media_access(
        &self,
        object_key: &str,
        group_id: &str,
        user_id: &str,
    ) -> Result<(), RepoError> {
        let s = self.state.lock().unwrap();
        let stored_group = s
            .media_objects
            .get(object_key)
            .ok_or_else(|| RepoError::NotFound(object_key.to_owned()))?;
        if stored_group != group_id {
            return Err(RepoError::Forbidden("media object belongs to another thread".into()));
        }
        let is_member = s
            .groups
            .get(group_id)
            .is_some_and(|g| g.members.iter().any(|m| m == user_id));
        if !is_member {
            return Err(RepoError::Forbidden("not a group member".into()));
        }
        Ok(())
    }
}

// =============================================================================
// PostgreSQL 17 Production Repository (Apple Silicon Mac mini)
// =============================================================================

pub struct PostgresServerRepo {
    pool: PgPool,
}

impl PostgresServerRepo {
    pub async fn connect_and_migrate(database_url: &str) -> Result<Self, RepoError> {
        let pool = PgPool::connect(database_url)
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;
        Ok(Self { pool })
    }
}

fn tier_to_str(tier: EntitlementTier) -> &'static str {
    match tier {
        EntitlementTier::Community => "community",
        EntitlementTier::Supporter => "supporter",
        EntitlementTier::Pro => "pro",
        EntitlementTier::Team => "team",
    }
}

fn str_to_tier(s: &str) -> EntitlementTier {
    match s {
        "supporter" => EntitlementTier::Supporter,
        "pro" => EntitlementTier::Pro,
        "team" => EntitlementTier::Team,
        _ => EntitlementTier::Community,
    }
}

fn env_kind_to_str(kind: EnvelopeKind) -> &'static str {
    match kind {
        EnvelopeKind::Application => "application",
        EnvelopeKind::Commit => "commit",
        EnvelopeKind::Welcome => "welcome",
        EnvelopeKind::Receipt => "receipt",
    }
}

fn str_to_env_kind(s: &str) -> EnvelopeKind {
    match s {
        "commit" => EnvelopeKind::Commit,
        "welcome" => EnvelopeKind::Welcome,
        "receipt" => EnvelopeKind::Receipt,
        _ => EnvelopeKind::Application,
    }
}

#[async_trait]
impl ServerRepo for PostgresServerRepo {
    async fn create_user(&self, user: UserRecord) -> Result<(), RepoError> {
        let now_ms = Utc::now().timestamp_millis();
        sqlx::query(
            "INSERT INTO users (id, username, display_name, password_hash, tier, created_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(&user.id)
        .bind(user.username.to_lowercase())
        .bind(&user.display_name)
        .bind(&user.password_hash)
        .bind(tier_to_str(user.tier))
        .bind(now_ms)
        .execute(&self.pool)
        .await
        .map_err(|e| {
            if e.to_string().contains("unique") {
                RepoError::AlreadyExists(user.username)
            } else {
                RepoError::Database(e.to_string())
            }
        })?;
        Ok(())
    }

    async fn find_user_by_username(&self, username: &str) -> Result<Option<UserRecord>, RepoError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, password_hash, tier FROM users WHERE username = $1",
        )
        .bind(username.to_lowercase())
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;

        Ok(row.map(|r| UserRecord {
            id: r.get("id"),
            username: r.get("username"),
            display_name: r.get("display_name"),
            password_hash: r.get("password_hash"),
            tier: str_to_tier(r.get("tier")),
        }))
    }

    async fn find_user_by_id(&self, user_id: &str) -> Result<Option<UserRecord>, RepoError> {
        let row = sqlx::query(
            "SELECT id, username, display_name, password_hash, tier FROM users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;

        Ok(row.map(|r| UserRecord {
            id: r.get("id"),
            username: r.get("username"),
            display_name: r.get("display_name"),
            password_hash: r.get("password_hash"),
            tier: str_to_tier(r.get("tier")),
        }))
    }

    async fn register_push_token(
        &self,
        user_id: &str,
        device_id: &str,
        platform: &str,
        push_provider: Option<&str>,
        push_token: Option<&str>,
        voip_token: Option<&str>,
    ) -> Result<(), RepoError> {
        let now_ms = Utc::now().timestamp_millis();
        sqlx::query(
            "INSERT INTO devices (id, user_id, platform, push_provider, push_token, voip_token, created_at_ms, last_seen_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $7) \
             ON CONFLICT (id) DO UPDATE SET \
               push_provider = EXCLUDED.push_provider, \
               push_token = EXCLUDED.push_token, \
               voip_token = EXCLUDED.voip_token, \
               last_seen_ms = EXCLUDED.last_seen_ms",
        )
        .bind(device_id)
        .bind(user_id)
        .bind(platform)
        .bind(push_provider)
        .bind(push_token)
        .bind(voip_token)
        .bind(now_ms)
        .execute(&self.pool)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;
        Ok(())
    }

    async fn upload_key_packages(
        &self,
        user_id: &str,
        device_id: &str,
        packages_b64: &[String],
    ) -> Result<usize, RepoError> {
        let now_ms = Utc::now().timestamp_millis();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;
        for kp in packages_b64 {
            sqlx::query(
                "INSERT INTO mls_key_packages (user_id, device_id, key_package_b64, created_at_ms) \
                 VALUES ($1, $2, $3, $4)",
            )
            .bind(user_id)
            .bind(device_id)
            .bind(kp)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;
        Ok(packages_b64.len())
    }

    async fn claim_key_package(&self, user_id: &str) -> Result<ClaimKeyPackageResponse, RepoError> {
        let row = sqlx::query(
            "UPDATE mls_key_packages SET claimed = TRUE \
             WHERE id = ( \
               SELECT id FROM mls_key_packages \
               WHERE user_id = $1 AND claimed = FALSE \
               ORDER BY id ASC LIMIT 1 FOR UPDATE SKIP LOCKED \
             ) RETURNING device_id, key_package_b64",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?
        .ok_or_else(|| RepoError::NotFound(format!("no key packages for {user_id}")))?;

        Ok(ClaimKeyPackageResponse {
            user_id: user_id.to_owned(),
            device_id: row.get("device_id"),
            key_package_b64: row.get("key_package_b64"),
        })
    }

    async fn create_group(
        &self,
        group_id: &str,
        title: &str,
        is_group: bool,
        creator_id: &str,
        member_ids: &[String],
    ) -> Result<GroupRecord, RepoError> {
        let now_ms = Utc::now().timestamp_millis();
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO mls_groups (id, title, is_group, current_epoch, created_by, created_at_ms) \
             VALUES ($1, $2, $3, 0, $4, $5)",
        )
        .bind(group_id)
        .bind(title)
        .bind(is_group)
        .bind(creator_id)
        .bind(now_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;

        let mut set: HashSet<String> = member_ids.iter().cloned().collect();
        set.insert(creator_id.to_owned());
        let mut members: Vec<String> = set.into_iter().collect();
        members.sort();

        for uid in &members {
            let role = if uid == creator_id { "owner" } else { "member" };
            sqlx::query(
                "INSERT INTO mls_group_members (group_id, user_id, role, joined_at_ms) \
                 VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
            )
            .bind(group_id)
            .bind(uid)
            .bind(role)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;
        }
        tx.commit()
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;

        Ok(GroupRecord {
            id: group_id.to_owned(),
            title: title.to_owned(),
            is_group,
            current_epoch: 0,
            members,
        })
    }

    async fn list_groups_for_user(&self, user_id: &str) -> Result<Vec<GroupRecord>, RepoError> {
        let rows = sqlx::query(
            "SELECT g.id, g.title, g.is_group, g.current_epoch \
             FROM mls_groups g \
             JOIN mls_group_members m ON m.group_id = g.id \
             WHERE m.user_id = $1 \
             ORDER BY g.created_at_ms DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;

        let mut groups = Vec::with_capacity(rows.len());
        for r in rows {
            let gid: String = r.get("id");
            let member_rows =
                sqlx::query("SELECT user_id FROM mls_group_members WHERE group_id = $1")
                    .bind(&gid)
                    .fetch_all(&self.pool)
                    .await
                    .map_err(|e| RepoError::Database(e.to_string()))?;
            let members: Vec<String> = member_rows.into_iter().map(|mr| mr.get("user_id")).collect();
            groups.push(GroupRecord {
                id: gid,
                title: r.get("title"),
                is_group: r.get("is_group"),
                current_epoch: r.get::<i64, _>("current_epoch") as u64,
                members,
            });
        }
        Ok(groups)
    }

    async fn is_group_member(&self, group_id: &str, user_id: &str) -> Result<bool, RepoError> {
        let row = sqlx::query(
            "SELECT 1 FROM mls_group_members WHERE group_id = $1 AND user_id = $2",
        )
        .bind(group_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;
        Ok(row.is_some())
    }

    async fn submit_commit(
        &self,
        group_id: &str,
        sender_id: &str,
        expected_epoch: u64,
        commit_b64: &str,
        welcome_b64: Option<&str>,
        added_user_ids: &[String],
    ) -> Result<(SubmitCommitResponse, EncryptedEnvelope), RepoError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;

        let member = sqlx::query(
            "SELECT 1 FROM mls_group_members WHERE group_id = $1 AND user_id = $2",
        )
        .bind(group_id)
        .bind(sender_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;
        if member.is_none() {
            return Err(RepoError::Forbidden("not a group member".into()));
        }

        let row = sqlx::query("SELECT current_epoch FROM mls_groups WHERE id = $1 FOR UPDATE")
            .bind(group_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?
            .ok_or_else(|| RepoError::NotFound(group_id.to_owned()))?;

        let current_epoch = row.get::<i64, _>("current_epoch") as u64;
        if current_epoch != expected_epoch {
            return Err(RepoError::EpochConflict {
                expected: expected_epoch,
                current: current_epoch,
            });
        }

        let new_epoch = current_epoch + 1;
        sqlx::query("UPDATE mls_groups SET current_epoch = $1 WHERE id = $2")
            .bind(new_epoch as i64)
            .bind(group_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;

        let now_ms = Utc::now().timestamp_millis();
        for uid in added_user_ids {
            sqlx::query(
                "INSERT INTO mls_group_members (group_id, user_id, role, joined_at_ms) \
                 VALUES ($1, $2, 'member', $3) ON CONFLICT DO NOTHING",
            )
            .bind(group_id)
            .bind(uid)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;
        }

        let commit_msg_id = format!("commit_{group_id}_{new_epoch}");
        let seq_row = sqlx::query(
            "INSERT INTO mls_envelopes (message_id, group_id, sender_id, mls_epoch, kind, ciphertext_b64, created_at_ms) \
             VALUES ($1, $2, $3, $4, 'commit', $5, $6) RETURNING server_seq",
        )
        .bind(&commit_msg_id)
        .bind(group_id)
        .bind(sender_id)
        .bind(new_epoch as i64)
        .bind(commit_b64)
        .bind(now_ms)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;
        let seq: i64 = seq_row.get("server_seq");

        if let Some(welcome) = welcome_b64 {
            sqlx::query(
                "INSERT INTO mls_envelopes (message_id, group_id, sender_id, mls_epoch, kind, ciphertext_b64, created_at_ms) \
                 VALUES ($1, $2, $3, $4, 'welcome', $5, $6)",
            )
            .bind(format!("welcome_{group_id}_{new_epoch}"))
            .bind(group_id)
            .bind(sender_id)
            .bind(new_epoch as i64)
            .bind(welcome)
            .bind(now_ms)
            .execute(&mut *tx)
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;
        }

        tx.commit()
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?;

        let commit_env = EncryptedEnvelope {
            server_seq: seq,
            message_id: commit_msg_id,
            thread_id: group_id.to_owned(),
            sender_id: sender_id.to_owned(),
            mls_epoch: new_epoch,
            kind: EnvelopeKind::Commit,
            ciphertext_b64: commit_b64.to_owned(),
            created_at_ms: now_ms,
        };

        Ok((
            SubmitCommitResponse {
                thread_id: group_id.to_owned(),
                new_epoch,
                server_seq: seq,
            },
            commit_env,
        ))
    }

    async fn submit_message(
        &self,
        group_id: &str,
        sender_id: &str,
        message_id: &str,
        mls_epoch: u64,
        kind: EnvelopeKind,
        ciphertext_b64: &str,
    ) -> Result<(SubmitMessageResponse, Option<EncryptedEnvelope>), RepoError> {
        if !self.is_group_member(group_id, sender_id).await? {
            return Err(RepoError::Forbidden("not a group member".into()));
        }

        let now_ms = Utc::now().timestamp_millis();
        let inserted = sqlx::query(
            "INSERT INTO mls_envelopes (message_id, group_id, sender_id, mls_epoch, kind, ciphertext_b64, created_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) \
             ON CONFLICT (message_id) DO NOTHING RETURNING server_seq",
        )
        .bind(message_id)
        .bind(group_id)
        .bind(sender_id)
        .bind(mls_epoch as i64)
        .bind(env_kind_to_str(kind))
        .bind(ciphertext_b64)
        .bind(now_ms)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;

        if let Some(row) = inserted {
            let seq: i64 = row.get("server_seq");
            let env = EncryptedEnvelope {
                server_seq: seq,
                message_id: message_id.to_owned(),
                thread_id: group_id.to_owned(),
                sender_id: sender_id.to_owned(),
                mls_epoch,
                kind,
                ciphertext_b64: ciphertext_b64.to_owned(),
                created_at_ms: now_ms,
            };
            return Ok((
                SubmitMessageResponse {
                    message_id: message_id.to_owned(),
                    server_seq: seq,
                    deduplicated: false,
                },
                Some(env),
            ));
        }

        let existing =
            sqlx::query("SELECT server_seq FROM mls_envelopes WHERE message_id = $1")
                .bind(message_id)
                .fetch_one(&self.pool)
                .await
                .map_err(|e| RepoError::Database(e.to_string()))?;
        let seq: i64 = existing.get("server_seq");

        Ok((
            SubmitMessageResponse {
                message_id: message_id.to_owned(),
                server_seq: seq,
                deduplicated: true,
            },
            None,
        ))
    }

    async fn sync_envelopes(
        &self,
        user_id: &str,
        after_seq: i64,
        limit: usize,
    ) -> Result<SyncBatch, RepoError> {
        let fetch_limit = (limit as i64) + 1;
        let rows = sqlx::query(
            "SELECT e.server_seq, e.message_id, e.group_id, e.sender_id, e.mls_epoch, \
                    e.kind, e.ciphertext_b64, e.created_at_ms \
             FROM mls_envelopes e \
             JOIN mls_group_members m ON m.group_id = e.group_id \
             WHERE m.user_id = $1 AND e.server_seq > $2 \
             ORDER BY e.server_seq ASC LIMIT $3",
        )
        .bind(user_id)
        .bind(after_seq)
        .bind(fetch_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;

        let has_more = rows.len() > limit;
        let envelopes: Vec<EncryptedEnvelope> = rows
            .into_iter()
            .take(limit)
            .map(|r| EncryptedEnvelope {
                server_seq: r.get("server_seq"),
                message_id: r.get("message_id"),
                thread_id: r.get("group_id"),
                sender_id: r.get("sender_id"),
                mls_epoch: r.get::<i64, _>("mls_epoch") as u64,
                kind: str_to_env_kind(r.get("kind")),
                ciphertext_b64: r.get("ciphertext_b64"),
                created_at_ms: r.get("created_at_ms"),
            })
            .collect();
        let next_cursor = envelopes.last().map(|e| e.server_seq).unwrap_or(after_seq);

        Ok(SyncBatch {
            envelopes,
            next_cursor,
            has_more,
        })
    }

    async fn record_media_object(
        &self,
        object_key: &str,
        group_id: &str,
        uploader_id: &str,
        content_length: u64,
        content_type: &str,
        sha256_hex: Option<&str>,
    ) -> Result<(), RepoError> {
        if !self.is_group_member(group_id, uploader_id).await? {
            return Err(RepoError::Forbidden("not a group member".into()));
        }
        sqlx::query(
            "INSERT INTO media_objects (object_key, group_id, uploader_id, content_length, content_type, sha256_hex, created_at_ms) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(object_key)
        .bind(group_id)
        .bind(uploader_id)
        .bind(content_length as i64)
        .bind(content_type)
        .bind(sha256_hex)
        .bind(Utc::now().timestamp_millis())
        .execute(&self.pool)
        .await
        .map_err(|e| RepoError::Database(e.to_string()))?;
        Ok(())
    }

    async fn verify_media_access(
        &self,
        object_key: &str,
        group_id: &str,
        user_id: &str,
    ) -> Result<(), RepoError> {
        let row = sqlx::query("SELECT group_id FROM media_objects WHERE object_key = $1")
            .bind(object_key)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| RepoError::Database(e.to_string()))?
            .ok_or_else(|| RepoError::NotFound(object_key.to_owned()))?;
        let stored_group: String = row.get("group_id");
        if stored_group != group_id {
            return Err(RepoError::Forbidden("media object belongs to another thread".into()));
        }
        if !self.is_group_member(group_id, user_id).await? {
            return Err(RepoError::Forbidden("not a group member".into()));
        }
        Ok(())
    }
}
