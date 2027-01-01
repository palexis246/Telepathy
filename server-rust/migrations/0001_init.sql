-- Telepathy PostgreSQL 17 Schema (Apple Silicon Mac mini deployment)
-- Stores ONLY accounts, public MLS KeyPackages, monotonic encrypted ciphertext envelopes,
-- and opaque Cloudflare R2 object pointers. Zero plaintext messages or media files.

CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    tier TEXT NOT NULL DEFAULT 'community',
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    platform TEXT NOT NULL,
    push_provider TEXT,
    push_token TEXT,
    voip_token TEXT,
    created_at_ms BIGINT NOT NULL,
    last_seen_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_devices_user_id ON devices(user_id);

CREATE TABLE IF NOT EXISTS mls_key_packages (
    id BIGSERIAL PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    key_package_b64 TEXT NOT NULL,
    claimed BOOLEAN NOT NULL DEFAULT FALSE,
    created_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mls_kp_available
    ON mls_key_packages(user_id, claimed, id ASC);

CREATE TABLE IF NOT EXISTS mls_groups (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    is_group BOOLEAN NOT NULL DEFAULT FALSE,
    current_epoch BIGINT NOT NULL DEFAULT 0,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at_ms BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS mls_group_members (
    group_id TEXT NOT NULL REFERENCES mls_groups(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'member',
    joined_at_ms BIGINT NOT NULL,
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_mls_members_user ON mls_group_members(user_id);

CREATE TABLE IF NOT EXISTS mls_envelopes (
    server_seq BIGSERIAL PRIMARY KEY,
    message_id TEXT NOT NULL UNIQUE,
    group_id TEXT NOT NULL REFERENCES mls_groups(id) ON DELETE CASCADE,
    sender_id TEXT NOT NULL REFERENCES users(id),
    mls_epoch BIGINT NOT NULL,
    kind TEXT NOT NULL,
    ciphertext_b64 TEXT NOT NULL,
    created_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mls_envelopes_group_seq
    ON mls_envelopes(group_id, server_seq ASC);

CREATE TABLE IF NOT EXISTS media_objects (
    object_key TEXT PRIMARY KEY,
    group_id TEXT NOT NULL REFERENCES mls_groups(id) ON DELETE CASCADE,
    uploader_id TEXT NOT NULL REFERENCES users(id),
    content_length BIGINT NOT NULL,
    content_type TEXT NOT NULL,
    sha256_hex TEXT,
    created_at_ms BIGINT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_media_objects_group ON media_objects(group_id);

CREATE TABLE IF NOT EXISTS rtc_calls (
    id TEXT PRIMARY KEY,
    group_id TEXT NOT NULL REFERENCES mls_groups(id) ON DELETE CASCADE,
    creator_id TEXT NOT NULL REFERENCES users(id),
    with_video BOOLEAN NOT NULL,
    mls_epoch BIGINT NOT NULL,
    provider TEXT NOT NULL,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at_ms BIGINT NOT NULL
);
