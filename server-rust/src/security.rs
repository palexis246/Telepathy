//! Security middleware, bounded rate limiting, one-time WebSocket tickets, and strict validators.

use std::collections::HashMap;
use std::sync::Mutex;

use axum::extract::Request;
use axum::http::HeaderValue;
use axum::http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, HeaderName, REFERRER_POLICY,
    STRICT_TRANSPORT_SECURITY, X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::middleware::Next;
use axum::response::Response;
use chrono::Utc;
use rand::RngCore;

const MAX_RATE_ENTRIES: usize = 16_384;
const MAX_WS_TICKETS: usize = 4_096;

#[derive(Debug, Clone)]
struct RateBucket {
    window_start: i64,
    count: u32,
}

/// Memory-bounded per-key rate limiter preventing credential stuffing and endpoint flooding.
#[derive(Default)]
pub struct RateLimiter {
    buckets: Mutex<HashMap<String, RateBucket>>,
}

impl RateLimiter {
    pub fn check(&self, namespace: &str, key: &str, limit: u32, window_secs: i64) -> Result<(), u64> {
        let now = Utc::now().timestamp();
        let composite = format!("{namespace}:{key}");
        let mut guard = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        if guard.len() >= MAX_RATE_ENTRIES {
            guard.retain(|_, b| now - b.window_start < window_secs.max(60));
            if guard.len() >= MAX_RATE_ENTRIES {
                guard.clear();
            }
        }

        let entry = guard.entry(composite).or_insert(RateBucket {
            window_start: now,
            count: 0,
        });

        if now - entry.window_start >= window_secs {
            entry.window_start = now;
            entry.count = 1;
            return Ok(());
        }

        if entry.count >= limit {
            let remaining = (window_secs - (now - entry.window_start)).max(1) as u64;
            return Err(remaining);
        }

        entry.count += 1;
        Ok(())
    }
}

#[derive(Debug, Clone)]
struct WsTicketRecord {
    user_id: String,
    expires_at: i64,
}

/// Single-use short-lived WebSocket connection tickets so long-lived bearer JWTs
/// never appear in query strings or reverse-proxy access logs.
#[derive(Default)]
pub struct WsTicketStore {
    tickets: Mutex<HashMap<String, WsTicketRecord>>,
}

impl WsTicketStore {
    pub fn issue(&self, user_id: String, ttl_secs: i64) -> String {
        let now = Utc::now().timestamp();
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let ticket = hex::encode(raw);

        let mut guard = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, rec| rec.expires_at > now);
        if guard.len() >= MAX_WS_TICKETS {
            // Evict oldest tickets under pressure
            guard.clear();
        }
        guard.insert(
            ticket.clone(),
            WsTicketRecord {
                user_id,
                expires_at: now + ttl_secs.clamp(5, 60),
            },
        );
        ticket
    }

    pub fn consume(&self, ticket: &str) -> Option<String> {
        if ticket.len() != 64 || !ticket.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let now = Utc::now().timestamp();
        let mut guard = self.tickets.lock().unwrap_or_else(|e| e.into_inner());
        let record = guard.remove(ticket)?;
        if record.expires_at < now {
            return None;
        }
        Some(record.user_id)
    }
}

/// Attaches hardened HTTP security headers to every API response.
pub async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();

    headers.insert(
        STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000; includeSubDomains"),
    );
    headers.insert(
        X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    );
    resp
}

pub fn validate_username(raw: &str) -> Option<String> {
    let normalized = raw.trim().to_lowercase();
    if !(3..=32).contains(&normalized.len()) {
        return None;
    }
    let bytes = normalized.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return None;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return None;
    }
    Some(normalized)
}

pub fn validate_display_name(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > 64 {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    Some(trimmed.to_owned())
}

pub fn validate_password(raw: &str) -> bool {
    (8..=128).contains(&raw.len())
}

pub fn validate_sha256_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}
