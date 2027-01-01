//! Authentication, Argon2id password hashing, constant-time secret verification,
//! and strict HS256 JWT bearer token issuance/verification.

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use chrono::Utc;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::AppState;

type HmacSha256 = Hmac<Sha256>;

const EXPECTED_JWT_HEADER_B64: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    pub sub: String,
    pub username: String,
    pub device_id: String,
    pub exp: i64,
}

/// Authenticated user extracted from `Authorization: Bearer <token>`.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub username: String,
    pub device_id: String,
}

fn argon2_instance() -> Argon2<'static> {
    // OWASP-aligned Argon2id parameters balanced for responsive self-hosted nodes
    // (19 MiB memory, 2 iterations, 1 lane; light enough for unit tests while memory-hard).
    let params = Params::new(19 * 1024, 2, 1, Some(32)).expect("valid Argon2id params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Hashes a password with Argon2id and a CSPRNG salt.
pub fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    argon2_instance()
        .hash_password(password.as_bytes(), &salt)
        .expect("Argon2id hashing must succeed")
        .to_string()
}

/// Constant-time Argon2id password verification.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(stored) else {
        return false;
    };
    argon2_instance()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Runs a dummy Argon2id check when a username does not exist to prevent timing-based
/// account enumeration.
pub fn dummy_password_verify(password: &str) {
    let dummy_salt = SaltString::encode_b64(&[0x42u8; 16]).expect("valid salt");
    if let Ok(dummy_hash) = argon2_instance().hash_password(b"anti-enumeration-dummy", &dummy_salt) {
        let _ = argon2_instance().verify_password(password.as_bytes(), &dummy_hash);
    }
}

/// Constant-time string comparison via SHA-256 digest equality so secret length never leaks.
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let da = Sha256::digest(a.as_bytes());
    let db = Sha256::digest(b.as_bytes());
    da.as_slice().ct_eq(db.as_slice()).into()
}

pub fn issue_token(claims: &SessionClaims, secret: &str) -> Result<String, String> {
    let header_b64 = B64URL.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_json = serde_json::to_vec(claims).map_err(|e| e.to_string())?;
    let payload_b64 = B64URL.encode(payload_json);
    let signing_input = format!("{header_b64}.{payload_b64}");

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).map_err(|e| e.to_string())?;
    mac.update(signing_input.as_bytes());
    let sig_b64 = B64URL.encode(mac.finalize().into_bytes());
    Ok(format!("{signing_input}.{sig_b64}"))
}

pub fn verify_token(token: &str, secret: &str) -> Option<SessionClaims> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    // Enforce strict algorithm pinning (reject `alg: none` or header substitution)
    if !bool::from(parts[0].as_bytes().ct_eq(EXPECTED_JWT_HEADER_B64.as_bytes())) {
        return None;
    }

    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let provided_sig = B64URL.decode(parts[2]).ok()?;

    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(signing_input.as_bytes());
    let expected_sig = mac.finalize().into_bytes();
    if !bool::from(provided_sig.as_slice().ct_eq(expected_sig.as_slice())) {
        return None;
    }

    let payload_bytes = B64URL.decode(parts[1]).ok()?;
    let claims: SessionClaims = serde_json::from_slice(&payload_bytes).ok()?;
    if claims.exp < Utc::now().timestamp() {
        return None;
    }
    Some(claims)
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .ok_or((StatusCode::UNAUTHORIZED, "missing authorization header"))?;

        let token = header
            .strip_prefix("Bearer ")
            .or_else(|| header.strip_prefix("bearer "))
            .ok_or((StatusCode::UNAUTHORIZED, "invalid authorization scheme"))?;

        let claims = verify_token(token.trim(), &state.config.jwt_signing_secret)
            .ok_or((StatusCode::UNAUTHORIZED, "invalid or expired token"))?;

        Ok(AuthUser {
            user_id: claims.sub,
            username: claims.username,
            device_id: claims.device_id,
        })
    }
}
