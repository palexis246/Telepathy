//! Authenticated wire envelope encryption/decryption for Telepathy chat payloads.
//!
//! Provides a unified cross-platform (native + WASM) XChaCha20-Poly1305 application
//! payload envelope keyed by an epoch secret (exported from OpenMLS on native or
//! derived via HKDF-SHA256 per group epoch), binding `(thread_id, mls_epoch, message_id)`
//! as Additional Authenticated Data (AAD).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use telepathy_protocol::{EncryptedMediaManifest, MessageKind};
use thiserror::Error;
use zeroize::Zeroize;

const ENVELOPE_MAGIC: &[u8; 4] = b"TPV1";

#[derive(Debug, Error)]
pub enum EnvelopeCryptoError {
    #[error("key derivation failed")]
    KeyDerivation,
    #[error("envelope encryption failed")]
    EncryptFailed,
    #[error("envelope decryption or authentication failed")]
    DecryptFailed,
    #[error("invalid envelope format")]
    InvalidFormat,
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Decrypted structured application payload carried inside an E2EE ciphertext envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptedPayload {
    pub kind: MessageKind,
    pub sender_name: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<EncryptedMediaManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reply_to_id: Option<String>,
}

fn derive_epoch_key(
    epoch_secret: &[u8; 32],
    thread_id: &str,
    mls_epoch: u64,
) -> Result<[u8; 32], EnvelopeCryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(b"telepathy-envelope-v1"), epoch_secret);
    let mut info = Vec::with_capacity(thread_id.len() + 16);
    info.extend_from_slice(thread_id.as_bytes());
    info.extend_from_slice(&mls_epoch.to_be_bytes());
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key)
        .map_err(|_| EnvelopeCryptoError::KeyDerivation)?;
    Ok(key)
}

fn build_aad(thread_id: &str, mls_epoch: u64, message_id: &str) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + thread_id.len() + 8 + message_id.len() + 2);
    aad.extend_from_slice(ENVELOPE_MAGIC);
    aad.extend_from_slice(thread_id.as_bytes());
    aad.push(0x1f);
    aad.extend_from_slice(&mls_epoch.to_be_bytes());
    aad.push(0x1f);
    aad.extend_from_slice(message_id.as_bytes());
    aad
}

/// Derives a deterministic 32-byte group epoch secret from a group root secret + epoch.
/// In multi-peer MLS sessions, pass the OpenMLS `export_secret` directly as `epoch_secret`.
pub fn derive_group_epoch_secret(root_secret: &[u8], thread_id: &str, mls_epoch: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"telepathy-group-epoch-v1");
    h.update(root_secret);
    h.update(thread_id.as_bytes());
    h.update(mls_epoch.to_be_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}

/// Encrypts a `DecryptedPayload` into a base64 wire envelope (`TPV1 || nonce24 || ciphertext`).
pub fn seal_payload_b64(
    epoch_secret: &[u8; 32],
    thread_id: &str,
    mls_epoch: u64,
    message_id: &str,
    nonce24: [u8; 24],
    payload: &DecryptedPayload,
) -> Result<String, EnvelopeCryptoError> {
    let mut key = derive_epoch_key(epoch_secret, thread_id, mls_epoch)?;
    let aad = build_aad(thread_id, mls_epoch, message_id);
    let plaintext =
        serde_json::to_vec(payload).map_err(|e| EnvelopeCryptoError::Serialization(e.to_string()))?;

    let cipher = XChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce24),
            Payload {
                msg: &plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| EnvelopeCryptoError::EncryptFailed)?;
    key.zeroize();

    let mut wire = Vec::with_capacity(4 + 24 + ct.len());
    wire.extend_from_slice(ENVELOPE_MAGIC);
    wire.extend_from_slice(&nonce24);
    wire.extend_from_slice(&ct);
    Ok(B64.encode(wire))
}

/// Authenticates and decrypts a base64 wire envelope back into a `DecryptedPayload`.
pub fn open_payload_b64(
    epoch_secret: &[u8; 32],
    thread_id: &str,
    mls_epoch: u64,
    message_id: &str,
    ciphertext_b64: &str,
) -> Result<DecryptedPayload, EnvelopeCryptoError> {
    let wire = B64
        .decode(ciphertext_b64.trim())
        .map_err(|_| EnvelopeCryptoError::InvalidFormat)?;
    if wire.len() < 4 + 24 + 16 || &wire[..4] != ENVELOPE_MAGIC {
        return Err(EnvelopeCryptoError::InvalidFormat);
    }

    let nonce = XNonce::from_slice(&wire[4..28]);
    let ct = &wire[28..];
    let mut key = derive_epoch_key(epoch_secret, thread_id, mls_epoch)?;
    let aad = build_aad(thread_id, mls_epoch, message_id);

    let cipher = XChaCha20Poly1305::new((&key).into());
    let pt = cipher
        .decrypt(nonce, Payload { msg: ct, aad: &aad })
        .map_err(|_| EnvelopeCryptoError::DecryptFailed)?;
    key.zeroize();

    serde_json::from_slice(&pt).map_err(|e| EnvelopeCryptoError::Serialization(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_envelope_roundtrip_and_aad_binding() {
        let secret = derive_group_epoch_secret(b"shared-root", "grp_1", 3);
        let payload = DecryptedPayload {
            kind: MessageKind::Text,
            sender_name: "Alice".into(),
            body: "Segreto end-to-end".into(),
            media: None,
            reply_to_id: None,
        };
        let b64 = seal_payload_b64(&secret, "grp_1", 3, "msg_1", [0xAAu8; 24], &payload).unwrap();
        assert!(!b64.contains("Segreto"));

        let opened = open_payload_b64(&secret, "grp_1", 3, "msg_1", &b64).unwrap();
        assert_eq!(opened, payload);

        // Wrong thread_id / message_id / epoch fails AAD verification
        assert!(open_payload_b64(&secret, "grp_2", 3, "msg_1", &b64).is_err());
        assert!(open_payload_b64(&secret, "grp_1", 4, "msg_1", &b64).is_err());
        assert!(open_payload_b64(&secret, "grp_1", 3, "msg_2", &b64).is_err());
    }
}
