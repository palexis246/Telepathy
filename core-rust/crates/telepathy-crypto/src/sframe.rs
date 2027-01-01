//! Real-time media frame E2EE following SFrame (RFC 9605) principles.
//!
//! Keys are derived directly from an OpenMLS group epoch exporter secret
//! (`export_secret("telepathy-sframe-v1", call_id, 32)`), ensuring the SFU or
//! TURN relay only ever handles opaque ciphertext.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Error)]
pub enum SFrameError {
    #[error("key derivation failed")]
    KeyDerivation,
    #[error("frame encryption failed")]
    EncryptFailed,
    #[error("frame decryption or authentication failed")]
    DecryptFailed,
    #[error("malformed sframe header")]
    MalformedHeader,
    #[error("replayed or out-of-window frame counter: {0}")]
    ReplayDetected(u64),
    #[error("unknown key id: {0}")]
    UnknownKeyId(u64),
}

/// Compact RFC 9605-style SFrame header encoding (`kid` + monotonic `counter`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SFrameHeader {
    pub key_id: u64,
    pub counter: u64,
}

impl SFrameHeader {
    /// Encodes the header into compact bytes: `[config_byte | kid_bytes | ctr_bytes]`.
    pub fn encode(&self) -> Vec<u8> {
        let kid_bytes = minimal_be_bytes(self.key_id);
        let ctr_bytes = minimal_be_bytes(self.counter);
        // Layout: bit 7 = extended kid (1), bits 6..4 = (kid_len - 1), bit 3 = 0, bits 2..0 = (ctr_len - 1)
        let config = 0x80u8
            | (((kid_bytes.len() as u8 - 1) & 0x07) << 4)
            | ((ctr_bytes.len() as u8 - 1) & 0x07);
        let mut out = Vec::with_capacity(1 + kid_bytes.len() + ctr_bytes.len());
        out.push(config);
        out.extend_from_slice(&kid_bytes);
        out.extend_from_slice(&ctr_bytes);
        out
    }

    /// Decodes the header from the start of a frame, returning `(header, header_byte_len)`.
    pub fn decode(bytes: &[u8]) -> Result<(Self, usize), SFrameError> {
        let first = *bytes.first().ok_or(SFrameError::MalformedHeader)?;
        if (first & 0x80) == 0 {
            return Err(SFrameError::MalformedHeader);
        }
        let kid_len = (((first >> 4) & 0x07) as usize) + 1;
        let ctr_len = ((first & 0x07) as usize) + 1;
        let total = 1 + kid_len + ctr_len;
        if bytes.len() < total {
            return Err(SFrameError::MalformedHeader);
        }
        let key_id = decode_be_u64(&bytes[1..1 + kid_len]);
        let counter = decode_be_u64(&bytes[1 + kid_len..total]);
        Ok((Self { key_id, counter }, total))
    }
}

fn minimal_be_bytes(v: u64) -> Vec<u8> {
    if v == 0 {
        return vec![0];
    }
    let raw = v.to_be_bytes();
    let first_nz = raw.iter().position(|&b| b != 0).unwrap_or(7);
    raw[first_nz..].to_vec()
}

fn decode_be_u64(slice: &[u8]) -> u64 {
    let mut acc = 0u64;
    for &b in slice {
        acc = (acc << 8) | u64::from(b);
    }
    acc
}

/// Sliding replay protection window (64 frames wide).
#[derive(Debug, Default, Clone)]
struct ReplayWindow {
    max_seen: Option<u64>,
    bitmap: u64,
}

impl ReplayWindow {
    fn check_and_record(&mut self, ctr: u64) -> Result<(), SFrameError> {
        match self.max_seen {
            None => {
                self.max_seen = Some(ctr);
                self.bitmap = 1;
                Ok(())
            }
            Some(max) if ctr > max => {
                let shift = ctr - max;
                self.bitmap = if shift >= 64 {
                    1
                } else {
                    (self.bitmap << shift) | 1
                };
                self.max_seen = Some(ctr);
                Ok(())
            }
            Some(max) => {
                let diff = max - ctr;
                if diff >= 64 {
                    return Err(SFrameError::ReplayDetected(ctr));
                }
                let mask = 1u64 << diff;
                if (self.bitmap & mask) != 0 {
                    return Err(SFrameError::ReplayDetected(ctr));
                }
                self.bitmap |= mask;
                Ok(())
            }
        }
    }
}

/// Derived per-participant/epoch SFrame key material, zeroized automatically on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SFrameKeyMaterial {
    key_id: u64,
    key: [u8; 32],
    salt: [u8; 12],
}

impl SFrameKeyMaterial {
    /// Derives SFrame key + 96-bit salt from an MLS exported secret using HKDF-SHA256.
    pub fn derive_from_mls_exporter(
        mls_epoch_secret: &[u8],
        call_id: &str,
        key_id: u64,
    ) -> Result<Self, SFrameError> {
        let hk = Hkdf::<Sha256>::new(Some(b"telepathy-sframe-hkdf-v1"), mls_epoch_secret);

        let mut key_info = Vec::with_capacity(32 + call_id.len());
        key_info.extend_from_slice(b"SFrame 1.0 Secret key ");
        key_info.extend_from_slice(call_id.as_bytes());
        key_info.extend_from_slice(&key_id.to_be_bytes());

        let mut salt_info = Vec::with_capacity(32 + call_id.len());
        salt_info.extend_from_slice(b"SFrame 1.0 Secret salt ");
        salt_info.extend_from_slice(call_id.as_bytes());
        salt_info.extend_from_slice(&key_id.to_be_bytes());

        let mut key = [0u8; 32];
        let mut salt = [0u8; 12];
        hk.expand(&key_info, &mut key)
            .map_err(|_| SFrameError::KeyDerivation)?;
        hk.expand(&salt_info, &mut salt)
            .map_err(|_| SFrameError::KeyDerivation)?;

        Ok(Self { key_id, key, salt })
    }

    fn nonce_for_counter(&self, counter: u64) -> [u8; 12] {
        let mut nonce = self.salt;
        let ctr_bytes = counter.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= ctr_bytes[i];
        }
        nonce
    }
}

/// Stateful SFrame sender/receiver cryptor with monotonic counter, ratcheting, and replay defense.
pub struct SFrameCryptor {
    material: SFrameKeyMaterial,
    outbound_counter: u64,
    replay_window: ReplayWindow,
}

impl SFrameCryptor {
    pub fn from_mls_secret(
        mls_epoch_secret: &[u8],
        call_id: &str,
        key_id: u64,
    ) -> Result<Self, SFrameError> {
        let material = SFrameKeyMaterial::derive_from_mls_exporter(mls_epoch_secret, call_id, key_id)?;
        Ok(Self {
            material,
            outbound_counter: 0,
            replay_window: ReplayWindow::default(),
        })
    }

    pub fn key_id(&self) -> u64 {
        self.material.key_id
    }

    /// Ratchets the key material forward for an in-call epoch/key rotation without dropping media.
    pub fn ratchet(&mut self, next_key_id: u64, call_id: &str) -> Result<(), SFrameError> {
        let mut next_secret = [0u8; 32];
        let hk = Hkdf::<Sha256>::new(Some(b"telepathy-sframe-ratchet-v1"), &self.material.key);
        hk.expand(&next_key_id.to_be_bytes(), &mut next_secret)
            .map_err(|_| SFrameError::KeyDerivation)?;
        let next_mat = SFrameKeyMaterial::derive_from_mls_exporter(&next_secret, call_id, next_key_id)?;
        next_secret.zeroize();
        self.material = next_mat;
        self.outbound_counter = 0;
        self.replay_window = ReplayWindow::default();
        Ok(())
    }

    /// Encrypts one encoded audio/video frame, binding the SFrame header + optional metadata as AAD.
    pub fn encrypt_frame(
        &mut self,
        plaintext_frame: &[u8],
        extra_aad: &[u8],
    ) -> Result<Vec<u8>, SFrameError> {
        let ctr = self.outbound_counter;
        self.outbound_counter = self.outbound_counter.wrapping_add(1);

        let header = SFrameHeader {
            key_id: self.material.key_id,
            counter: ctr,
        };
        let header_bytes = header.encode();
        let mut aad = Vec::with_capacity(header_bytes.len() + extra_aad.len());
        aad.extend_from_slice(&header_bytes);
        aad.extend_from_slice(extra_aad);

        let cipher = ChaCha20Poly1305::new((&self.material.key).into());
        let nonce_bytes = self.material.nonce_for_counter(ctr);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext_frame,
                    aad: &aad,
                },
            )
            .map_err(|_| SFrameError::EncryptFailed)?;

        let mut frame = Vec::with_capacity(header_bytes.len() + ciphertext.len());
        frame.extend_from_slice(&header_bytes);
        frame.extend_from_slice(&ciphertext);
        Ok(frame)
    }

    /// Authenticates and decrypts an incoming SFrame packet, rejecting replays and tampered headers.
    pub fn decrypt_frame(
        &mut self,
        encrypted_frame: &[u8],
        extra_aad: &[u8],
    ) -> Result<Vec<u8>, SFrameError> {
        let (header, header_len) = SFrameHeader::decode(encrypted_frame)?;
        if header.key_id != self.material.key_id {
            return Err(SFrameError::UnknownKeyId(header.key_id));
        }

        let header_bytes = &encrypted_frame[..header_len];
        let ciphertext = &encrypted_frame[header_len..];

        let mut aad = Vec::with_capacity(header_bytes.len() + extra_aad.len());
        aad.extend_from_slice(header_bytes);
        aad.extend_from_slice(extra_aad);

        let cipher = ChaCha20Poly1305::new((&self.material.key).into());
        let nonce_bytes = self.material.nonce_for_counter(header.counter);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| SFrameError::DecryptFailed)?;

        // Update replay window only after AEAD authentication succeeds.
        self.replay_window.check_and_record(header.counter)?;
        Ok(plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sframe_encrypt_decrypt_and_replay_protection() {
        let secret = [0x42u8; 32];
        let mut sender = SFrameCryptor::from_mls_secret(&secret, "call-01", 7).unwrap();
        let mut receiver = SFrameCryptor::from_mls_secret(&secret, "call-01", 7).unwrap();

        let f0 = sender.encrypt_frame(b"opus-frame-0", b"track-audio").unwrap();
        let f1 = sender.encrypt_frame(b"opus-frame-1", b"track-audio").unwrap();

        // Out-of-order delivery within window succeeds
        assert_eq!(receiver.decrypt_frame(&f1, b"track-audio").unwrap(), b"opus-frame-1");
        assert_eq!(receiver.decrypt_frame(&f0, b"track-audio").unwrap(), b"opus-frame-0");

        // Replay rejected
        assert!(matches!(
            receiver.decrypt_frame(&f0, b"track-audio"),
            Err(SFrameError::ReplayDetected(0))
        ));

        // Tampered AAD rejected
        assert!(matches!(
            receiver.decrypt_frame(&f1, b"wrong-track"),
            Err(SFrameError::DecryptFailed)
        ));
    }

    #[test]
    fn sframe_ratchet_rotates_epoch_cleanly() {
        let secret = [0x99u8; 32];
        let mut sender = SFrameCryptor::from_mls_secret(&secret, "call-02", 1).unwrap();
        let mut receiver = SFrameCryptor::from_mls_secret(&secret, "call-02", 1).unwrap();

        sender.ratchet(2, "call-02").unwrap();
        receiver.ratchet(2, "call-02").unwrap();

        let packet = sender.encrypt_frame(b"h264-idr-frame", b"").unwrap();
        assert_eq!(receiver.decrypt_frame(&packet, b"").unwrap(), b"h264-idr-frame");
    }
}
