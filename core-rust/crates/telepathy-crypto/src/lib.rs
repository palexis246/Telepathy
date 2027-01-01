//! Cryptographic primitives for Telepathy:
//! - OpenMLS (RFC 9420) E2EE messaging and epoch exporter (`mls`)
//! - SFrame (RFC 9605) real-time media frame encryption (`sframe`)
//! - Single-object encrypted fragmented MP4 (fMP4) streaming pipeline (`media`)
//! - Human-verifiable safety numbers (`safety_number`)

pub mod envelope;
pub mod media;
#[cfg(feature = "mls-native")]
pub mod mls;
pub mod sframe;

use sha2::{Digest, Sha256};

/// Generates a deterministic 60-digit human-verifiable Safety Number (grouped in 12 blocks of 5)
/// from two or more identity public key byte slices (order-independent).
pub fn compute_safety_number(identities: &[&[u8]]) -> String {
    let mut sorted: Vec<&[u8]> = identities.to_vec();
    sorted.sort();

    let mut hasher = Sha256::new();
    hasher.update(b"telepathy-safety-number-v1");
    for id in sorted {
        hasher.update((id.len() as u32).to_be_bytes());
        hasher.update(id);
    }
    let digest = hasher.finalize();

    // Expand via iterated hashing into 12 groups of 5 decimal digits (60 digits total).
    let mut state = digest;
    let mut groups = Vec::with_capacity(12);
    for i in 0u8..12 {
        let mut h = Sha256::new();
        h.update(state);
        h.update([i]);
        state = h.finalize();
        let val = u32::from_be_bytes([state[0], state[1], state[2], state[3]]) % 100_000;
        groups.push(format!("{val:05}"));
    }
    groups.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safety_number_is_order_independent_and_60_digits() {
        let a = compute_safety_number(&[b"alice-pk", b"bob-pk"]);
        let b = compute_safety_number(&[b"bob-pk", b"alice-pk"]);
        assert_eq!(a, b);
        assert_eq!(a.split_whitespace().count(), 12);
        assert_eq!(a.replace(' ', "").len(), 60);
    }
}
