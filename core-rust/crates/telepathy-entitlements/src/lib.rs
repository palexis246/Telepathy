//! Open-Core tier/entitlement modeling, Ed25519 offline token verification,
//! and store-compliant platform feature flags.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use telepathy_protocol::{
    EntitlementCapabilities, EntitlementClaims, EntitlementTier, InstanceMode,
    PlatformFeatureFlags, SignedEntitlementToken,
};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum EntitlementError {
    #[error("invalid ed25519 key encoding: {0}")]
    InvalidKey(String),
    #[error("invalid signature encoding: {0}")]
    InvalidSignature(String),
    #[error("entitlement signature verification failed")]
    VerificationFailed,
    #[error("entitlement token expired at {expires_at_ms} (now {now_ms})")]
    Expired { expires_at_ms: i64, now_ms: i64 },
    #[error("serialization error: {0}")]
    Serialization(String),
}

/// Client distribution target used to govern App Store / Google Play compliance flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DistributionPlatform {
    Web,
    MacosDirect,
    Linux,
    Windows,
    IosAppStore,
    AndroidPlayStore,
    MacosAppStore,
}

/// Resolves capabilities for a tier under the configured instance mode.
///
/// In `InstanceMode::PrivateUnrestricted` (default for personal/family deployments),
/// every authenticated user receives unrestricted limits regardless of tier.
pub fn resolve_capabilities(
    tier: EntitlementTier,
    mode: InstanceMode,
) -> EntitlementCapabilities {
    if mode == InstanceMode::PrivateUnrestricted {
        return EntitlementCapabilities {
            max_attachment_mb: 2048,
            max_group_members: 10_000,
            max_video_bitrate_kbps: 12_000,
            max_linked_devices: 16,
            supporter_badge: matches!(
                tier,
                EntitlementTier::Supporter | EntitlementTier::Pro | EntitlementTier::Team
            ),
            unrestricted_instance: true,
        };
    }

    match tier {
        EntitlementTier::Community => EntitlementCapabilities {
            max_attachment_mb: 256,
            max_group_members: 250,
            max_video_bitrate_kbps: 4_000,
            max_linked_devices: 4,
            supporter_badge: false,
            unrestricted_instance: false,
        },
        EntitlementTier::Supporter => EntitlementCapabilities {
            max_attachment_mb: 512,
            max_group_members: 500,
            max_video_bitrate_kbps: 6_000,
            max_linked_devices: 6,
            supporter_badge: true,
            unrestricted_instance: false,
        },
        EntitlementTier::Pro => EntitlementCapabilities {
            max_attachment_mb: 2048,
            max_group_members: 2_000,
            max_video_bitrate_kbps: 10_000,
            max_linked_devices: 10,
            supporter_badge: true,
            unrestricted_instance: false,
        },
        EntitlementTier::Team => EntitlementCapabilities {
            max_attachment_mb: 4096,
            max_group_members: 10_000,
            max_video_bitrate_kbps: 12_000,
            max_linked_devices: 16,
            supporter_badge: true,
            unrestricted_instance: false,
        },
    }
}

/// Computes `PlatformFeatureFlags` ensuring external donation links default to OFF
/// on App Store / Google Play builds unless explicitly overridden for an approved region.
pub fn resolve_platform_flags(
    platform: DistributionPlatform,
    explicit_override: Option<bool>,
    support_url: impl Into<String>,
) -> PlatformFeatureFlags {
    let default_enabled = matches!(
        platform,
        DistributionPlatform::Web
            | DistributionPlatform::MacosDirect
            | DistributionPlatform::Linux
            | DistributionPlatform::Windows
    );
    let enable_external_donations = explicit_override.unwrap_or(default_enabled);

    PlatformFeatureFlags {
        enable_external_donations,
        support_url: support_url.into(),
    }
}

/// Canonical deterministic bytes signed by the backend.
fn canonical_claims_bytes(claims: &EntitlementClaims) -> Result<Vec<u8>, EntitlementError> {
    let mut out = b"telepathy-entitlement-v1:".to_vec();
    let json = serde_json::to_vec(claims)
        .map_err(|e| EntitlementError::Serialization(e.to_string()))?;
    out.extend_from_slice(&json);
    Ok(out)
}

/// Signs an entitlement token with a 32-byte Ed25519 private seed.
pub fn sign_entitlement(
    claims: EntitlementClaims,
    seed_b64: &str,
) -> Result<SignedEntitlementToken, EntitlementError> {
    let mut seed_bytes = B64
        .decode(seed_b64.trim())
        .map_err(|e| EntitlementError::InvalidKey(e.to_string()))?;
    if seed_bytes.len() != 32 {
        seed_bytes.zeroize();
        return Err(EntitlementError::InvalidKey(format!(
            "expected 32-byte seed, got {}",
            seed_bytes.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);
    seed_bytes.zeroize();

    let signing_key = SigningKey::from_bytes(&seed);
    seed.zeroize();

    let msg = canonical_claims_bytes(&claims)?;
    let sig = signing_key.sign(&msg);
    Ok(SignedEntitlementToken {
        claims,
        signature_b64: B64.encode(sig.to_bytes()),
    })
}

/// Derives the base64 public verifying key from a base64 32-byte private seed.
pub fn public_key_from_seed_b64(seed_b64: &str) -> Result<String, EntitlementError> {
    let mut seed_bytes = B64
        .decode(seed_b64.trim())
        .map_err(|e| EntitlementError::InvalidKey(e.to_string()))?;
    if seed_bytes.len() != 32 {
        seed_bytes.zeroize();
        return Err(EntitlementError::InvalidKey(format!(
            "expected 32-byte seed, got {}",
            seed_bytes.len()
        )));
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&seed_bytes);
    seed_bytes.zeroize();

    let signing_key = SigningKey::from_bytes(&seed);
    seed.zeroize();
    Ok(B64.encode(signing_key.verifying_key().to_bytes()))
}

/// Verifies a signed entitlement token offline using the server's base64 Ed25519 public key.
pub fn verify_entitlement<'a>(
    token: &'a SignedEntitlementToken,
    public_key_b64: &str,
    now_ms: i64,
    allow_expired_offline_grace: bool,
) -> Result<&'a EntitlementClaims, EntitlementError> {
    let pk_bytes = B64
        .decode(public_key_b64.trim())
        .map_err(|e| EntitlementError::InvalidKey(e.to_string()))?;
    let pk_arr: [u8; 32] = pk_bytes
        .try_into()
        .map_err(|_| EntitlementError::InvalidKey("expected 32-byte verifying key".into()))?;
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| EntitlementError::InvalidKey(e.to_string()))?;

    let sig_bytes = B64
        .decode(token.signature_b64.trim())
        .map_err(|e| EntitlementError::InvalidSignature(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| EntitlementError::InvalidSignature("expected 64-byte signature".into()))?;
    let signature = Signature::from_bytes(&sig_arr);

    let msg = canonical_claims_bytes(&token.claims)?;
    verifying_key
        .verify(&msg, &signature)
        .map_err(|_| EntitlementError::VerificationFailed)?;

    if !allow_expired_offline_grace && token.claims.expires_at_ms < now_ms {
        return Err(EntitlementError::Expired {
            expires_at_ms: token.claims.expires_at_ms,
            now_ms,
        });
    }

    Ok(&token.claims)
}

/// Evaluates whether an attachment upload size is permitted under active capabilities.
pub fn check_attachment_allowed(caps: &EntitlementCapabilities, size_bytes: u64) -> bool {
    let max_bytes = u64::from(caps.max_attachment_mb) * 1024 * 1024;
    size_bytes <= max_bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_instance_mode_is_unrestricted_for_community_tier() {
        let caps = resolve_capabilities(EntitlementTier::Community, InstanceMode::PrivateUnrestricted);
        assert!(caps.unrestricted_instance);
        assert_eq!(caps.max_attachment_mb, 2048);
        assert_eq!(caps.max_group_members, 10_000);
        assert!(!caps.supporter_badge);
    }

    #[test]
    fn open_core_tiers_scale_cleanly() {
        let community = resolve_capabilities(EntitlementTier::Community, InstanceMode::OpenCore);
        let supporter = resolve_capabilities(EntitlementTier::Supporter, InstanceMode::OpenCore);
        let pro = resolve_capabilities(EntitlementTier::Pro, InstanceMode::OpenCore);
        assert!(!community.supporter_badge);
        assert!(supporter.supporter_badge);
        assert!(pro.max_attachment_mb > supporter.max_attachment_mb);
        assert!(supporter.max_attachment_mb > community.max_attachment_mb);
    }

    #[test]
    fn store_flags_disable_external_donations_on_mobile_stores_by_default() {
        let ios = resolve_platform_flags(
            DistributionPlatform::IosAppStore,
            None,
            "https://github.com/sponsors/palexis246",
        );
        let android = resolve_platform_flags(
            DistributionPlatform::AndroidPlayStore,
            None,
            "https://github.com/sponsors/palexis246",
        );
        let web = resolve_platform_flags(
            DistributionPlatform::Web,
            None,
            "https://github.com/sponsors/palexis246",
        );
        assert!(!ios.enable_external_donations);
        assert!(!android.enable_external_donations);
        assert!(web.enable_external_donations);
    }

    #[test]
    fn ed25519_sign_and_offline_verify_roundtrip() {
        let seed_b64 = B64.encode([7u8; 32]);
        let pk_b64 = public_key_from_seed_b64(&seed_b64).unwrap();
        let claims = EntitlementClaims {
            user_id: "usr_alice".into(),
            tier: EntitlementTier::Supporter,
            instance_mode: InstanceMode::PrivateUnrestricted,
            capabilities: resolve_capabilities(
                EntitlementTier::Supporter,
                InstanceMode::PrivateUnrestricted,
            ),
            issued_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_086_400_000,
        };
        let token = sign_entitlement(claims, &seed_b64).unwrap();
        let verified = verify_entitlement(&token, &pk_b64, 1_700_000_050_000, false).unwrap();
        assert_eq!(verified.user_id, "usr_alice");
        assert!(verified.capabilities.supporter_badge);

        // Tampering invalidates signature
        let mut tampered = token.clone();
        tampered.claims.tier = EntitlementTier::Team;
        assert!(matches!(
            verify_entitlement(&tampered, &pk_b64, 1_700_000_050_000, false),
            Err(EntitlementError::VerificationFailed)
        ));

        // Expired token rejected unless offline grace enabled
        assert!(matches!(
            verify_entitlement(&token, &pk_b64, 1_700_090_000_000, false),
            Err(EntitlementError::Expired { .. })
        ));
        assert!(verify_entitlement(&token, &pk_b64, 1_700_090_000_000, true).is_ok());
    }
}
