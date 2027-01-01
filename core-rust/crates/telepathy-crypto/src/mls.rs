//! OpenMLS (IETF RFC 9420) end-to-end encrypted group messaging engine.
//!
//! Models both 1:1 multi-device conversations and scalable groups uniformly
//! using TreeKEM (`MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519`).

use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use thiserror::Error;
use tls_codec::{Deserialize as TlsDeserialize, Serialize as TlsSerialize};

pub const TELEPATHY_CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

#[derive(Debug, Error)]
pub enum MlsError {
    #[error("key generation error: {0}")]
    KeyGen(String),
    #[error("group operation error: {0}")]
    Group(String),
    #[error("serialization error: {0}")]
    Codec(String),
    #[error("message processing error: {0}")]
    Process(String),
}

/// Device-bound MLS identity backed by OpenMLS RFC 9420 primitives.
pub struct MlsIdentity {
    pub user_id: String,
    pub credential_with_key: CredentialWithKey,
    pub signer: SignatureKeyPair,
    pub provider: OpenMlsRustCrypto,
}

impl MlsIdentity {
    /// Creates a new device identity with an Ed25519 signature keypair stored in the MLS provider.
    pub fn generate(user_id: impl Into<String>) -> Result<Self, MlsError> {
        let user_id = user_id.into();
        let provider = OpenMlsRustCrypto::default();
        let credential = BasicCredential::new(user_id.as_bytes().to_vec());
        let signer = SignatureKeyPair::new(TELEPATHY_CIPHERSUITE.signature_algorithm())
            .map_err(|e| MlsError::KeyGen(format!("{e:?}")))?;
        signer
            .store(provider.storage())
            .map_err(|e| MlsError::KeyGen(format!("{e:?}")))?;

        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.public().into(),
        };

        Ok(Self {
            user_id,
            credential_with_key,
            signer,
            provider,
        })
    }

    /// Returns raw public signing key bytes for Safety Number calculation.
    pub fn public_key_bytes(&self) -> &[u8] {
        self.signer.public()
    }

    /// Mints a serialized TLS-encoded KeyPackage ready to upload to the Delivery Service.
    pub fn generate_key_package_bytes(&self) -> Result<Vec<u8>, MlsError> {
        let kp_bundle = KeyPackage::builder()
            .build(
                TELEPATHY_CIPHERSUITE,
                &self.provider,
                &self.signer,
                self.credential_with_key.clone(),
            )
            .map_err(|e| MlsError::KeyGen(format!("{e:?}")))?;

        kp_bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("{e:?}")))
    }

    /// Creates a new MLS group (epoch 0) with ratchet tree extension enabled for offline welcomes.
    pub fn create_group(&self, group_id_bytes: &[u8]) -> Result<MlsGroup, MlsError> {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(TELEPATHY_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();
        MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &config,
            GroupId::from_slice(group_id_bytes),
            self.credential_with_key.clone(),
        )
        .map_err(|e| MlsError::Group(format!("{e:?}")))
    }

    /// Adds one or more member KeyPackages to a group, returning `(commit_bytes, welcome_bytes)`.
    pub fn add_members(
        &self,
        group: &mut MlsGroup,
        member_key_packages: &[Vec<u8>],
    ) -> Result<(Vec<u8>, Vec<u8>), MlsError> {
        let mut parsed = Vec::with_capacity(member_key_packages.len());
        for raw in member_key_packages {
            let kp_in = KeyPackageIn::tls_deserialize_exact(raw)
                .map_err(|e| MlsError::Codec(format!("{e:?}")))?;
            let kp = kp_in
                .validate(self.provider.crypto(), ProtocolVersion::Mls10)
                .map_err(|e| MlsError::Process(format!("{e:?}")))?;
            parsed.push(kp);
        }

        let (commit_out, welcome_out, _group_info) = group
            .add_members(&self.provider, &self.signer, &parsed)
            .map_err(|e| MlsError::Group(format!("{e:?}")))?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|e| MlsError::Group(format!("{e:?}")))?;

        let commit_bytes = commit_out
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("{e:?}")))?;
        let welcome_bytes = welcome_out
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("{e:?}")))?;
        Ok((commit_bytes, welcome_bytes))
    }

    /// Joins an existing MLS group from a serialized `Welcome` envelope.
    pub fn join_from_welcome(&self, welcome_bytes: &[u8]) -> Result<MlsGroup, MlsError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(welcome_bytes)
            .map_err(|e| MlsError::Codec(format!("{e:?}")))?;
        let welcome = match msg_in.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(MlsError::Process("expected MLS Welcome message".into())),
        };
        let join_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();
        let staged = StagedWelcome::new_from_welcome(&self.provider, &join_config, welcome, None)
            .map_err(|e| MlsError::Group(format!("{e:?}")))?;
        staged
            .into_group(&self.provider)
            .map_err(|e| MlsError::Group(format!("{e:?}")))
    }

    /// Encrypts an application message payload into an authenticated MLS ciphertext frame.
    pub fn encrypt_application(
        &self,
        group: &mut MlsGroup,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, MlsError> {
        let msg_out = group
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(|e| MlsError::Group(format!("{e:?}")))?;
        msg_out
            .tls_serialize_detached()
            .map_err(|e| MlsError::Codec(format!("{e:?}")))
    }

    /// Processes an incoming MLS message (application plaintext or epoch commit).
    pub fn process_incoming(
        &self,
        group: &mut MlsGroup,
        wire_bytes: &[u8],
    ) -> Result<Option<Vec<u8>>, MlsError> {
        let msg_in = MlsMessageIn::tls_deserialize_exact(wire_bytes)
            .map_err(|e| MlsError::Codec(format!("{e:?}")))?;
        let protocol_msg: ProtocolMessage = msg_in
            .try_into_protocol_message()
            .map_err(|e| MlsError::Process(format!("{e:?}")))?;

        let processed = group
            .process_message(&self.provider, protocol_msg)
            .map_err(|e| MlsError::Process(format!("{e:?}")))?;

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app_msg) => Ok(Some(app_msg.into_bytes())),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group
                    .merge_staged_commit(&self.provider, *staged)
                    .map_err(|e| MlsError::Group(format!("{e:?}")))?;
                Ok(None)
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                group
                    .store_pending_proposal(self.provider.storage(), *proposal)
                    .map_err(|e| MlsError::Group(format!("{e:?}")))?;
                Ok(None)
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                group
                    .store_pending_proposal(self.provider.storage(), *proposal)
                    .map_err(|e| MlsError::Group(format!("{e:?}")))?;
                Ok(None)
            }
            ProcessedMessageContent::OwnPendingCommit
            | ProcessedMessageContent::OwnPrivateMessage => Ok(None),
        }
    }

    /// Exports a 32-byte epoch-bound secret for SFrame real-time media encryption.
    pub fn export_sframe_secret(
        &self,
        group: &MlsGroup,
        call_id: &str,
    ) -> Result<[u8; 32], MlsError> {
        let secret = group
            .export_secret(
                self.provider.crypto(),
                "telepathy-sframe-v1",
                call_id.as_bytes(),
                32,
            )
            .map_err(|e| MlsError::Group(format!("{e:?}")))?;
        secret
            .as_slice()
            .try_into()
            .map_err(|_| MlsError::Group("exporter length mismatch".into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sframe::SFrameCryptor;

    #[test]
    fn openmls_group_encrypt_decrypt_and_sframe_export() {
        let alice = MlsIdentity::generate("alice@device1").unwrap();
        let bob = MlsIdentity::generate("bob@device1").unwrap();

        let bob_kp = bob.generate_key_package_bytes().unwrap();
        let mut alice_group = alice.create_group(b"thread-family-01").unwrap();
        let (_commit, welcome) = alice.add_members(&mut alice_group, &[bob_kp]).unwrap();
        let mut bob_group = bob.join_from_welcome(&welcome).unwrap();

        assert_eq!(alice_group.epoch().as_u64(), 1);
        assert_eq!(bob_group.epoch().as_u64(), 1);

        // E2EE application message roundtrip
        let ct = alice
            .encrypt_application(&mut alice_group, b"Ciao famiglia, video pronto!")
            .unwrap();
        let pt = bob.process_incoming(&mut bob_group, &ct).unwrap().unwrap();
        assert_eq!(pt, b"Ciao famiglia, video pronto!");

        // MLS -> SFrame epoch key export matches identically on both peers
        let alice_sframe_key = alice.export_sframe_secret(&alice_group, "call-42").unwrap();
        let bob_sframe_key = bob.export_sframe_secret(&bob_group, "call-42").unwrap();
        assert_eq!(alice_sframe_key, bob_sframe_key);

        let mut tx = SFrameCryptor::from_mls_secret(&alice_sframe_key, "call-42", 1).unwrap();
        let mut rx = SFrameCryptor::from_mls_secret(&bob_sframe_key, "call-42", 1).unwrap();
        let enc_frame = tx.encrypt_frame(b"vp9-keyframe", b"video-0").unwrap();
        assert_eq!(rx.decrypt_frame(&enc_frame, b"video-0").unwrap(), b"vp9-keyframe");
    }
}
