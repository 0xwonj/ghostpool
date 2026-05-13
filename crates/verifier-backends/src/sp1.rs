//! SP1 verifier adapter and journal binding.
//!
//! Groth16 and PLONK proofs are verified through `sp1-verifier` under the
//! crate's `sp1` feature. Core and compressed modes remain fail-closed.

use std::time::Instant;

use alloy_primitives::{B256, keccak256};
use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_commitments::{CommitmentSuite, Keccak256WireV1};
use ghostpool_primitives::{
    AdmissionDomainId, CommitmentSuiteId, DEFAULT_ADMISSION_DOMAIN_ID, DEFAULT_ENCODING_ID,
    DEFAULT_FORK_RULESET_ID, DEFAULT_STATEMENT_ID, EncryptionBindingSuiteId, LeafProof,
    LeafPublicInputs, NullifierH2cSuiteId,
};
use ghostpool_proof_types::{
    ProgramIdentity, ProofBackendKind, ProofBackendManifest, ProofMode, RemoteProverProfile,
    SecurityProfile, TrustedSetupKind, VerifierIdentity, journal,
    proof_data::{ProofDataError, SP1_PROOF_ENVELOPE_ID, Sp1ProofEnvelope},
};
use ghostpool_verifier::{LeafVerifier, ProofReport, VerifyError, VerifyResult};

use crate::statement_limits::default_statement_limits_hash;

/// SP1 public-values journal domain.
pub const SP1_JOURNAL_DOMAIN: &[u8] = journal::SP1_JOURNAL_DOMAIN;
/// Verifier identity for this SP1 adapter.
pub const SP1_VERIFIER_ID: &[u8] = b"ghostpool-verifier-backends/sp1";
/// SP1 verifier crate/artifact version supported by this adapter.
pub const SP1_VERIFIER_SDK_VERSION: &str = "6.2.0";
/// Maximum accepted SP1 proof-envelope payload size.
pub const MAX_SP1_PROOF_ENVELOPE_BYTES: usize = 32 * 1024 * 1024;
const DOMAIN_SP1_CIRCUIT_VK_HASH: &[u8] = b"ghostpool/sp1-circuit-vk-hash/v1";

/// Expected verifier identity for this compiled SP1 adapter.
pub fn sp1_verifier_identity() -> VerifierIdentity {
    VerifierIdentity::new(SP1_VERIFIER_ID, env!("CARGO_PKG_VERSION"))
}

/// SP1 verifier adapter.
#[derive(Debug, Clone)]
pub struct Sp1Verifier {
    manifest: ProofBackendManifest,
}

impl Sp1Verifier {
    /// Create an SP1 verifier from a manifest.
    pub fn from_manifest(manifest: ProofBackendManifest) -> VerifyResult<Self> {
        manifest
            .validate_common_invariants()
            .map_err(VerifyError::ManifestMismatch)?;
        if !matches!(manifest.backend_kind, ProofBackendKind::Sp1) {
            return Err(VerifyError::ManifestMismatch(
                "SP1 verifier requires ProofBackendKind::Sp1".into(),
            ));
        }
        let expected_identity = sp1_verifier_identity();
        if manifest.verifier_identity != expected_identity {
            return Err(VerifyError::VerifierIdentityMismatch(format!(
                "expected {:?} version {}, got {:?} version {}",
                expected_identity.verifier_id,
                expected_identity.verifier_version,
                manifest.verifier_identity.verifier_id,
                manifest.verifier_identity.verifier_version
            )));
        }
        ensure_supported_sp1_manifest(&manifest)?;
        Ok(Self { manifest })
    }

    /// Expected GhostPool SP1 public-values journal.
    pub fn expected_journal(&self, inputs: &LeafPublicInputs) -> VerifyResult<Vec<u8>> {
        encode_sp1_journal(self.manifest(), inputs)
    }

    fn verify_snark(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
        started_at: Instant,
    ) -> VerifyResult<ProofReport> {
        let envelope = Sp1ProofEnvelope::decode(&proof.data, MAX_SP1_PROOF_ENVELOPE_BYTES)
            .map_err(map_proof_data_error)?;
        if envelope.proof_mode != self.manifest.proof_mode {
            return Err(VerifyError::UnsupportedProofFormat(format!(
                "SP1 envelope mode {:?} does not match manifest mode {:?}",
                envelope.proof_mode, self.manifest.proof_mode
            )));
        }

        let (manifest_sp1_version, program_vkey_hash) = match &self.manifest.program_identity {
            ProgramIdentity::Sp1 {
                sp1_version,
                program_vkey_hash,
                ..
            } => (sp1_version.as_str(), *program_vkey_hash),
            _ => {
                return Err(VerifyError::ManifestMismatch(
                    "SP1 verifier requires SP1 program identity".into(),
                ));
            }
        };
        if envelope.sp1_version != manifest_sp1_version {
            return Err(VerifyError::ManifestMismatch(format!(
                "SP1 envelope version {} does not match manifest version {}",
                envelope.sp1_version, manifest_sp1_version
            )));
        }

        check_sp1_journal(&self.manifest, inputs, envelope.public_values.as_ref())?;
        let vkey_hash = sp1_vkey_hash_string(program_vkey_hash);
        match self.manifest.proof_mode {
            ProofMode::Sp1Groth16 => {
                sp1_verifier::Groth16Verifier::verify(
                    envelope.proof_bytes.as_ref(),
                    envelope.public_values.as_ref(),
                    vkey_hash.as_str(),
                    &sp1_verifier::GROTH16_VK_BYTES,
                )
                .map_err(|_| VerifyError::InvalidProof)?;
            }
            ProofMode::Sp1Plonk => {
                sp1_verifier::PlonkVerifier::verify(
                    envelope.proof_bytes.as_ref(),
                    envelope.public_values.as_ref(),
                    vkey_hash.as_str(),
                    &sp1_verifier::PLONK_VK_BYTES,
                )
                .map_err(|_| VerifyError::InvalidProof)?;
            }
            _ => {
                return Err(VerifyError::UnsupportedProofFormat(format!(
                    "SP1 mode {:?} is not wired for admission verification",
                    self.manifest.proof_mode
                )));
            }
        }

        ProofReport::new(&self.manifest, proof, inputs, started_at.elapsed())
    }
}

#[async_trait]
impl LeafVerifier for Sp1Verifier {
    fn manifest(&self) -> &ProofBackendManifest {
        &self.manifest
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        let started_at = Instant::now();
        let expected_protocol_hash = self.protocol_hash()?;
        if inputs.protocol_hash != expected_protocol_hash {
            return Err(VerifyError::ProtocolHashMismatch {
                expected: expected_protocol_hash,
                got: inputs.protocol_hash,
            });
        }

        match self.manifest.proof_mode {
            ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk => {
                self.verify_snark(proof, inputs, started_at)
            }
            ProofMode::Sp1Core | ProofMode::Sp1Compressed => {
                Err(VerifyError::UnsupportedProofFormat(format!(
                    "SP1 mode {:?} is not supported for GhostPool admission",
                    self.manifest.proof_mode
                )))
            }
            _ => Err(VerifyError::UnsupportedProofFormat(format!(
                "SP1 verifier cannot handle proof mode {:?}",
                self.manifest.proof_mode
            ))),
        }
    }
}

/// Build the expected SP1 public-values journal for the configured manifest.
pub fn encode_sp1_journal(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
) -> VerifyResult<Vec<u8>> {
    journal::encode_sp1_journal(manifest, inputs).map_err(map_journal_error)
}

/// Check an SP1 journal against expected GhostPool public inputs.
pub fn check_sp1_journal(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
    journal: &[u8],
) -> VerifyResult<()> {
    journal::check_sp1_journal(manifest, inputs, journal).map_err(map_journal_error)
}

fn map_journal_error(error: journal::JournalError) -> VerifyError {
    match error {
        journal::JournalError::ProtocolHashMismatch { expected, got } => {
            VerifyError::ProtocolHashMismatch { expected, got }
        }
        journal::JournalError::JournalMismatch { backend } => {
            VerifyError::PublicInputMismatch(format!("{backend} public-values journal mismatch"))
        }
        journal::JournalError::BackendMismatch { expected } => {
            VerifyError::PublicInputMismatch(format!("{expected} journal manifest mismatch"))
        }
        _ => VerifyError::PublicInputMismatch("unknown SP1 journal error".into()),
    }
}

fn map_proof_data_error(error: ProofDataError) -> VerifyError {
    match error {
        ProofDataError::InvalidProofMode => {
            VerifyError::UnsupportedProofFormat("invalid SP1 proof-envelope mode".into())
        }
        ProofDataError::SizeLimit { len, max } => VerifyError::MalformedProof(format!(
            "SP1 proof envelope exceeds size limit: len={len}, max={max}"
        )),
        ProofDataError::SerializationIdMismatch => VerifyError::MalformedProof(
            "SP1 proof envelope serialization id does not match manifest".into(),
        ),
        ProofDataError::Truncated => {
            VerifyError::MalformedProof("SP1 proof envelope is truncated".into())
        }
        ProofDataError::TrailingBytes => {
            VerifyError::MalformedProof("SP1 proof envelope has trailing bytes".into())
        }
        ProofDataError::EmptyField(field) => {
            VerifyError::MalformedProof(format!("SP1 proof envelope field {field} is empty"))
        }
        _ => VerifyError::MalformedProof("unknown SP1 proof envelope error".into()),
    }
}

fn sp1_vkey_hash_string(program_vkey_hash: alloy_primitives::B256) -> String {
    program_vkey_hash.to_string()
}

fn ensure_supported_sp1_manifest(manifest: &ProofBackendManifest) -> VerifyResult<()> {
    let ProgramIdentity::Sp1 {
        sp1_version,
        circuit_vk_hash,
        ..
    } = &manifest.program_identity
    else {
        return Err(VerifyError::ManifestMismatch(
            "SP1 verifier requires SP1 program identity".into(),
        ));
    };
    if sp1_version != SP1_VERIFIER_SDK_VERSION {
        return Err(VerifyError::ManifestMismatch(format!(
            "SP1 verifier supports SDK/artifact version {SP1_VERIFIER_SDK_VERSION}, got {sp1_version}"
        )));
    }
    let expected_circuit_vk_hash = sp1_circuit_vk_hash(&manifest.proof_mode);
    if *circuit_vk_hash != expected_circuit_vk_hash {
        return Err(VerifyError::ManifestMismatch(format!(
            "SP1 circuit verifier-key hash mismatch: expected {expected_circuit_vk_hash:?}, got {circuit_vk_hash:?}"
        )));
    }
    Ok(())
}

/// Manifest-pinned hash of the embedded SP1 circuit verifier key for a proof mode.
pub fn sp1_circuit_vk_hash(proof_mode: &ProofMode) -> Option<B256> {
    let vk_bytes = sp1_circuit_vk_bytes(proof_mode)?;
    let mut input = Vec::new();
    input.extend_from_slice(DOMAIN_SP1_CIRCUIT_VK_HASH);
    input.extend_from_slice(sp1_mode_label(proof_mode));
    input.extend_from_slice(vk_bytes);
    Some(keccak256(input))
}

fn sp1_circuit_vk_bytes(proof_mode: &ProofMode) -> Option<&'static [u8]> {
    match proof_mode {
        ProofMode::Sp1Groth16 => Some(&sp1_verifier::GROTH16_VK_BYTES),
        ProofMode::Sp1Plonk => Some(&sp1_verifier::PLONK_VK_BYTES),
        _ => None,
    }
}

fn sp1_mode_label(proof_mode: &ProofMode) -> &'static [u8] {
    match proof_mode {
        ProofMode::Sp1Groth16 => b"sp1-groth16",
        ProofMode::Sp1Plonk => b"sp1-plonk",
        ProofMode::Sp1Core => b"sp1-core",
        ProofMode::Sp1Compressed => b"sp1-compressed",
        _ => b"sp1-unsupported",
    }
}

/// Build a manifest for an SP1 verifier.
pub fn sp1_manifest(
    proof_mode: ProofMode,
    guest_elf_hash: B256,
    program_vkey_hash: B256,
) -> ProofBackendManifest {
    sp1_manifest_for_domain(
        proof_mode,
        guest_elf_hash,
        program_vkey_hash,
        Bytes::from_static(DEFAULT_FORK_RULESET_ID),
        DEFAULT_ADMISSION_DOMAIN_ID,
    )
}

/// Build a manifest for an SP1 verifier with deployment domain data.
pub fn sp1_manifest_for_domain(
    proof_mode: ProofMode,
    guest_elf_hash: B256,
    program_vkey_hash: B256,
    fork_ruleset_id: Bytes,
    admission_domain_id: AdmissionDomainId,
) -> ProofBackendManifest {
    let trusted_setup = match proof_mode {
        ProofMode::Sp1Groth16 => TrustedSetupKind::CircuitSpecific,
        ProofMode::Sp1Plonk => TrustedSetupKind::Universal,
        _ => TrustedSetupKind::None,
    };
    let zero_knowledge = matches!(proof_mode, ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk);
    let snark_mode = matches!(proof_mode, ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk);
    let admission_eligible = false;
    let circuit_vk_hash = sp1_circuit_vk_hash(&proof_mode);
    ProofBackendManifest {
        schema_version: ghostpool_proof_types::PROOF_BACKEND_MANIFEST_SCHEMA_VERSION,
        backend_kind: ProofBackendKind::Sp1,
        proof_mode,
        statement_id: Bytes::from_static(DEFAULT_STATEMENT_ID),
        protocol_version: ghostpool_primitives::PROTOCOL_VERSION,
        public_input_encoding_id: Bytes::from_static(DEFAULT_ENCODING_ID),
        public_input_encoding_hash: Keccak256WireV1.leaf_public_input_encoding_hash(),
        commitment_suite_id: CommitmentSuiteId::default(),
        nullifier_h2c_suite_id: NullifierH2cSuiteId::default(),
        encryption_binding_suite_id: EncryptionBindingSuiteId::default(),
        fork_ruleset_id,
        admission_domain_id,
        program_identity: ProgramIdentity::Sp1 {
            sp1_version: SP1_VERIFIER_SDK_VERSION.into(),
            guest_elf_hash,
            program_vkey_hash,
            circuit_vk_hash,
        },
        verifier_identity: sp1_verifier_identity(),
        proof_serialization_id: Bytes::from_static(SP1_PROOF_ENVELOPE_ID),
        statement_limits_hash: default_statement_limits_hash(),
        security: SecurityProfile {
            admission_eligible,
            zero_knowledge,
            private_witness_to_validator: false,
            trusted_setup,
            remote_prover: RemoteProverProfile::Unknown,
            dev_or_fake_modes_disabled: true,
            assumptions: if snark_mode {
                "SP1 Groth16/PLONK verification through sp1-verifier; program verifying-key hash and circuit verifier-key hash are manifest-pinned; encryption binding is fail-closed until the guest implements the full native relation".into()
            } else {
                "SP1 core/compressed modes are fail-closed for GhostPool admission".into()
            },
        },
        notes: Some(
            "SP1 verifier manifest with GhostPool proof envelope and journal binding".into(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};
    use ghostpool_primitives::{
        ChainAnchor, CiphertextCommitment, NullifierIndex, PayloadCommitment, ProtocolHash,
        PublicMetaCommitment, TxCommit,
    };

    fn inputs(protocol_hash: ProtocolHash) -> LeafPublicInputs {
        LeafPublicInputs::new(
            NullifierIndex::from_raw(B256::repeat_byte(0x01)),
            PayloadCommitment::from_raw(B256::repeat_byte(0x02)),
            CiphertextCommitment::from_raw(B256::repeat_byte(0x03)),
            PublicMetaCommitment::from_raw(B256::repeat_byte(0x04)),
            TxCommit::from_raw(B256::repeat_byte(0x05)),
            ChainAnchor::new(
                B256::repeat_byte(0x06),
                1,
                B256::repeat_byte(0x07),
                U256::from(8),
            ),
            1,
            protocol_hash,
            1,
        )
    }

    #[test]
    fn sp1_journal_matches_expected_inputs() {
        let manifest = sp1_manifest(
            ProofMode::Sp1Plonk,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let journal = encode_sp1_journal(&manifest, &inputs).unwrap();

        check_sp1_journal(&manifest, &inputs, &journal).unwrap();
    }

    #[test]
    fn sp1_journal_mismatch_rejects() {
        let manifest = sp1_manifest(
            ProofMode::Sp1Compressed,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let mut journal = encode_sp1_journal(&manifest, &inputs).unwrap();
        *journal.last_mut().unwrap() ^= 1;

        assert!(matches!(
            check_sp1_journal(&manifest, &inputs, &journal),
            Err(VerifyError::PublicInputMismatch(_))
        ));
    }

    #[tokio::test]
    async fn sp1_core_and_compressed_verifiers_fail_closed() {
        for mode in [ProofMode::Sp1Core, ProofMode::Sp1Compressed] {
            let manifest = sp1_manifest(mode, B256::repeat_byte(0x11), B256::repeat_byte(0x22));
            let inputs = inputs(manifest.protocol_hash().unwrap());
            let verifier = Sp1Verifier::from_manifest(manifest).unwrap();
            let err = verifier
                .verify(&LeafProof::new(vec![0u8; 32]), &inputs)
                .await
                .unwrap_err();

            assert!(matches!(err, VerifyError::UnsupportedProofFormat(_)));
        }
    }

    #[tokio::test]
    async fn sp1_verifier_rejects_malformed_envelope() {
        let manifest = sp1_manifest(
            ProofMode::Sp1Plonk,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let verifier = Sp1Verifier::from_manifest(manifest).unwrap();
        let err = verifier
            .verify(&LeafProof::new(vec![0u8]), &inputs)
            .await
            .unwrap_err();

        assert!(matches!(err, VerifyError::MalformedProof(_)));
    }

    #[tokio::test]
    async fn sp1_verifier_rejects_public_values_mismatch_before_sdk() {
        let manifest = sp1_manifest(
            ProofMode::Sp1Groth16,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let proof = Sp1ProofEnvelope {
            proof_mode: ProofMode::Sp1Groth16,
            sp1_version: SP1_VERIFIER_SDK_VERSION.into(),
            proof_bytes: Bytes::from_static(b"not a real proof"),
            public_values: Bytes::from_static(b"wrong journal"),
            provenance_metadata: None,
        };
        let verifier = Sp1Verifier::from_manifest(manifest).unwrap();
        let err = verifier
            .verify(&LeafProof::new(proof.encode()), &inputs)
            .await
            .unwrap_err();

        assert!(matches!(err, VerifyError::PublicInputMismatch(_)));
    }

    #[tokio::test]
    async fn sp1_verifier_reaches_sdk_for_matching_fake_snark_envelope() {
        let manifest = sp1_manifest(
            ProofMode::Sp1Plonk,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let proof = Sp1ProofEnvelope {
            proof_mode: ProofMode::Sp1Plonk,
            sp1_version: SP1_VERIFIER_SDK_VERSION.into(),
            proof_bytes: Bytes::from_static(b"not a real proof"),
            public_values: Bytes::from(encode_sp1_journal(&manifest, &inputs).unwrap()),
            provenance_metadata: None,
        };
        let verifier = Sp1Verifier::from_manifest(manifest).unwrap();
        let err = verifier
            .verify(&LeafProof::new(proof.encode()), &inputs)
            .await
            .unwrap_err();

        assert!(matches!(err, VerifyError::InvalidProof));
    }

    #[test]
    fn sp1_verifier_rejects_wrong_verifier_identity() {
        let mut manifest = sp1_manifest(
            ProofMode::Sp1Compressed,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );
        manifest.verifier_identity = VerifierIdentity::new("other/sp1", env!("CARGO_PKG_VERSION"));

        let err = Sp1Verifier::from_manifest(manifest).unwrap_err();
        assert!(matches!(err, VerifyError::VerifierIdentityMismatch(_)));
    }

    #[test]
    fn sp1_verifier_rejects_wrong_sp1_version() {
        let mut manifest = sp1_manifest(
            ProofMode::Sp1Plonk,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );
        let ProgramIdentity::Sp1 { sp1_version, .. } = &mut manifest.program_identity else {
            panic!("expected SP1 identity");
        };
        *sp1_version = "6.0.0".into();

        let err = Sp1Verifier::from_manifest(manifest).unwrap_err();
        assert!(matches!(err, VerifyError::ManifestMismatch(_)));
    }

    #[test]
    fn sp1_verifier_rejects_wrong_circuit_vk_hash() {
        let mut manifest = sp1_manifest(
            ProofMode::Sp1Groth16,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );
        let ProgramIdentity::Sp1 {
            circuit_vk_hash, ..
        } = &mut manifest.program_identity
        else {
            panic!("expected SP1 identity");
        };
        *circuit_vk_hash = Some(B256::repeat_byte(0x44));

        let err = Sp1Verifier::from_manifest(manifest).unwrap_err();
        assert!(matches!(err, VerifyError::ManifestMismatch(_)));
    }

    #[test]
    fn sp1_snark_manifest_is_non_admission_until_full_relation_is_implemented() {
        let manifest = sp1_manifest(
            ProofMode::Sp1Groth16,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );

        assert!(!manifest.security.admission_eligible);
        assert!(manifest.security.zero_knowledge);
        assert_ne!(manifest.statement_limits_hash, B256::ZERO);
        assert!(
            manifest
                .security
                .assumptions
                .contains("encryption binding is fail-closed")
        );
        Sp1Verifier::from_manifest(manifest).unwrap();
    }
}
