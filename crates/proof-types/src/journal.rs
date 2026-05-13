//! Backend public-output journal encoding.
//!
//! zkVM guests, prover fixtures, and verifier adapters must agree on these
//! bytes. Keep this module SDK-free so it can be reused outside validator
//! builds.

use alloy_primitives::B256;
use ghostpool_commitments::CommitmentError;
use ghostpool_primitives::{LeafPublicInputs, ProtocolHash, encode_b256, encode_bytes};
use thiserror::Error;

use crate::{ProgramIdentity, ProofBackendKind, ProofBackendManifest, ProofMode};

/// SP1 public-values journal domain.
pub const SP1_JOURNAL_DOMAIN: &[u8] = b"ghostpool/sp1-journal/v1";
/// RISC Zero journal domain.
pub const RISC0_JOURNAL_DOMAIN: &[u8] = b"ghostpool/risc0-journal/v1";

/// Errors from backend journal encoding and checking.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum JournalError {
    /// Public inputs were built for a different manifest-derived protocol hash.
    #[error("protocol hash mismatch: expected {expected}, got {got}")]
    ProtocolHashMismatch {
        /// Expected manifest-derived protocol hash.
        expected: ProtocolHash,
        /// Protocol hash carried in public inputs.
        got: ProtocolHash,
    },

    /// Backend public output did not match the expected GhostPool journal.
    #[error("{backend} journal mismatch")]
    JournalMismatch {
        /// Backend label.
        backend: &'static str,
    },

    /// The manifest backend family or proof mode does not match the requested journal.
    #[error("{expected} journal requires a matching backend kind and proof mode")]
    BackendMismatch {
        /// Expected backend label.
        expected: &'static str,
    },

    /// Commitment suite declared by the manifest is not supported.
    #[error(transparent)]
    Commitment(#[from] CommitmentError),
}

/// Build the expected SP1 public-values journal for a manifest and public inputs.
pub fn encode_sp1_journal(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
) -> Result<Vec<u8>, JournalError> {
    ensure_sp1_manifest(manifest)?;
    encode_backend_journal(SP1_JOURNAL_DOMAIN, manifest, inputs)
}

/// Build the expected RISC Zero journal for a manifest and public inputs.
pub fn encode_risc0_journal(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
) -> Result<Vec<u8>, JournalError> {
    ensure_risc0_manifest(manifest)?;
    encode_backend_journal(RISC0_JOURNAL_DOMAIN, manifest, inputs)
}

/// Check an SP1 public-values journal against expected GhostPool public inputs.
pub fn check_sp1_journal(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
    journal: &[u8],
) -> Result<(), JournalError> {
    check_backend_journal("SP1", encode_sp1_journal(manifest, inputs)?, journal)
}

/// Check a RISC Zero journal against expected GhostPool public inputs.
pub fn check_risc0_journal(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
    journal: &[u8],
) -> Result<(), JournalError> {
    check_backend_journal(
        "RISC Zero",
        encode_risc0_journal(manifest, inputs)?,
        journal,
    )
}

fn encode_backend_journal(
    domain: &[u8],
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
) -> Result<Vec<u8>, JournalError> {
    let expected = manifest.protocol_hash()?;
    if inputs.protocol_hash != expected {
        return Err(JournalError::ProtocolHashMismatch {
            expected,
            got: inputs.protocol_hash,
        });
    }

    let mut out = Vec::new();
    out.extend_from_slice(domain);
    encode_bytes(&mut out, &manifest.statement_id);
    encode_b256(&mut out, manifest.public_input_encoding_hash);
    encode_b256(&mut out, manifest.leaf_public_inputs_hash(inputs)?);
    encode_b256(&mut out, manifest.protocol_hash()?.into_inner());
    Ok(out)
}

fn check_backend_journal(
    backend: &'static str,
    expected: Vec<u8>,
    got: &[u8],
) -> Result<(), JournalError> {
    if got == expected {
        Ok(())
    } else {
        Err(JournalError::JournalMismatch { backend })
    }
}

fn ensure_sp1_manifest(manifest: &ProofBackendManifest) -> Result<(), JournalError> {
    if matches!(manifest.backend_kind, ProofBackendKind::Sp1)
        && matches!(
            manifest.proof_mode,
            ProofMode::Sp1Core
                | ProofMode::Sp1Compressed
                | ProofMode::Sp1Groth16
                | ProofMode::Sp1Plonk
        )
    {
        Ok(())
    } else {
        Err(JournalError::BackendMismatch { expected: "SP1" })
    }
}

fn ensure_risc0_manifest(manifest: &ProofBackendManifest) -> Result<(), JournalError> {
    if matches!(manifest.backend_kind, ProofBackendKind::Risc0)
        && matches!(
            manifest.proof_mode,
            ProofMode::Risc0Composite | ProofMode::Risc0Succinct | ProofMode::Risc0Groth16
        )
        && matches!(
            &manifest.program_identity,
            ProgramIdentity::Risc0 {
                journal_schema_hash,
                ..
            } if *journal_schema_hash == backend_journal_schema_hash(RISC0_JOURNAL_DOMAIN)
        )
    {
        Ok(())
    } else {
        Err(JournalError::BackendMismatch {
            expected: "RISC Zero",
        })
    }
}

/// Deterministic hash of the GhostPool backend journal schema.
pub fn backend_journal_schema_hash(domain: &[u8]) -> B256 {
    use alloy_primitives::keccak256;

    let mut input = Vec::new();
    input.extend_from_slice(b"ghostpool/backend-journal-schema/v1");
    input.extend_from_slice(domain);
    input.extend_from_slice(b"statement_id:bytes");
    input.extend_from_slice(b"public_input_encoding_hash:b256");
    input.extend_from_slice(b"leaf_public_inputs_hash:b256");
    input.extend_from_slice(b"protocol_hash:b256");
    keccak256(input)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, U256};
    use bytes::Bytes;
    use ghostpool_commitments::{CommitmentSuite, Keccak256WireV1};
    use ghostpool_primitives::{
        AdmissionDomainId, ChainAnchor, CiphertextCommitment, CommitmentSuiteId,
        DEFAULT_ADMISSION_DOMAIN_ID, DEFAULT_ENCODING_ID, DEFAULT_FORK_RULESET_ID,
        DEFAULT_STATEMENT_ID, EncryptionBindingSuiteId, NullifierH2cSuiteId, NullifierIndex,
        PayloadCommitment, ProtocolHash, PublicMetaCommitment, TxCommit,
    };

    use crate::{
        ProgramIdentity, ProofBackendKind, ProofBackendManifest, ProofMode, RemoteProverProfile,
        SecurityProfile, TrustedSetupKind, VerifierIdentity,
        proof_data::{RISC0_RECEIPT_ENVELOPE_ID, SP1_PROOF_ENVELOPE_ID},
    };

    use super::*;

    fn sp1_manifest(admission_domain_id: AdmissionDomainId) -> ProofBackendManifest {
        ProofBackendManifest {
            schema_version: crate::PROOF_BACKEND_MANIFEST_SCHEMA_VERSION,
            backend_kind: ProofBackendKind::Sp1,
            proof_mode: ProofMode::Sp1Plonk,
            statement_id: Bytes::from_static(DEFAULT_STATEMENT_ID),
            protocol_version: ghostpool_primitives::PROTOCOL_VERSION,
            public_input_encoding_id: Bytes::from_static(DEFAULT_ENCODING_ID),
            public_input_encoding_hash: Keccak256WireV1.leaf_public_input_encoding_hash(),
            commitment_suite_id: CommitmentSuiteId::default(),
            nullifier_h2c_suite_id: NullifierH2cSuiteId::default(),
            encryption_binding_suite_id: EncryptionBindingSuiteId::default(),
            fork_ruleset_id: Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            admission_domain_id,
            program_identity: ProgramIdentity::Sp1 {
                sp1_version: "6.1.0".into(),
                guest_elf_hash: B256::repeat_byte(0x11),
                program_vkey_hash: B256::repeat_byte(0x22),
                circuit_vk_hash: Some(B256::repeat_byte(0x33)),
            },
            verifier_identity: VerifierIdentity::new("test/sp1", "0.1.0"),
            proof_serialization_id: Bytes::from_static(SP1_PROOF_ENVELOPE_ID),
            statement_limits_hash: B256::repeat_byte(0x44),
            security: SecurityProfile {
                admission_eligible: false,
                zero_knowledge: true,
                private_witness_to_validator: false,
                trusted_setup: TrustedSetupKind::Universal,
                remote_prover: RemoteProverProfile::Unknown,
                dev_or_fake_modes_disabled: true,
                assumptions: "test".into(),
            },
            notes: None,
        }
    }

    fn risc0_manifest() -> ProofBackendManifest {
        ProofBackendManifest {
            schema_version: crate::PROOF_BACKEND_MANIFEST_SCHEMA_VERSION,
            backend_kind: ProofBackendKind::Risc0,
            proof_mode: ProofMode::Risc0Succinct,
            statement_id: Bytes::from_static(DEFAULT_STATEMENT_ID),
            protocol_version: ghostpool_primitives::PROTOCOL_VERSION,
            public_input_encoding_id: Bytes::from_static(DEFAULT_ENCODING_ID),
            public_input_encoding_hash: Keccak256WireV1.leaf_public_input_encoding_hash(),
            commitment_suite_id: CommitmentSuiteId::default(),
            nullifier_h2c_suite_id: NullifierH2cSuiteId::default(),
            encryption_binding_suite_id: EncryptionBindingSuiteId::default(),
            fork_ruleset_id: Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            admission_domain_id: DEFAULT_ADMISSION_DOMAIN_ID,
            program_identity: ProgramIdentity::Risc0 {
                risc0_zkvm_version: "3.0.5".into(),
                guest_image_id: B256::repeat_byte(0x11),
                guest_elf_hash: B256::repeat_byte(0x22),
                journal_schema_hash: backend_journal_schema_hash(RISC0_JOURNAL_DOMAIN),
                verifier_parameters_digest: None,
            },
            verifier_identity: VerifierIdentity::new("test/risc0", "0.1.0"),
            proof_serialization_id: Bytes::from_static(RISC0_RECEIPT_ENVELOPE_ID),
            statement_limits_hash: B256::repeat_byte(0x44),
            security: SecurityProfile {
                admission_eligible: false,
                zero_knowledge: true,
                private_witness_to_validator: false,
                trusted_setup: TrustedSetupKind::None,
                remote_prover: RemoteProverProfile::Unknown,
                dev_or_fake_modes_disabled: true,
                assumptions: "test".into(),
            },
            notes: None,
        }
    }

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

    fn expected_journal_bytes(
        domain: &[u8],
        manifest: &ProofBackendManifest,
        inputs: &LeafPublicInputs,
    ) -> Vec<u8> {
        let mut expected = Vec::new();
        expected.extend_from_slice(domain);
        expected.extend_from_slice(&(manifest.statement_id.len() as u32).to_be_bytes());
        expected.extend_from_slice(&manifest.statement_id);
        expected.extend_from_slice(manifest.public_input_encoding_hash.as_slice());
        expected.extend_from_slice(manifest.leaf_public_inputs_hash(inputs).unwrap().as_slice());
        expected.extend_from_slice(manifest.protocol_hash().unwrap().as_slice());
        expected
    }

    #[test]
    fn sp1_journal_matches_explicit_golden_layout() {
        let manifest = sp1_manifest(DEFAULT_ADMISSION_DOMAIN_ID);
        manifest.validate_common_invariants().unwrap();
        let inputs = inputs(manifest.protocol_hash().unwrap());

        assert_eq!(
            encode_sp1_journal(&manifest, &inputs).unwrap(),
            expected_journal_bytes(SP1_JOURNAL_DOMAIN, &manifest, &inputs)
        );
    }

    #[test]
    fn risc0_journal_matches_explicit_golden_layout() {
        let manifest = risc0_manifest();
        manifest.validate_common_invariants().unwrap();
        let inputs = inputs(manifest.protocol_hash().unwrap());

        assert_eq!(
            encode_risc0_journal(&manifest, &inputs).unwrap(),
            expected_journal_bytes(RISC0_JOURNAL_DOMAIN, &manifest, &inputs)
        );
    }

    #[test]
    fn journal_changes_when_public_inputs_change() {
        let manifest = sp1_manifest(DEFAULT_ADMISSION_DOMAIN_ID);
        let inputs_a = inputs(manifest.protocol_hash().unwrap());
        let mut inputs_b = inputs_a.clone();
        inputs_b.nullifier = NullifierIndex::from_raw(B256::repeat_byte(0xaa));

        assert_ne!(
            encode_sp1_journal(&manifest, &inputs_a).unwrap(),
            encode_sp1_journal(&manifest, &inputs_b).unwrap()
        );
    }

    #[test]
    fn journal_changes_when_protocol_binding_changes() {
        let manifest_a = sp1_manifest(DEFAULT_ADMISSION_DOMAIN_ID);
        let manifest_b = sp1_manifest(AdmissionDomainId::from_raw(B256::repeat_byte(0x99)));
        let inputs_a = inputs(manifest_a.protocol_hash().unwrap());
        let inputs_b = inputs(manifest_b.protocol_hash().unwrap());

        assert_ne!(
            encode_sp1_journal(&manifest_a, &inputs_a).unwrap(),
            encode_sp1_journal(&manifest_b, &inputs_b).unwrap()
        );
    }

    #[test]
    fn protocol_hash_mismatch_rejects_before_encoding() {
        let manifest_a = sp1_manifest(DEFAULT_ADMISSION_DOMAIN_ID);
        let manifest_b = sp1_manifest(AdmissionDomainId::from_raw(B256::repeat_byte(0x99)));
        let inputs = inputs(manifest_b.protocol_hash().unwrap());

        assert!(matches!(
            encode_sp1_journal(&manifest_a, &inputs),
            Err(JournalError::ProtocolHashMismatch { .. })
        ));
    }

    #[test]
    fn wrong_backend_manifest_rejects_before_encoding() {
        let manifest = risc0_manifest();
        let inputs = inputs(manifest.protocol_hash().unwrap());

        assert!(matches!(
            encode_sp1_journal(&manifest, &inputs),
            Err(JournalError::BackendMismatch { expected: "SP1" })
        ));
    }

    #[test]
    fn risc0_journal_rejects_wrong_schema_hash() {
        let mut manifest = risc0_manifest();
        let ProgramIdentity::Risc0 {
            journal_schema_hash,
            ..
        } = &mut manifest.program_identity
        else {
            unreachable!();
        };
        *journal_schema_hash = B256::repeat_byte(0xee);
        let inputs = inputs(manifest.protocol_hash().unwrap());

        assert!(matches!(
            encode_risc0_journal(&manifest, &inputs),
            Err(JournalError::BackendMismatch {
                expected: "RISC Zero"
            })
        ));
    }

    #[test]
    fn journal_check_rejects_mismatch() {
        let manifest = risc0_manifest();
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let mut journal = encode_risc0_journal(&manifest, &inputs).unwrap();
        *journal.last_mut().unwrap() ^= 1;

        assert!(matches!(
            check_risc0_journal(&manifest, &inputs, &journal),
            Err(JournalError::JournalMismatch {
                backend: "RISC Zero"
            })
        ));
    }
}
