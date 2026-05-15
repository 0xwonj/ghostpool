//! SP1 guest relation for the GhostPool leaf statement.

use ghostpool_proof_types::journal::{self, JournalError};
use ghostpool_sp1_leaf_types::{Sp1LeafGuestInput, Sp1LeafInputError, decode_sp1_leaf_guest_input};
use ghostpool_statement::{NativeChecker, NativeStatementChecker, StatementError};

/// Errors produced by the SP1 leaf guest relation.
#[derive(Debug)]
pub enum Sp1LeafGuestError {
    /// Guest input failed schema or manifest validation.
    Input(Sp1LeafInputError),
    /// Native leaf statement rejected the witness.
    Statement(StatementError),
    /// Public-values journal construction failed.
    Journal(JournalError),
}

impl From<Sp1LeafInputError> for Sp1LeafGuestError {
    fn from(error: Sp1LeafInputError) -> Self {
        Self::Input(error)
    }
}

impl From<StatementError> for Sp1LeafGuestError {
    fn from(error: StatementError) -> Self {
        Self::Statement(error)
    }
}

impl From<JournalError> for Sp1LeafGuestError {
    fn from(error: JournalError) -> Self {
        Self::Journal(error)
    }
}

/// Execute the SP1 leaf relation from encoded private guest input.
pub fn run_sp1_leaf_guest(input_bytes: &[u8]) -> Result<Vec<u8>, Sp1LeafGuestError> {
    let input = decode_sp1_leaf_guest_input(input_bytes)?;
    run_sp1_leaf_guest_input(input)
}

/// Execute the SP1 leaf relation from decoded guest input.
pub fn run_sp1_leaf_guest_input(input: Sp1LeafGuestInput) -> Result<Vec<u8>, Sp1LeafGuestError> {
    let checker = NativeChecker::new(input.statement_config);
    checker.check(&input.witness, &input.public_inputs)?;
    Ok(journal::encode_sp1_journal(
        &input.manifest,
        &input.public_inputs,
    )?)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use bytes::Bytes;
    use ghostpool_commitments::{CommitmentSuite, Keccak256WireV1};
    use ghostpool_primitives::{
        CommitmentSuiteId, DEFAULT_ADMISSION_DOMAIN_ID, DEFAULT_ENCODING_ID,
        DEFAULT_FORK_RULESET_ID, DEFAULT_STATEMENT_ID, EncryptionBindingSuiteId,
        NullifierH2cSuiteId, PROTOCOL_VERSION,
    };
    use ghostpool_proof_types::{
        PROOF_BACKEND_MANIFEST_SCHEMA_VERSION, ProgramIdentity, ProofBackendKind,
        ProofBackendManifest, ProofMode, RemoteProverProfile, SecurityProfile, TrustedSetupKind,
        VerifierIdentity, journal, proof_data::SP1_PROOF_ENVELOPE_ID,
    };
    use ghostpool_sp1_leaf_types::{Sp1LeafGuestInput, encode_sp1_leaf_guest_input};
    use ghostpool_statement::{NativeStatementChecker, StatementLimits, statement_limits_hash};

    use super::*;

    fn manifest() -> ProofBackendManifest {
        ProofBackendManifest {
            schema_version: PROOF_BACKEND_MANIFEST_SCHEMA_VERSION,
            backend_kind: ProofBackendKind::Sp1,
            proof_mode: ProofMode::Sp1Plonk,
            statement_id: Bytes::from_static(DEFAULT_STATEMENT_ID),
            protocol_version: PROTOCOL_VERSION,
            public_input_encoding_id: Bytes::from_static(DEFAULT_ENCODING_ID),
            public_input_encoding_hash: Keccak256WireV1.leaf_public_input_encoding_hash(),
            commitment_suite_id: CommitmentSuiteId::default(),
            nullifier_h2c_suite_id: NullifierH2cSuiteId::default(),
            encryption_binding_suite_id:
                EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
            fork_ruleset_id: Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            admission_domain_id: DEFAULT_ADMISSION_DOMAIN_ID,
            program_identity: ProgramIdentity::Sp1 {
                sp1_version: "v6.1.0".into(),
                guest_elf_hash: B256::repeat_byte(0x11),
                program_vkey_hash: B256::repeat_byte(0x22),
                circuit_vk_hash: Some(B256::repeat_byte(0x33)),
            },
            verifier_identity: VerifierIdentity::new("test/sp1", "0.1.0"),
            proof_serialization_id: Bytes::from_static(SP1_PROOF_ENVELOPE_ID),
            statement_limits_hash: statement_limits_hash(StatementLimits::default()),
            security: SecurityProfile {
                admission_eligible: false,
                zero_knowledge: true,
                private_witness_to_validator: false,
                trusted_setup: TrustedSetupKind::Universal,
                remote_prover: RemoteProverProfile::LocalOnly,
                dev_or_fake_modes_disabled: true,
                assumptions: "test".into(),
            },
            notes: None,
        }
    }

    fn guest_input() -> Sp1LeafGuestInput {
        let manifest = manifest();
        let fixture = ghostpool_statement::test_utils::production_fixture_with_protocol_binding(
            manifest.protocol_binding(),
        );
        fixture
            .checker
            .check(&fixture.witness, &fixture.inputs)
            .unwrap();
        Sp1LeafGuestInput::new(manifest, fixture.config, fixture.inputs, fixture.witness)
    }

    #[test]
    fn guest_relation_commits_expected_sp1_journal() {
        let input = guest_input();
        let expected = journal::encode_sp1_journal(&input.manifest, &input.public_inputs).unwrap();
        let encoded = encode_sp1_leaf_guest_input(&input).unwrap();

        assert_eq!(run_sp1_leaf_guest(&encoded).unwrap(), expected);
    }

    #[test]
    fn guest_relation_rejects_invalid_statement_witness() {
        let mut input = guest_input();
        let mut ciphertext = input.witness.encryption_binding.ciphertext.to_vec();
        ciphertext[0] ^= 1;
        input.witness.encryption_binding.ciphertext = ciphertext.into();
        let encoded = encode_sp1_leaf_guest_input(&input).unwrap();

        assert!(matches!(
            run_sp1_leaf_guest(&encoded),
            Err(Sp1LeafGuestError::Statement(
                StatementError::EncryptionBindingMismatch
            ))
        ));
    }

    #[test]
    fn guest_relation_rejects_malformed_input_before_statement() {
        let input = guest_input();
        let mut malformed = encode_sp1_leaf_guest_input(&input).unwrap();
        malformed.push(0);

        assert!(matches!(
            run_sp1_leaf_guest(&malformed),
            Err(Sp1LeafGuestError::Input(Sp1LeafInputError::TrailingBytes))
        ));
    }
}
