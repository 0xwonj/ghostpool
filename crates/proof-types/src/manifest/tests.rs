use alloy_primitives::B256;
use bytes::Bytes;
use ghostpool_commitments::{CommitmentSuite, Keccak256WireV1};
use ghostpool_primitives::{
    CommitmentSuiteId, DEFAULT_ADMISSION_DOMAIN_ID, DEFAULT_ENCODING_ID, DEFAULT_FORK_RULESET_ID,
    DEFAULT_STATEMENT_ID, EncryptionBindingSuiteId, NullifierH2cSuiteId,
};

use super::*;
use crate::journal::{RISC0_JOURNAL_DOMAIN, backend_journal_schema_hash};
use crate::proof_data::{RISC0_RECEIPT_ENVELOPE_ID, SP1_PROOF_ENVELOPE_ID};

fn default_encoding_hash() -> B256 {
    Keccak256WireV1.leaf_public_input_encoding_hash()
}

fn test_sp1_manifest(mode: ProofMode, circuit_vk_hash: Option<B256>) -> ProofBackendManifest {
    let trusted_setup = match mode {
        ProofMode::Sp1Groth16 => TrustedSetupKind::CircuitSpecific,
        ProofMode::Sp1Plonk => TrustedSetupKind::Universal,
        _ => TrustedSetupKind::None,
    };
    ProofBackendManifest {
        schema_version: PROOF_BACKEND_MANIFEST_SCHEMA_VERSION,
        backend_kind: ProofBackendKind::Sp1,
        proof_mode: mode,
        statement_id: Bytes::from_static(DEFAULT_STATEMENT_ID),
        protocol_version: ghostpool_primitives::PROTOCOL_VERSION,
        public_input_encoding_id: Bytes::from_static(DEFAULT_ENCODING_ID),
        public_input_encoding_hash: default_encoding_hash(),
        commitment_suite_id: CommitmentSuiteId::default(),
        nullifier_h2c_suite_id: NullifierH2cSuiteId::default(),
        encryption_binding_suite_id: EncryptionBindingSuiteId::default(),
        fork_ruleset_id: Bytes::from_static(DEFAULT_FORK_RULESET_ID),
        admission_domain_id: DEFAULT_ADMISSION_DOMAIN_ID,
        program_identity: ProgramIdentity::Sp1 {
            sp1_version: "6.1.0".into(),
            guest_elf_hash: B256::repeat_byte(0x11),
            program_vkey_hash: B256::repeat_byte(0x22),
            circuit_vk_hash,
        },
        verifier_identity: VerifierIdentity::new("test/sp1", "0.1.0"),
        proof_serialization_id: Bytes::from_static(SP1_PROOF_ENVELOPE_ID),
        statement_limits_hash: B256::repeat_byte(0x33),
        security: SecurityProfile {
            admission_eligible: false,
            zero_knowledge: true,
            private_witness_to_validator: false,
            trusted_setup,
            remote_prover: RemoteProverProfile::Unknown,
            dev_or_fake_modes_disabled: true,
            assumptions: "test".into(),
        },
        notes: None,
    }
}

fn test_risc0_manifest(
    mode: ProofMode,
    verifier_parameters_digest: Option<B256>,
) -> ProofBackendManifest {
    let trusted_setup = if matches!(mode, ProofMode::Risc0Groth16) {
        TrustedSetupKind::CircuitSpecific
    } else {
        TrustedSetupKind::None
    };
    ProofBackendManifest {
        schema_version: PROOF_BACKEND_MANIFEST_SCHEMA_VERSION,
        backend_kind: ProofBackendKind::Risc0,
        proof_mode: mode,
        statement_id: Bytes::from_static(DEFAULT_STATEMENT_ID),
        protocol_version: ghostpool_primitives::PROTOCOL_VERSION,
        public_input_encoding_id: Bytes::from_static(DEFAULT_ENCODING_ID),
        public_input_encoding_hash: default_encoding_hash(),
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
            verifier_parameters_digest,
        },
        verifier_identity: VerifierIdentity::new("test/risc0", "0.1.0"),
        proof_serialization_id: Bytes::from_static(RISC0_RECEIPT_ENVELOPE_ID),
        statement_limits_hash: B256::repeat_byte(0x44),
        security: SecurityProfile {
            admission_eligible: false,
            zero_knowledge: true,
            private_witness_to_validator: false,
            trusted_setup,
            remote_prover: RemoteProverProfile::Unknown,
            dev_or_fake_modes_disabled: true,
            assumptions: "test".into(),
        },
        notes: None,
    }
}

#[test]
fn fixture_manifest_hash_is_stable() {
    let manifest = ProofBackendManifest::insecure_fixture();
    assert_eq!(
        manifest.manifest_hash(),
        ProofBackendManifest::insecure_fixture().manifest_hash()
    );
    assert_eq!(
        manifest.protocol_hash().unwrap(),
        manifest.protocol_hash().unwrap()
    );
}

#[test]
fn non_critical_notes_do_not_affect_manifest_hash() {
    let mut a = ProofBackendManifest::insecure_fixture();
    let mut b = a.clone();
    a.notes = Some("a".into());
    b.notes = Some("b".into());
    assert_eq!(a.manifest_hash(), b.manifest_hash());
}

#[test]
fn backend_identity_changes_manifest_hash() {
    let a = ProofBackendManifest::insecure_fixture();
    let mut b = a.clone();
    b.program_identity = ProgramIdentity::Fixture {
        fixed_insecure_id: B256::repeat_byte(0x11),
    };
    assert_ne!(a.manifest_hash(), b.manifest_hash());
    assert_ne!(a.protocol_hash().unwrap(), b.protocol_hash().unwrap());
}

#[test]
fn proof_mode_changes_manifest_hash() {
    let a = ProofBackendManifest::insecure_fixture();
    let mut b = a.clone();
    b.proof_mode = ProofMode::NativeReference;
    assert_ne!(a.manifest_hash(), b.manifest_hash());
}

#[test]
fn public_input_schema_hash_changes_manifest_hash() {
    let a = ProofBackendManifest::insecure_fixture();
    let mut b = a.clone();
    b.public_input_encoding_hash = B256::repeat_byte(0x44);
    assert_ne!(a.manifest_hash(), b.manifest_hash());
    assert_ne!(a.protocol_hash().unwrap(), b.protocol_hash().unwrap());
}

#[test]
fn encryption_binding_suite_changes_manifest_and_protocol_hashes() {
    let a = ProofBackendManifest::insecure_fixture();
    let mut b = a.clone();
    b.encryption_binding_suite_id = EncryptionBindingSuiteId::insecure_fixture_test_only_v1();

    assert_ne!(a.manifest_hash(), b.manifest_hash());
    assert_ne!(a.protocol_manifest_hash(), b.protocol_manifest_hash());
    assert_ne!(a.protocol_hash().unwrap(), b.protocol_hash().unwrap());
    assert_eq!(
        b.protocol_binding().encryption_binding_suite_id,
        b.encryption_binding_suite_id
    );
}

#[test]
fn manifest_deserialization_rejects_missing_encryption_binding_suite() {
    let manifest = ProofBackendManifest::insecure_fixture();
    let mut value = serde_json::to_value(&manifest).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .remove("encryption_binding_suite_id");

    let err = serde_json::from_value::<ProofBackendManifest>(value).unwrap_err();
    assert!(err.to_string().contains("encryption_binding_suite_id"));
}

#[test]
fn protocol_binding_uses_protocol_manifest_hash_as_proof_binding_hash() {
    let manifest = ProofBackendManifest::insecure_fixture();
    let binding = manifest.protocol_binding();
    assert_eq!(
        binding.proof_binding_hash,
        manifest.protocol_manifest_hash()
    );
    assert_eq!(
        Keccak256WireV1.protocol_hash(&binding),
        manifest.protocol_hash().unwrap()
    );
}

#[test]
fn verifier_metadata_changes_manifest_hash_not_protocol_hash() {
    let a = ProofBackendManifest::insecure_fixture();
    let mut b = a.clone();
    b.verifier_identity.verifier_version = "999.0.0".into();

    assert_ne!(a.manifest_hash(), b.manifest_hash());
    assert_eq!(a.protocol_manifest_hash(), b.protocol_manifest_hash());
    assert_eq!(a.protocol_hash().unwrap(), b.protocol_hash().unwrap());
}

#[test]
fn security_wording_changes_manifest_hash_not_protocol_hash() {
    let a = ProofBackendManifest::insecure_fixture();
    let mut b = a.clone();
    b.security.assumptions = "different audit wording".into();

    assert_ne!(a.manifest_hash(), b.manifest_hash());
    assert_eq!(a.protocol_manifest_hash(), b.protocol_manifest_hash());
    assert_eq!(a.protocol_hash().unwrap(), b.protocol_hash().unwrap());
}

#[test]
fn common_validation_rejects_relabelled_fixture() {
    let mut manifest = ProofBackendManifest::insecure_fixture();
    manifest.security.admission_eligible = true;
    manifest.security.zero_knowledge = true;
    manifest.security.dev_or_fake_modes_disabled = true;

    assert!(manifest.validate_common_invariants().is_err());
}

#[test]
fn admission_eligible_manifests_reject_zero_statement_limits_hash() {
    let mut manifest = test_sp1_manifest(ProofMode::Sp1Plonk, Some(B256::repeat_byte(0x44)));
    manifest.security.admission_eligible = true;
    manifest.statement_limits_hash = B256::ZERO;

    assert!(manifest.validate_common_invariants().is_err());
}

#[test]
fn admission_eligible_manifests_reject_unsupported_encryption_binding_suite() {
    let mut manifest = test_sp1_manifest(ProofMode::Sp1Plonk, Some(B256::repeat_byte(0x44)));
    manifest.security.admission_eligible = true;
    manifest.encryption_binding_suite_id =
        EncryptionBindingSuiteId::from_bytes(Bytes::from_static(b"unsupported-binding/v1"));

    let err = manifest.validate_common_invariants().unwrap_err();
    assert!(err.contains("production encryption binding suite"));
}

#[test]
fn admission_eligible_sp1_manifest_requires_declared_prover_profile() {
    let mut manifest = test_sp1_manifest(ProofMode::Sp1Plonk, Some(B256::repeat_byte(0x44)));
    manifest.security.admission_eligible = true;
    manifest.encryption_binding_suite_id =
        EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1();

    let err = manifest.validate_common_invariants().unwrap_err();
    assert!(err.contains("prover profile"));

    manifest.security.remote_prover = RemoteProverProfile::LocalOnly;
    manifest.validate_common_invariants().unwrap();
}

#[test]
fn sp1_snark_modes_require_correct_trusted_setup_disclosure() {
    let mut plonk = test_sp1_manifest(ProofMode::Sp1Plonk, Some(B256::repeat_byte(0x44)));
    plonk.security.trusted_setup = TrustedSetupKind::CircuitSpecific;
    assert!(
        plonk
            .validate_common_invariants()
            .unwrap_err()
            .contains("PLONK")
    );

    let mut groth16 = test_sp1_manifest(ProofMode::Sp1Groth16, Some(B256::repeat_byte(0x44)));
    groth16.security.trusted_setup = TrustedSetupKind::Universal;
    assert!(
        groth16
            .validate_common_invariants()
            .unwrap_err()
            .contains("Groth16")
    );
}

#[test]
fn sp1_snark_modes_require_circuit_vk_hash() {
    let missing = test_sp1_manifest(ProofMode::Sp1Plonk, None);
    assert!(missing.validate_common_invariants().is_err());

    let present = test_sp1_manifest(ProofMode::Sp1Plonk, Some(B256::repeat_byte(0x44)));
    assert!(present.validate_common_invariants().is_ok());
}

#[test]
fn sp1_non_snark_modes_reject_circuit_vk_hash() {
    let mut core = test_sp1_manifest(ProofMode::Sp1Core, Some(B256::repeat_byte(0x44)));
    core.security.zero_knowledge = false;
    assert!(core.validate_common_invariants().is_err());

    let mut compressed = test_sp1_manifest(ProofMode::Sp1Compressed, Some(B256::repeat_byte(0x44)));
    compressed.security.zero_knowledge = false;
    assert!(compressed.validate_common_invariants().is_err());
}

#[test]
fn sp1_rejects_zero_program_identity_hashes() {
    let mut manifest = test_sp1_manifest(ProofMode::Sp1Compressed, None);
    let ProgramIdentity::Sp1 { guest_elf_hash, .. } = &mut manifest.program_identity else {
        unreachable!();
    };
    *guest_elf_hash = B256::ZERO;

    assert!(manifest.validate_common_invariants().is_err());
}

#[test]
fn sp1_core_and_compressed_are_known_non_production() {
    let mut core = test_sp1_manifest(ProofMode::Sp1Core, None);
    core.security.zero_knowledge = false;
    assert!(core.validate_common_invariants().is_ok());
    assert!(core.is_known_non_production_backend());

    let mut compressed = test_sp1_manifest(ProofMode::Sp1Compressed, None);
    compressed.security.zero_knowledge = false;
    assert!(compressed.validate_common_invariants().is_ok());
    assert!(compressed.is_known_non_production_backend());
}

#[test]
fn sp1_core_and_compressed_cannot_self_label_as_zk() {
    let core = test_sp1_manifest(ProofMode::Sp1Core, None);
    assert!(core.validate_common_invariants().is_err());

    let compressed = test_sp1_manifest(ProofMode::Sp1Compressed, None);
    assert!(compressed.validate_common_invariants().is_err());
}

#[test]
fn sp1_core_and_compressed_cannot_be_admission_eligible() {
    let mut core = test_sp1_manifest(ProofMode::Sp1Core, None);
    core.security.zero_knowledge = false;
    core.security.admission_eligible = true;
    assert!(core.validate_common_invariants().is_err());

    let mut compressed = test_sp1_manifest(ProofMode::Sp1Compressed, None);
    compressed.security.zero_knowledge = false;
    compressed.security.admission_eligible = true;
    assert!(compressed.validate_common_invariants().is_err());
}

#[test]
fn risc0_groth16_requires_verifier_parameters_digest() {
    let missing = test_risc0_manifest(ProofMode::Risc0Groth16, None);
    assert!(missing.validate_common_invariants().is_err());

    let present = test_risc0_manifest(ProofMode::Risc0Groth16, Some(B256::repeat_byte(0x55)));
    assert!(present.validate_common_invariants().is_ok());
}

#[test]
fn risc0_composite_is_known_non_production_and_cannot_be_admission_eligible() {
    let manifest = test_risc0_manifest(ProofMode::Risc0Composite, None);
    assert!(manifest.validate_common_invariants().is_ok());
    assert!(manifest.is_known_non_production_backend());

    let mut promoted = manifest;
    promoted.security.admission_eligible = true;
    assert!(promoted.validate_common_invariants().is_err());
}

#[test]
fn risc0_modes_enforce_trusted_setup_policy() {
    let mut succinct = test_risc0_manifest(ProofMode::Risc0Succinct, None);
    succinct.security.trusted_setup = TrustedSetupKind::CircuitSpecific;
    assert!(succinct.validate_common_invariants().is_err());

    let mut groth16 = test_risc0_manifest(ProofMode::Risc0Groth16, Some(B256::repeat_byte(0x55)));
    groth16.security.trusted_setup = TrustedSetupKind::None;
    assert!(groth16.validate_common_invariants().is_err());
}

#[test]
fn risc0_rejects_zero_program_identity_hashes() {
    let mut manifest = test_risc0_manifest(ProofMode::Risc0Succinct, None);
    let ProgramIdentity::Risc0 { guest_image_id, .. } = &mut manifest.program_identity else {
        unreachable!();
    };
    *guest_image_id = B256::ZERO;

    assert!(manifest.validate_common_invariants().is_err());
}
