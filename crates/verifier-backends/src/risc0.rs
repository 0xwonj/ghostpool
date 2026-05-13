//! RISC Zero verifier adapter and journal binding.
//!
//! Real receipt verification is wired through `risc0-zkvm` under the crate's
//! `risc0` feature. Dev/fake receipts are rejected before verification.

use std::time::Instant;

use alloy_primitives::B256;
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
    proof_data::{ProofDataError, RISC0_RECEIPT_ENVELOPE_ID, Risc0ReceiptEnvelope},
};
use ghostpool_verifier::{LeafVerifier, ProofReport, VerifyError, VerifyResult};
use risc0_zkvm::{
    Groth16ReceiptVerifierParameters, InnerReceipt, Receipt, SegmentReceiptVerifierParameters,
    SuccinctReceiptVerifierParameters, VerifierContext,
};

use crate::statement_limits::default_statement_limits_hash;

/// RISC Zero journal domain.
pub const RISC0_JOURNAL_DOMAIN: &[u8] = journal::RISC0_JOURNAL_DOMAIN;
/// Verifier identity for this RISC Zero adapter.
pub const RISC0_VERIFIER_ID: &[u8] = b"ghostpool-verifier-backends/risc0";
/// RISC Zero verifier crate/artifact version supported by this adapter.
pub const RISC0_ZKVM_VERSION: &str = risc0_zkvm::VERSION;
/// Maximum accepted RISC Zero receipt-envelope payload size.
pub const MAX_RISC0_RECEIPT_ENVELOPE_BYTES: usize = 64 * 1024 * 1024;
const RISC0_RECEIPT_MAX_DEPTH: usize = 512;

/// Expected verifier identity for this compiled RISC Zero adapter.
pub fn risc0_verifier_identity() -> VerifierIdentity {
    VerifierIdentity::new(RISC0_VERIFIER_ID, env!("CARGO_PKG_VERSION"))
}

/// RISC Zero verifier adapter.
#[derive(Debug, Clone)]
pub struct Risc0Verifier {
    manifest: ProofBackendManifest,
}

impl Risc0Verifier {
    /// Create a RISC Zero verifier from a manifest.
    pub fn from_manifest(manifest: ProofBackendManifest) -> VerifyResult<Self> {
        manifest
            .validate_common_invariants()
            .map_err(VerifyError::ManifestMismatch)?;
        if !matches!(manifest.backend_kind, ProofBackendKind::Risc0) {
            return Err(VerifyError::ManifestMismatch(
                "RISC Zero verifier requires ProofBackendKind::Risc0".into(),
            ));
        }
        let expected_identity = risc0_verifier_identity();
        if manifest.verifier_identity != expected_identity {
            return Err(VerifyError::VerifierIdentityMismatch(format!(
                "expected {:?} version {}, got {:?} version {}",
                expected_identity.verifier_id,
                expected_identity.verifier_version,
                manifest.verifier_identity.verifier_id,
                manifest.verifier_identity.verifier_version
            )));
        }
        ensure_supported_risc0_manifest(&manifest)?;
        Ok(Self { manifest })
    }

    /// Expected GhostPool RISC Zero journal.
    pub fn expected_journal(&self, inputs: &LeafPublicInputs) -> VerifyResult<Vec<u8>> {
        encode_risc0_journal(self.manifest(), inputs)
    }

    fn verify_receipt(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
        started_at: Instant,
    ) -> VerifyResult<ProofReport> {
        let envelope = Risc0ReceiptEnvelope::decode(&proof.data, MAX_RISC0_RECEIPT_ENVELOPE_BYTES)
            .map_err(map_proof_data_error)?;
        if envelope.proof_mode != self.manifest.proof_mode {
            return Err(VerifyError::UnsupportedProofFormat(format!(
                "RISC Zero envelope mode {:?} does not match manifest mode {:?}",
                envelope.proof_mode, self.manifest.proof_mode
            )));
        }

        let (manifest_risc0_version, guest_image_id, verifier_parameters_digest) =
            match &self.manifest.program_identity {
                ProgramIdentity::Risc0 {
                    risc0_zkvm_version,
                    guest_image_id,
                    verifier_parameters_digest,
                    ..
                } => (
                    risc0_zkvm_version.as_str(),
                    *guest_image_id,
                    *verifier_parameters_digest,
                ),
                _ => {
                    return Err(VerifyError::ManifestMismatch(
                        "RISC Zero verifier requires RISC Zero program identity".into(),
                    ));
                }
            };
        if envelope.risc0_zkvm_version != manifest_risc0_version {
            return Err(VerifyError::ManifestMismatch(format!(
                "RISC Zero envelope version {} does not match manifest version {}",
                envelope.risc0_zkvm_version, manifest_risc0_version
            )));
        }

        let receipt = decode_risc0_receipt(&envelope.receipt_bytes)?;
        ensure_receipt_kind(&receipt, &self.manifest.proof_mode)?;
        if let Some(expected) = verifier_parameters_digest {
            let got = b256_from_risc0_digest(receipt.inner.verifier_parameters());
            if got != expected {
                return Err(VerifyError::ManifestMismatch(format!(
                    "RISC Zero verifier parameter digest mismatch: expected {expected}, got {got}"
                )));
            }
        }

        let image_id = risc0_digest_from_b256(guest_image_id);
        receipt
            .verify_with_context(&production_verifier_context(), image_id)
            .map_err(|_| VerifyError::InvalidProof)?;
        check_risc0_journal(&self.manifest, inputs, receipt.journal.bytes.as_ref())?;

        ProofReport::new(&self.manifest, proof, inputs, started_at.elapsed())
    }
}

#[async_trait]
impl LeafVerifier for Risc0Verifier {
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
            ProofMode::Risc0Composite | ProofMode::Risc0Succinct | ProofMode::Risc0Groth16 => {
                self.verify_receipt(proof, inputs, started_at)
            }
            ProofMode::Risc0DevFake => Err(VerifyError::UnsupportedProofFormat(
                "RISC Zero fake/dev receipts are not supported for GhostPool admission".into(),
            )),
            _ => Err(VerifyError::UnsupportedProofFormat(format!(
                "RISC Zero verifier cannot handle proof mode {:?}",
                self.manifest.proof_mode
            ))),
        }
    }
}

/// Build the expected RISC Zero journal for the configured manifest.
pub fn encode_risc0_journal(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
) -> VerifyResult<Vec<u8>> {
    journal::encode_risc0_journal(manifest, inputs).map_err(map_journal_error)
}

/// Check a RISC Zero journal against expected GhostPool public inputs.
pub fn check_risc0_journal(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
    journal: &[u8],
) -> VerifyResult<()> {
    journal::check_risc0_journal(manifest, inputs, journal).map_err(map_journal_error)
}

fn map_journal_error(error: journal::JournalError) -> VerifyError {
    match error {
        journal::JournalError::ProtocolHashMismatch { expected, got } => {
            VerifyError::ProtocolHashMismatch { expected, got }
        }
        journal::JournalError::JournalMismatch { backend } => {
            VerifyError::PublicInputMismatch(format!("{backend} journal mismatch"))
        }
        journal::JournalError::BackendMismatch { expected } => {
            VerifyError::PublicInputMismatch(format!("{expected} journal manifest mismatch"))
        }
        _ => VerifyError::PublicInputMismatch("unknown RISC Zero journal error".into()),
    }
}

fn ensure_receipt_kind(receipt: &Receipt, mode: &ProofMode) -> VerifyResult<()> {
    match (&receipt.inner, mode) {
        (InnerReceipt::Composite(_), ProofMode::Risc0Composite)
        | (InnerReceipt::Succinct(_), ProofMode::Risc0Succinct)
        | (InnerReceipt::Groth16(_), ProofMode::Risc0Groth16) => Ok(()),
        (InnerReceipt::Fake(_), _) => Err(VerifyError::UnsupportedProofFormat(
            "RISC Zero fake/dev receipt rejected".into(),
        )),
        _ => Err(VerifyError::UnsupportedProofFormat(format!(
            "RISC Zero receipt kind does not match manifest mode {mode:?}"
        ))),
    }
}

fn ensure_supported_risc0_manifest(manifest: &ProofBackendManifest) -> VerifyResult<()> {
    let ProgramIdentity::Risc0 {
        risc0_zkvm_version, ..
    } = &manifest.program_identity
    else {
        return Err(VerifyError::ManifestMismatch(
            "RISC Zero verifier requires RISC Zero program identity".into(),
        ));
    };
    if risc0_zkvm_version != RISC0_ZKVM_VERSION {
        return Err(VerifyError::ManifestMismatch(format!(
            "RISC Zero verifier supports zkVM version {RISC0_ZKVM_VERSION}, got {risc0_zkvm_version}"
        )));
    }
    Ok(())
}

fn decode_risc0_receipt(data: &[u8]) -> VerifyResult<Receipt> {
    let mut cursor = std::io::Cursor::new(data);
    let mut deserializer = rmp_serde::Deserializer::new(&mut cursor);
    deserializer.set_max_depth(RISC0_RECEIPT_MAX_DEPTH);
    let receipt = serde::Deserialize::deserialize(&mut deserializer).map_err(|error| {
        VerifyError::MalformedProof(format!("RISC Zero receipt decode failed: {error}"))
    })?;
    if cursor.position() != data.len() as u64 {
        return Err(VerifyError::MalformedProof(
            "RISC Zero receipt has trailing bytes".into(),
        ));
    }
    Ok(receipt)
}

fn production_verifier_context() -> VerifierContext {
    VerifierContext::empty()
        .with_suites(VerifierContext::default_hash_suites())
        .with_segment_verifier_parameters(SegmentReceiptVerifierParameters::default())
        .with_succinct_verifier_parameters(SuccinctReceiptVerifierParameters::default())
        .with_groth16_verifier_parameters(Groth16ReceiptVerifierParameters::default())
}

fn map_proof_data_error(error: ProofDataError) -> VerifyError {
    match error {
        ProofDataError::InvalidProofMode => {
            VerifyError::UnsupportedProofFormat("invalid RISC Zero receipt-envelope mode".into())
        }
        ProofDataError::SizeLimit { len, max } => VerifyError::MalformedProof(format!(
            "RISC Zero receipt envelope exceeds size limit: len={len}, max={max}"
        )),
        ProofDataError::SerializationIdMismatch => VerifyError::MalformedProof(
            "RISC Zero receipt envelope serialization id does not match manifest".into(),
        ),
        ProofDataError::Truncated => {
            VerifyError::MalformedProof("RISC Zero receipt envelope is truncated".into())
        }
        ProofDataError::TrailingBytes => {
            VerifyError::MalformedProof("RISC Zero receipt envelope has trailing bytes".into())
        }
        ProofDataError::EmptyField(field) => VerifyError::MalformedProof(format!(
            "RISC Zero receipt envelope field {field} is empty"
        )),
        _ => VerifyError::MalformedProof("unknown RISC Zero receipt envelope error".into()),
    }
}

fn risc0_digest_from_b256(value: B256) -> risc0_zkvm::Digest {
    risc0_zkvm::Digest::from(value.0)
}

fn b256_from_risc0_digest(value: risc0_zkvm::Digest) -> B256 {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(value.as_bytes());
    B256::from(bytes)
}

/// Build a manifest for a RISC Zero verifier.
pub fn risc0_manifest(
    proof_mode: ProofMode,
    guest_image_id: alloy_primitives::B256,
    guest_elf_hash: alloy_primitives::B256,
    verifier_parameters_digest: Option<alloy_primitives::B256>,
) -> ProofBackendManifest {
    risc0_manifest_for_domain(
        proof_mode,
        guest_image_id,
        guest_elf_hash,
        verifier_parameters_digest,
        Bytes::from_static(DEFAULT_FORK_RULESET_ID),
        DEFAULT_ADMISSION_DOMAIN_ID,
    )
}

/// Build a manifest for a RISC Zero verifier with deployment domain data.
pub fn risc0_manifest_for_domain(
    proof_mode: ProofMode,
    guest_image_id: alloy_primitives::B256,
    guest_elf_hash: alloy_primitives::B256,
    verifier_parameters_digest: Option<alloy_primitives::B256>,
    fork_ruleset_id: Bytes,
    admission_domain_id: AdmissionDomainId,
) -> ProofBackendManifest {
    let trusted_setup = match proof_mode {
        ProofMode::Risc0Groth16 => TrustedSetupKind::CircuitSpecific,
        _ => TrustedSetupKind::None,
    };
    let dev_or_fake = matches!(proof_mode, ProofMode::Risc0DevFake);
    let admission_eligible = false;
    let assumptions = match proof_mode {
        ProofMode::Risc0Succinct => {
            "RISC Zero succinct receipt verified with Receipt::verify(image_id); guest image ID and GhostPool journal schema are manifest-pinned; encryption binding is fail-closed until the guest implements the full native relation".into()
        }
        ProofMode::Risc0Groth16 => {
            "RISC Zero Groth16 receipt verified with Receipt::verify(image_id); verifier parameter digest, guest image ID, and GhostPool journal schema are manifest-pinned; encryption binding is fail-closed until the guest implements the full native relation".into()
        }
        ProofMode::Risc0Composite => {
            "RISC Zero composite receipt verification is wired but kept non-admission-eligible pending proof-size and privacy review".into()
        }
        ProofMode::Risc0DevFake => {
            "RISC Zero fake/dev receipts are rejected and never admission-eligible".into()
        }
        _ => "RISC Zero manifest".into(),
    };

    ProofBackendManifest {
        schema_version: ghostpool_proof_types::PROOF_BACKEND_MANIFEST_SCHEMA_VERSION,
        backend_kind: ProofBackendKind::Risc0,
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
        program_identity: ProgramIdentity::Risc0 {
            risc0_zkvm_version: RISC0_ZKVM_VERSION.into(),
            guest_image_id,
            guest_elf_hash,
            journal_schema_hash: journal::backend_journal_schema_hash(RISC0_JOURNAL_DOMAIN),
            verifier_parameters_digest,
        },
        verifier_identity: risc0_verifier_identity(),
        proof_serialization_id: Bytes::from_static(RISC0_RECEIPT_ENVELOPE_ID),
        statement_limits_hash: default_statement_limits_hash(),
        security: SecurityProfile {
            admission_eligible,
            zero_knowledge: !dev_or_fake,
            private_witness_to_validator: false,
            trusted_setup,
            remote_prover: RemoteProverProfile::Unknown,
            dev_or_fake_modes_disabled: !dev_or_fake,
            assumptions,
        },
        notes: Some(
            "RISC Zero verifier manifest with GhostPool receipt envelope and journal binding"
                .into(),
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
    fn risc0_journal_matches_expected_inputs() {
        let manifest = risc0_manifest(
            ProofMode::Risc0Succinct,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let journal = encode_risc0_journal(&manifest, &inputs).unwrap();

        check_risc0_journal(&manifest, &inputs, &journal).unwrap();
    }

    #[test]
    fn risc0_fake_manifest_is_not_admission_eligible() {
        let manifest = risc0_manifest(
            ProofMode::Risc0DevFake,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
        );

        assert!(!manifest.security.admission_eligible);
        assert!(!manifest.security.dev_or_fake_modes_disabled);
    }

    #[test]
    fn risc0_journal_mismatch_rejects() {
        let manifest = risc0_manifest(
            ProofMode::Risc0Composite,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let mut journal = encode_risc0_journal(&manifest, &inputs).unwrap();
        *journal.last_mut().unwrap() ^= 1;

        assert!(matches!(
            check_risc0_journal(&manifest, &inputs, &journal),
            Err(VerifyError::PublicInputMismatch(_))
        ));
    }

    #[tokio::test]
    async fn risc0_verifier_rejects_malformed_envelope() {
        let manifest = risc0_manifest(
            ProofMode::Risc0Succinct,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let verifier = Risc0Verifier::from_manifest(manifest).unwrap();
        let err = verifier
            .verify(&LeafProof::new(vec![0u8]), &inputs)
            .await
            .unwrap_err();

        assert!(matches!(err, VerifyError::MalformedProof(_)));
    }

    #[tokio::test]
    async fn risc0_verifier_rejects_envelope_mode_mismatch_before_receipt_parse() {
        let manifest = risc0_manifest(
            ProofMode::Risc0Succinct,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let proof = Risc0ReceiptEnvelope {
            proof_mode: ProofMode::Risc0Composite,
            risc0_zkvm_version: RISC0_ZKVM_VERSION.into(),
            receipt_bytes: Bytes::from_static(b"not a receipt"),
            provenance_metadata: None,
        };
        let verifier = Risc0Verifier::from_manifest(manifest).unwrap();
        let err = verifier
            .verify(&LeafProof::new(proof.encode()), &inputs)
            .await
            .unwrap_err();

        assert!(matches!(err, VerifyError::UnsupportedProofFormat(_)));
    }

    #[tokio::test]
    async fn risc0_verifier_rejects_dev_fake_mode_before_parsing() {
        let manifest = risc0_manifest(
            ProofMode::Risc0DevFake,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let verifier = Risc0Verifier::from_manifest(manifest).unwrap();
        let err = verifier
            .verify(&LeafProof::new(vec![0u8; 32]), &inputs)
            .await
            .unwrap_err();

        assert!(matches!(err, VerifyError::UnsupportedProofFormat(_)));
    }

    #[tokio::test]
    async fn risc0_verifier_rejects_fake_receipt_kind() {
        use risc0_zkvm::{FakeReceipt, InnerReceipt, Receipt, ReceiptClaim};

        let manifest = risc0_manifest(
            ProofMode::Risc0Succinct,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let image_id = risc0_digest_from_b256(B256::repeat_byte(0x11));
        let journal = encode_risc0_journal(&manifest, &inputs).unwrap();
        let claim = ReceiptClaim::ok(image_id, journal.clone());
        let receipt = Receipt::new(InnerReceipt::Fake(FakeReceipt::new(claim)), journal);
        let proof = Risc0ReceiptEnvelope {
            proof_mode: ProofMode::Risc0Succinct,
            risc0_zkvm_version: RISC0_ZKVM_VERSION.into(),
            receipt_bytes: Bytes::from(rmp_serde::to_vec(&receipt).unwrap()),
            provenance_metadata: None,
        };
        let verifier = Risc0Verifier::from_manifest(manifest).unwrap();
        let err = verifier
            .verify(&LeafProof::new(proof.encode()), &inputs)
            .await
            .unwrap_err();

        assert!(matches!(err, VerifyError::UnsupportedProofFormat(_)));
    }

    #[test]
    fn risc0_verifier_rejects_wrong_verifier_identity() {
        let mut manifest = risc0_manifest(
            ProofMode::Risc0Succinct,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
        );
        manifest.verifier_identity =
            VerifierIdentity::new("other/risc0", env!("CARGO_PKG_VERSION"));

        let err = Risc0Verifier::from_manifest(manifest).unwrap_err();
        assert!(matches!(err, VerifyError::VerifierIdentityMismatch(_)));
    }

    #[test]
    fn risc0_verifier_rejects_wrong_zkvm_version() {
        let mut manifest = risc0_manifest(
            ProofMode::Risc0Succinct,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
        );
        let ProgramIdentity::Risc0 {
            risc0_zkvm_version, ..
        } = &mut manifest.program_identity
        else {
            panic!("expected RISC Zero identity");
        };
        *risc0_zkvm_version = "3.0.4".into();

        let err = Risc0Verifier::from_manifest(manifest).unwrap_err();
        assert!(matches!(err, VerifyError::ManifestMismatch(_)));
    }

    #[test]
    fn risc0_receipt_decode_rejects_nested_trailing_bytes() {
        use risc0_zkvm::{FakeReceipt, InnerReceipt, Receipt, ReceiptClaim};

        let image_id = risc0_digest_from_b256(B256::repeat_byte(0x11));
        let receipt = Receipt::new(
            InnerReceipt::Fake(FakeReceipt::new(ReceiptClaim::ok(image_id, Vec::new()))),
            Vec::new(),
        );
        let mut encoded = rmp_serde::to_vec(&receipt).unwrap();
        encoded.push(0);

        let err = decode_risc0_receipt(&encoded).unwrap_err();
        assert!(matches!(err, VerifyError::MalformedProof(_)));
    }

    #[test]
    fn risc0_succinct_manifest_is_non_admission_until_full_relation_is_implemented() {
        let manifest = risc0_manifest(
            ProofMode::Risc0Succinct,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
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
        Risc0Verifier::from_manifest(manifest).unwrap();
    }

    #[test]
    fn risc0_composite_manifest_is_not_admission_eligible() {
        let manifest = risc0_manifest(
            ProofMode::Risc0Composite,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            None,
        );

        assert!(!manifest.security.admission_eligible);
        Risc0Verifier::from_manifest(manifest).unwrap();
    }
}
