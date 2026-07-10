//! SP1 verifier adapter and journal binding.
//!
//! Groth16, PLONK, and compressed proofs are verified through `sp1-verifier`
//! under the crate's `sp1` feature. Compressed mode is wired only as a fast
//! non-admission off-chain path; core mode remains fail-closed.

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
use slop_algebra::AbstractField;
use sp1_primitives::SP1Field;

use crate::statement_limits::default_statement_limits_hash;

/// SP1 public-values journal domain.
pub const SP1_JOURNAL_DOMAIN: &[u8] = journal::SP1_JOURNAL_DOMAIN;
/// Verifier identity for this SP1 adapter.
pub const SP1_VERIFIER_ID: &[u8] = b"ghostpool-verifier-backends/sp1";
/// SP1 verifier crate version supported by this adapter.
pub const SP1_VERIFIER_SDK_VERSION: &str = "6.2.0";
/// SP1 circuit/proof artifact version supported by this adapter.
///
/// The SP1 6.2.0 SDK and verifier crates currently generate proofs tagged with
/// this circuit version. This value is the admission-critical version bound into
/// manifests and proof envelopes.
pub const SP1_CIRCUIT_VERSION: &str = "v6.1.0";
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

    fn verify_sp1_envelope(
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
        match self.manifest.proof_mode {
            ProofMode::Sp1Groth16 => {
                let vkey_hash = sp1_vkey_hash_string(program_vkey_hash);
                sp1_verifier::Groth16Verifier::verify(
                    envelope.proof_bytes.as_ref(),
                    envelope.public_values.as_ref(),
                    vkey_hash.as_str(),
                    &sp1_verifier::GROTH16_VK_BYTES,
                )
                .map_err(|_| VerifyError::InvalidProof)?;
            }
            ProofMode::Sp1Plonk => {
                let vkey_hash = sp1_vkey_hash_string(program_vkey_hash);
                sp1_verifier::PlonkVerifier::verify(
                    envelope.proof_bytes.as_ref(),
                    envelope.public_values.as_ref(),
                    vkey_hash.as_str(),
                    &sp1_verifier::PLONK_VK_BYTES,
                )
                .map_err(|_| VerifyError::InvalidProof)?;
            }
            ProofMode::Sp1Compressed => {
                let vkey_hash = sp1_compressed_vkey_hash_bytes(program_vkey_hash)?;
                sp1_verifier::compressed::SP1CompressedVerifierRaw::verify_with_public_values(
                    envelope.proof_bytes.as_ref(),
                    envelope.public_values.as_ref(),
                    vkey_hash.as_ref(),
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

        let report = ProofReport::new(&self.manifest, proof, inputs, started_at.elapsed())?;
        if self.manifest.proof_mode == ProofMode::Sp1Compressed {
            Ok(report.with_warning(
                "SP1 compressed is a fast non-admission mode and is not claimed zero-knowledge",
            ))
        } else {
            Ok(report)
        }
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
            ProofMode::Sp1Compressed | ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk => {
                self.verify_sp1_envelope(proof, inputs, started_at)
            }
            ProofMode::Sp1Core => Err(VerifyError::UnsupportedProofFormat(format!(
                "SP1 mode {:?} is not supported for GhostPool admission",
                self.manifest.proof_mode
            ))),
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

fn sp1_compressed_vkey_hash_bytes(program_vkey_hash: B256) -> VerifyResult<Vec<u8>> {
    let digest = sp1_vkey_digest_from_bytes32(program_vkey_hash)?;
    bincode::serialize(&digest).map_err(|err| {
        VerifyError::ManifestMismatch(format!("failed to encode SP1 compressed vkey hash: {err}"))
    })
}

const SP1_FIELD_MODULUS_U32: u32 = 0x7f00_0001;
const SP1_VKEY_DIGEST_WORDS: usize = 8;
const SP1_VKEY_DIGEST_WORD_BITS: usize = 31;

fn sp1_vkey_digest_from_bytes32(program_vkey_hash: B256) -> VerifyResult<[SP1Field; 8]> {
    let bytes = program_vkey_hash.as_slice();
    if bytes.first().copied() != Some(0) {
        return Err(VerifyError::ManifestMismatch(
            "SP1 compressed manifest program_vkey_hash is not canonical bytes32_raw form".into(),
        ));
    }

    let mut words = [0u32; SP1_VKEY_DIGEST_WORDS];
    for (index, word) in words.iter_mut().enumerate() {
        let shift = SP1_VKEY_DIGEST_WORD_BITS * (SP1_VKEY_DIGEST_WORDS - 1 - index);
        let candidate = extract_bits_from_lsb(bytes, shift, SP1_VKEY_DIGEST_WORD_BITS);
        if candidate >= SP1_FIELD_MODULUS_U32 {
            return Err(VerifyError::ManifestMismatch(
                "SP1 compressed manifest program_vkey_hash contains a non-canonical field word"
                    .into(),
            ));
        }
        *word = candidate;
    }
    Ok(words.map(SP1Field::from_canonical_u32))
}

fn extract_bits_from_lsb(bytes: &[u8], shift: usize, width: usize) -> u32 {
    debug_assert!(width <= u32::BITS as usize);
    let mut value = 0u32;
    for bit in (0..width).rev() {
        value = (value << 1) | u32::from(bit_from_lsb(bytes, shift + bit));
    }
    value
}

fn bit_from_lsb(bytes: &[u8], bit_index_from_lsb: usize) -> u8 {
    let bits_per_byte = u8::BITS as usize;
    let byte_from_lsb = bit_index_from_lsb / bits_per_byte;
    let bit_in_byte = bit_index_from_lsb % bits_per_byte;
    let byte = bytes[bytes.len() - 1 - byte_from_lsb];
    (byte >> bit_in_byte) & 1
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
    if sp1_version != SP1_CIRCUIT_VERSION {
        return Err(VerifyError::ManifestMismatch(format!(
            "SP1 verifier supports circuit/proof artifact version {SP1_CIRCUIT_VERSION}, got {sp1_version}"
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
    sp1_manifest_with_binding(
        proof_mode,
        guest_elf_hash,
        program_vkey_hash,
        fork_ruleset_id,
        admission_domain_id,
        EncryptionBindingSuiteId::default(),
        false,
    )
}

/// Build a non-admission SP1 preflight manifest with the production binding suite.
///
/// This intentionally does not set `admission_eligible`. Compressed proofs use
/// this path for fast off-chain integration evidence. Use
/// [`sp1_production_admission_manifest_for_domain`] for admission-capable SP1
/// SNARK manifests after setup has produced the manifest-pinned guest ELF and
/// program verifying key.
pub fn sp1_production_preflight_manifest_for_domain(
    proof_mode: ProofMode,
    guest_elf_hash: B256,
    program_vkey_hash: B256,
    fork_ruleset_id: Bytes,
    admission_domain_id: AdmissionDomainId,
    encryption_binding_suite_id: EncryptionBindingSuiteId,
) -> VerifyResult<ProofBackendManifest> {
    if !matches!(
        proof_mode,
        ProofMode::Sp1Compressed | ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk
    ) {
        return Err(VerifyError::UnsupportedProofFormat(
            "production SP1 preflight requires compressed, Groth16, or PLONK".into(),
        ));
    }
    if !encryption_binding_suite_id.is_admission_supported() {
        return Err(VerifyError::ManifestMismatch(
            "production SP1 admission requires a supported encryption binding suite".into(),
        ));
    }
    let manifest = sp1_manifest_with_binding(
        proof_mode,
        guest_elf_hash,
        program_vkey_hash,
        fork_ruleset_id,
        admission_domain_id,
        encryption_binding_suite_id,
        false,
    );
    manifest
        .validate_common_invariants()
        .map_err(VerifyError::ManifestMismatch)?;
    ensure_supported_sp1_manifest(&manifest)?;
    Ok(manifest)
}

/// Build an admission-eligible SP1 production manifest from pinned guest artifacts.
///
/// This is the manifest shape used by the production local SP1 prover once the
/// guest ELF and SP1 program verifying key have been generated from the real
/// leaf relation.
pub fn sp1_production_admission_manifest_for_domain(
    proof_mode: ProofMode,
    guest_elf_hash: B256,
    program_vkey_hash: B256,
    fork_ruleset_id: Bytes,
    admission_domain_id: AdmissionDomainId,
    encryption_binding_suite_id: EncryptionBindingSuiteId,
) -> VerifyResult<ProofBackendManifest> {
    if !matches!(proof_mode, ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk) {
        return Err(VerifyError::UnsupportedProofFormat(
            "production SP1 admission requires Groth16 or PLONK".into(),
        ));
    }
    if !encryption_binding_suite_id.is_admission_supported() {
        return Err(VerifyError::ManifestMismatch(
            "production SP1 admission requires a supported encryption binding suite".into(),
        ));
    }
    let manifest = sp1_manifest_with_binding(
        proof_mode,
        guest_elf_hash,
        program_vkey_hash,
        fork_ruleset_id,
        admission_domain_id,
        encryption_binding_suite_id,
        true,
    );
    manifest
        .validate_common_invariants()
        .map_err(VerifyError::ManifestMismatch)?;
    ensure_supported_sp1_manifest(&manifest)?;
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
fn sp1_manifest_with_binding(
    proof_mode: ProofMode,
    guest_elf_hash: B256,
    program_vkey_hash: B256,
    fork_ruleset_id: Bytes,
    admission_domain_id: AdmissionDomainId,
    encryption_binding_suite_id: EncryptionBindingSuiteId,
    admission_eligible: bool,
) -> ProofBackendManifest {
    let trusted_setup = match proof_mode {
        ProofMode::Sp1Groth16 => TrustedSetupKind::CircuitSpecific,
        ProofMode::Sp1Plonk => TrustedSetupKind::Universal,
        _ => TrustedSetupKind::None,
    };
    let zero_knowledge = matches!(proof_mode, ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk);
    let snark_mode = matches!(proof_mode, ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk);
    let compressed_mode = matches!(proof_mode, ProofMode::Sp1Compressed);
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
        encryption_binding_suite_id,
        fork_ruleset_id,
        admission_domain_id,
        program_identity: ProgramIdentity::Sp1 {
            sp1_version: SP1_CIRCUIT_VERSION.into(),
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
            remote_prover: if admission_eligible {
                RemoteProverProfile::LocalOnly
            } else {
                RemoteProverProfile::Unknown
            },
            dev_or_fake_modes_disabled: true,
            assumptions: if snark_mode && admission_eligible {
                "SP1 Groth16/PLONK verification through sp1-verifier; local SP1 prover uses manifest-pinned guest ELF, program verifying-key hash, and circuit verifier-key hash; guest enforces the native leaf relation and production encryption binding".into()
            } else if snark_mode {
                "SP1 Groth16/PLONK verification through sp1-verifier; program verifying-key hash and circuit verifier-key hash are manifest-pinned; non-admission preflight manifest".into()
            } else if compressed_mode {
                "SP1 compressed proof verification through sp1-verifier; program verifying-key hash is manifest-pinned; non-admission preflight manifest; not claimed zero-knowledge for GhostPool privacy".into()
            } else {
                "SP1 core mode is fail-closed for GhostPool admission".into()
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
    use slop_algebra::PrimeField32;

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

    fn sp1_bytes32_from_digest_words_for_test(words: [u32; 8]) -> B256 {
        let mut bytes = [0u8; 32];
        for (index, word) in words.into_iter().enumerate() {
            let shift = SP1_VKEY_DIGEST_WORD_BITS * (SP1_VKEY_DIGEST_WORDS - 1 - index);
            write_bits_from_lsb(&mut bytes, shift, SP1_VKEY_DIGEST_WORD_BITS, word);
        }
        B256::from(bytes)
    }

    fn write_bits_from_lsb(bytes: &mut [u8; 32], shift: usize, width: usize, value: u32) {
        let bits_per_byte = u8::BITS as usize;
        for bit in 0..width {
            let bit_value = ((value >> bit) & 1) as u8;
            let target_bit = shift + bit;
            let byte_from_lsb = target_bit / bits_per_byte;
            let bit_in_byte = target_bit % bits_per_byte;
            let byte_index = bytes.len() - 1 - byte_from_lsb;
            bytes[byte_index] |= bit_value << bit_in_byte;
        }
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
    async fn sp1_core_verifier_fails_closed() {
        let manifest = sp1_manifest(
            ProofMode::Sp1Core,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let verifier = Sp1Verifier::from_manifest(manifest).unwrap();
        let err = verifier
            .verify(&LeafProof::new(vec![0u8; 32]), &inputs)
            .await
            .unwrap_err();

        assert!(matches!(err, VerifyError::UnsupportedProofFormat(_)));
    }

    #[test]
    fn sp1_compressed_vkey_digest_decodes_bytes32_raw_shape() {
        let words = [1, 2, 3, 4, 5, 6, 7, 8];
        let hash = sp1_bytes32_from_digest_words_for_test(words);
        let digest = sp1_vkey_digest_from_bytes32(hash).unwrap();

        assert_eq!(hash.as_slice()[0], 0);
        for (actual, expected) in digest.iter().zip(words) {
            assert_eq!(actual.as_canonical_u32(), expected);
        }
    }

    #[tokio::test]
    async fn sp1_compressed_verifier_reaches_sdk_for_matching_fake_envelope() {
        let manifest = sp1_production_preflight_manifest_for_domain(
            ProofMode::Sp1Compressed,
            B256::repeat_byte(0x11),
            sp1_bytes32_from_digest_words_for_test([1, 2, 3, 4, 5, 6, 7, 8]),
            Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            DEFAULT_ADMISSION_DOMAIN_ID,
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        )
        .unwrap();
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let proof = Sp1ProofEnvelope {
            proof_mode: ProofMode::Sp1Compressed,
            sp1_version: SP1_CIRCUIT_VERSION.into(),
            proof_bytes: Bytes::from_static(b"not a real compressed proof"),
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
            sp1_version: SP1_CIRCUIT_VERSION.into(),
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
    async fn sp1_verifier_rejects_envelope_mode_mismatch_before_sdk() {
        // A proof whose envelope mode differs from the manifest mode must be
        // rejected before any SNARK verification. This is the "compressed proof
        // presented to a Groth16 (admission) gate" path.
        let manifest = sp1_manifest(
            ProofMode::Sp1Groth16,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
        );
        let inputs = inputs(manifest.protocol_hash().unwrap());
        let proof = Sp1ProofEnvelope {
            proof_mode: ProofMode::Sp1Compressed,
            sp1_version: SP1_CIRCUIT_VERSION.into(),
            proof_bytes: Bytes::from_static(b"not a real proof"),
            public_values: Bytes::from(encode_sp1_journal(&manifest, &inputs).unwrap()),
            provenance_metadata: None,
        };
        let verifier = Sp1Verifier::from_manifest(manifest).unwrap();
        let err = verifier
            .verify(&LeafProof::new(proof.encode()), &inputs)
            .await
            .unwrap_err();

        assert!(matches!(err, VerifyError::UnsupportedProofFormat(_)));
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
            sp1_version: SP1_CIRCUIT_VERSION.into(),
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
    fn default_sp1_snark_manifest_is_non_admission_preflight() {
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
                .contains("non-admission preflight manifest")
        );
        Sp1Verifier::from_manifest(manifest).unwrap();

        let compressed = sp1_production_preflight_manifest_for_domain(
            ProofMode::Sp1Compressed,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            DEFAULT_ADMISSION_DOMAIN_ID,
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        )
        .unwrap();
        assert!(!compressed.security.admission_eligible);
        assert!(!compressed.security.zero_knowledge);
        assert_eq!(compressed.proof_mode, ProofMode::Sp1Compressed);
        assert!(
            compressed
                .security
                .assumptions
                .contains("not claimed zero-knowledge")
        );
        Sp1Verifier::from_manifest(compressed).unwrap();
    }

    #[test]
    fn sp1_production_preflight_manifest_requires_supported_binding_and_is_non_admission() {
        let err = sp1_production_preflight_manifest_for_domain(
            ProofMode::Sp1Plonk,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            DEFAULT_ADMISSION_DOMAIN_ID,
            EncryptionBindingSuiteId::default(),
        )
        .unwrap_err();
        assert!(matches!(err, VerifyError::ManifestMismatch(_)));

        let manifest = sp1_production_preflight_manifest_for_domain(
            ProofMode::Sp1Plonk,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            DEFAULT_ADMISSION_DOMAIN_ID,
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        )
        .unwrap();
        assert!(!manifest.security.admission_eligible);
        assert_eq!(manifest.proof_mode, ProofMode::Sp1Plonk);
        assert!(
            manifest
                .encryption_binding_suite_id
                .is_admission_supported()
        );
        Sp1Verifier::from_manifest(manifest).unwrap();
    }

    #[test]
    fn sp1_admission_manifest_builder_marks_manifest_shape_admission_eligible() {
        // Synthetic hashes exercise manifest invariants only. The production
        // prover setup derives these from a real ELF and SP1 proving key.
        let manifest = sp1_production_admission_manifest_for_domain(
            ProofMode::Sp1Plonk,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            DEFAULT_ADMISSION_DOMAIN_ID,
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        )
        .unwrap();

        assert!(manifest.security.admission_eligible);
        assert!(manifest.security.zero_knowledge);
        assert!(matches!(
            manifest.security.remote_prover,
            RemoteProverProfile::LocalOnly
        ));
        assert_eq!(manifest.proof_mode, ProofMode::Sp1Plonk);
        assert!(
            manifest
                .security
                .assumptions
                .contains("guest enforces the native leaf relation")
        );
        Sp1Verifier::from_manifest(manifest).unwrap();
    }
}
