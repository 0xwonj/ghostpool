//! SP1 prover host boundary.

use std::time::Instant;

use alloy_primitives::{B256, keccak256};
use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_primitives::{
    AdmissionDomainId, DEFAULT_ADMISSION_DOMAIN_ID, DEFAULT_FORK_RULESET_ID,
    EncryptionBindingSuiteId, LeafProof, LeafPublicInputs,
};
use ghostpool_proof_types::{
    ProgramIdentity, ProofBackendKind, ProofBackendManifest, ProofMode, journal,
    proof_data::Sp1ProofEnvelope,
};
use ghostpool_prover::{
    LeafProver, LeafProvingOutput, LeafProvingRequest, ProverError, ProverPrivacyProfile,
    ProverReport,
};
use ghostpool_sp1_leaf_types::{Sp1LeafGuestInput, Sp1LeafInputError, encode_sp1_leaf_guest_input};
use ghostpool_statement::{LeafWitness, StatementConfig, StatementLimits};
use ghostpool_verifier_backends::{
    SP1_VERIFIER_SDK_VERSION, Sp1Verifier, sp1_production_admission_manifest_for_domain,
    sp1_production_preflight_manifest_for_domain,
};
use sp1_sdk::{
    CpuProver, Elf, HashableKey, ProveRequest, Prover, ProvingKey, SP1Proof,
    SP1ProofWithPublicValues, SP1ProvingKey, SP1Stdin, SP1VerifyingKey,
};

use crate::{ProverBackendError, ProverBackendResult};

/// Canonical domain for manifest-pinning the SP1 guest ELF bytes.
pub const DOMAIN_SP1_GUEST_ELF_HASH: &[u8] = b"ghostpool/sp1-guest-elf-hash/v1";

/// Concrete SP1 proof kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sp1ProofKind {
    /// SP1 compressed recursive proof for fast off-chain integration checks.
    Compressed,
    /// SP1 PLONK proof.
    Plonk,
    /// SP1 Groth16 proof.
    Groth16,
}

impl Sp1ProofKind {
    /// Convert to the backend-neutral proof mode.
    pub const fn proof_mode(self) -> ProofMode {
        match self {
            Self::Compressed => ProofMode::Sp1Compressed,
            Self::Plonk => ProofMode::Sp1Plonk,
            Self::Groth16 => ProofMode::Sp1Groth16,
        }
    }
}

/// SP1 prover host configuration.
#[derive(Debug, Clone)]
pub struct Sp1ProverConfig {
    /// Target SP1 proof kind.
    pub proof_kind: Sp1ProofKind,
    /// Manifest expected to match the generated proof.
    pub manifest: ProofBackendManifest,
}

impl Sp1ProverConfig {
    /// Create a configuration after checking the manifest proof mode and
    /// production SP1 verifier support.
    pub fn new(
        proof_kind: Sp1ProofKind,
        manifest: ProofBackendManifest,
    ) -> ProverBackendResult<Self> {
        if manifest.proof_mode != proof_kind.proof_mode() {
            return Err(ProverBackendError::ManifestMismatch(format!(
                "manifest proof mode {:?} does not match selected SP1 proof kind {:?}",
                manifest.proof_mode, proof_kind
            )));
        }
        if !matches!(manifest.backend_kind, ProofBackendKind::Sp1) {
            return Err(ProverBackendError::ManifestMismatch(
                "SP1 prover requires ProofBackendKind::Sp1".into(),
            ));
        }
        if !manifest.security.admission_eligible && proof_kind != Sp1ProofKind::Compressed {
            return Err(ProverBackendError::ManifestMismatch(
                "SP1 host prover requires an admission-eligible production manifest".into(),
            ));
        }
        if proof_kind == Sp1ProofKind::Compressed && manifest.security.admission_eligible {
            return Err(ProverBackendError::ManifestMismatch(
                "SP1 compressed prover uses non-admission preflight manifests".into(),
            ));
        }
        Sp1Verifier::from_manifest(manifest.clone())
            .map_err(|err| ProverBackendError::ManifestMismatch(err.to_string()))?;
        Ok(Self {
            proof_kind,
            manifest,
        })
    }
}

/// Local CPU SP1 prover for the GhostPool leaf guest.
#[derive(Clone)]
pub struct Sp1LeafCpuProver {
    config: Sp1ProverConfig,
    prover: CpuProver,
    proving_key: SP1ProvingKey,
}

impl Sp1LeafCpuProver {
    /// Build a local CPU prover from a compiled SP1 guest ELF.
    ///
    /// Setup derives the SP1 program verifying key from the exact ELF and then
    /// constructs a manifest that pins both artifacts. SNARK modes use
    /// admission-eligible production manifests; compressed mode uses the same
    /// production binding but remains a non-admission preflight path.
    pub async fn setup(
        proof_kind: Sp1ProofKind,
        elf: impl Into<Elf>,
        fork_ruleset_id: Bytes,
        admission_domain_id: AdmissionDomainId,
        encryption_binding_suite_id: EncryptionBindingSuiteId,
    ) -> ProverBackendResult<Self> {
        let elf = elf.into();
        let guest_elf_hash = sp1_guest_elf_hash(&elf);
        let prover = CpuProver::new().await;
        let proving_key = prover
            .setup(elf)
            .await
            .map_err(|err| ProverBackendError::Artifact(format!("SP1 setup failed: {err}")))?;
        let program_vkey_hash = sp1_program_vkey_hash(proving_key.verifying_key());
        let manifest = match proof_kind {
            Sp1ProofKind::Compressed => sp1_production_preflight_manifest_for_domain(
                proof_kind.proof_mode(),
                guest_elf_hash,
                program_vkey_hash,
                fork_ruleset_id,
                admission_domain_id,
                encryption_binding_suite_id,
            ),
            Sp1ProofKind::Plonk | Sp1ProofKind::Groth16 => {
                sp1_production_admission_manifest_for_domain(
                    proof_kind.proof_mode(),
                    guest_elf_hash,
                    program_vkey_hash,
                    fork_ruleset_id,
                    admission_domain_id,
                    encryption_binding_suite_id,
                )
            }
        }
        .map_err(|err| ProverBackendError::ManifestMismatch(err.to_string()))?;
        Self::from_parts(proof_kind, manifest, prover, proving_key)
    }

    /// Build a local CPU prover for the default GhostPool admission domain.
    pub async fn setup_default_domain(
        proof_kind: Sp1ProofKind,
        elf: impl Into<Elf>,
    ) -> ProverBackendResult<Self> {
        Self::setup(
            proof_kind,
            elf,
            Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            DEFAULT_ADMISSION_DOMAIN_ID,
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        )
        .await
    }

    fn from_parts(
        proof_kind: Sp1ProofKind,
        manifest: ProofBackendManifest,
        prover: CpuProver,
        proving_key: SP1ProvingKey,
    ) -> ProverBackendResult<Self> {
        let expected_vkey_hash = program_vkey_hash_from_manifest(&manifest)?;
        let actual_vkey_hash = sp1_program_vkey_hash(proving_key.verifying_key());
        if actual_vkey_hash != expected_vkey_hash {
            return Err(ProverBackendError::ManifestMismatch(format!(
                "SP1 proving key vkey hash {actual_vkey_hash:?} does not match manifest {expected_vkey_hash:?}"
            )));
        }
        Ok(Self {
            config: Sp1ProverConfig::new(proof_kind, manifest)?,
            prover,
            proving_key,
        })
    }

    /// Configured prover details.
    pub fn config(&self) -> &Sp1ProverConfig {
        &self.config
    }
}

#[async_trait]
impl LeafProver<LeafWitness> for Sp1LeafCpuProver {
    fn manifest(&self) -> &ProofBackendManifest {
        &self.config.manifest
    }

    async fn prove(
        &self,
        request: LeafProvingRequest<LeafWitness>,
    ) -> Result<LeafProvingOutput, ProverError> {
        let started_at = Instant::now();
        let input = build_sp1_leaf_guest_input(
            self.config.manifest.clone(),
            request.inputs.clone(),
            request.witness,
        )?;
        let encoded_input = encode_sp1_leaf_guest_input(&input).map_err(map_sp1_input_error)?;
        let mut stdin = SP1Stdin::new();
        stdin.write_slice(&encoded_input);

        let proof = prove_sp1(
            &self.prover,
            &self.proving_key,
            stdin,
            self.config.proof_kind,
        )
        .await?;
        let expected_public_values =
            journal::encode_sp1_journal(&self.config.manifest, &request.inputs)
                .map_err(|err| ProverError::ManifestMismatch(err.to_string()))?;
        let public_values = proof.public_values.to_vec();
        if public_values != expected_public_values {
            return Err(ProverError::WitnessRejected(
                "SP1 guest public values do not match expected GhostPool journal".into(),
            ));
        }
        let manifest_sp1_version = manifest_sp1_version(&self.config.manifest)?;
        let proof_sp1_version = normalize_sp1_version(&proof.sp1_version)?;
        if proof_sp1_version != manifest_sp1_version {
            return Err(ProverError::Backend(format!(
                "SP1 proof circuit version {proof_sp1_version} does not match manifest version {manifest_sp1_version}"
            )));
        }

        let proof_bytes = sp1_proof_bytes(&proof, self.config.proof_kind)?;
        if proof_bytes.is_empty() {
            return Err(ProverError::Backend(
                "SP1 returned empty proof bytes".into(),
            ));
        }
        let envelope = Sp1ProofEnvelope {
            proof_mode: self.config.proof_kind.proof_mode(),
            sp1_version: proof_sp1_version.to_owned(),
            proof_bytes: Bytes::from(proof_bytes),
            public_values: Bytes::from(public_values),
            provenance_metadata: Some(sp1_provenance_metadata(&proof)),
        };
        let leaf_proof = LeafProof::new(envelope.encode());
        let report = ProverReport::new(
            &self.config.manifest,
            &leaf_proof,
            &request.inputs,
            started_at.elapsed(),
            ProverPrivacyProfile {
                local_prover: true,
                remote_witness_disclosure: false,
                witness_disclosure:
                    "local SP1 CPU prover; private witness remains local to the witness holder"
                        .into(),
            },
        )?;

        Ok(LeafProvingOutput {
            proof: leaf_proof,
            report,
        })
    }
}

/// Hash the exact SP1 guest ELF bytes for manifest pinning.
pub fn sp1_guest_elf_hash(elf: &[u8]) -> B256 {
    let mut input = Vec::with_capacity(DOMAIN_SP1_GUEST_ELF_HASH.len() + elf.len());
    input.extend_from_slice(DOMAIN_SP1_GUEST_ELF_HASH);
    input.extend_from_slice(elf);
    keccak256(input)
}

/// Convert the SP1 program verifying key into the verifier-facing bytes32 hash.
pub fn sp1_program_vkey_hash(vkey: &SP1VerifyingKey) -> B256 {
    B256::from(vkey.bytes32_raw())
}

/// Construct and validate the SP1 guest input for one leaf proof request.
pub fn build_sp1_leaf_guest_input(
    manifest: ProofBackendManifest,
    inputs: LeafPublicInputs,
    witness: LeafWitness,
) -> Result<Sp1LeafGuestInput, ProverError> {
    let statement_config = StatementConfig {
        admission_domain_id: manifest.admission_domain_id,
        chain_id: inputs.chain_id,
        protocol_version: inputs.protocol_version,
        protocol_binding: manifest.protocol_binding(),
        allow_insecure_fixture_encryption_binding: false,
        limits: StatementLimits::default(),
    };
    let input = Sp1LeafGuestInput::new(manifest, statement_config, inputs, witness);
    input.validate().map_err(map_sp1_input_error)?;
    Ok(input)
}

async fn prove_sp1(
    prover: &CpuProver,
    proving_key: &SP1ProvingKey,
    stdin: SP1Stdin,
    proof_kind: Sp1ProofKind,
) -> Result<SP1ProofWithPublicValues, ProverError> {
    let result = match proof_kind {
        Sp1ProofKind::Compressed => prover.prove(proving_key, stdin).compressed().await,
        Sp1ProofKind::Plonk => prover.prove(proving_key, stdin).plonk().await,
        Sp1ProofKind::Groth16 => prover.prove(proving_key, stdin).groth16().await,
    };
    result.map_err(|err| ProverError::Backend(format!("SP1 proving failed: {err:#}")))
}

fn sp1_proof_bytes(
    proof: &SP1ProofWithPublicValues,
    proof_kind: Sp1ProofKind,
) -> Result<Vec<u8>, ProverError> {
    match (proof_kind, &proof.proof) {
        (Sp1ProofKind::Compressed, SP1Proof::Compressed(_)) => bincode::serialize(&proof.proof)
            .map_err(|err| {
                ProverError::Backend(format!("failed to serialize SP1 compressed proof: {err}"))
            }),
        (Sp1ProofKind::Compressed, other) => Err(ProverError::Backend(format!(
            "SP1 returned {other:?} proof for compressed request"
        ))),
        (Sp1ProofKind::Plonk, SP1Proof::Plonk(_))
        | (Sp1ProofKind::Groth16, SP1Proof::Groth16(_)) => Ok(proof.bytes()),
        (proof_kind, other) => Err(ProverError::Backend(format!(
            "SP1 returned {other:?} proof for {proof_kind:?} request"
        ))),
    }
}

fn program_vkey_hash_from_manifest(manifest: &ProofBackendManifest) -> ProverBackendResult<B256> {
    match &manifest.program_identity {
        ProgramIdentity::Sp1 {
            program_vkey_hash, ..
        } => Ok(*program_vkey_hash),
        _ => Err(ProverBackendError::ManifestMismatch(
            "SP1 prover requires SP1 program identity".into(),
        )),
    }
}

fn manifest_sp1_version(manifest: &ProofBackendManifest) -> Result<&str, ProverError> {
    match &manifest.program_identity {
        ProgramIdentity::Sp1 { sp1_version, .. } => Ok(sp1_version.as_str()),
        _ => Err(ProverError::ManifestMismatch(
            "SP1 prover requires SP1 program identity".into(),
        )),
    }
}

fn normalize_sp1_version(version: &str) -> Result<&str, ProverError> {
    let version = version.trim();
    if version.is_empty() {
        return Err(ProverError::Backend(
            "SP1 returned an empty circuit version".into(),
        ));
    }
    Ok(version)
}

fn map_sp1_input_error(error: Sp1LeafInputError) -> ProverError {
    match error {
        Sp1LeafInputError::ProtocolHashMismatch
        | Sp1LeafInputError::ChainIdMismatch
        | Sp1LeafInputError::ProtocolVersionMismatch
        | Sp1LeafInputError::AdmissionDomainMismatch
        | Sp1LeafInputError::StatementLimitsMismatch
        | Sp1LeafInputError::ProtocolBindingMismatch
        | Sp1LeafInputError::ManifestMismatch(_)
        | Sp1LeafInputError::UnsupportedProofMode
        | Sp1LeafInputError::UnsupportedEncryptionBindingSuite
        | Sp1LeafInputError::FixtureEncryptionEnabled => {
            ProverError::ManifestMismatch(error.to_string())
        }
        _ => ProverError::WitnessRejected(error.to_string()),
    }
}

fn sp1_provenance_metadata(proof: &SP1ProofWithPublicValues) -> Bytes {
    Bytes::from(format!(
        "sp1_sdk_version={SP1_VERIFIER_SDK_VERSION};sp1_circuit_version={}",
        normalize_sp1_version(&proof.sp1_version).unwrap_or("invalid")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostpool_statement::test_utils::production_fixture_with_protocol_binding;
    use ghostpool_verifier_backends::SP1_CIRCUIT_VERSION as SUPPORTED_SP1_CIRCUIT_VERSION;
    use sp1_sdk::SP1_CIRCUIT_VERSION as SDK_SP1_CIRCUIT_VERSION;

    fn test_manifest(proof_mode: ProofMode) -> ProofBackendManifest {
        sp1_production_admission_manifest_for_domain(
            proof_mode,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            DEFAULT_ADMISSION_DOMAIN_ID,
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        )
        .unwrap()
    }

    fn test_preflight_manifest(proof_mode: ProofMode) -> ProofBackendManifest {
        sp1_production_preflight_manifest_for_domain(
            proof_mode,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            DEFAULT_ADMISSION_DOMAIN_ID,
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        )
        .unwrap()
    }

    #[test]
    fn sp1_guest_elf_hash_is_stable_and_domain_separated() {
        let a = sp1_guest_elf_hash(b"elf-a");
        assert_eq!(a, sp1_guest_elf_hash(b"elf-a"));
        assert_ne!(a, sp1_guest_elf_hash(b"elf-b"));
        assert_ne!(a, keccak256(b"elf-a"));
    }

    #[test]
    fn supported_sp1_circuit_version_matches_sdk() {
        assert_eq!(
            SUPPORTED_SP1_CIRCUIT_VERSION,
            SDK_SP1_CIRCUIT_VERSION.trim()
        );
    }

    #[test]
    fn normalize_sp1_version_rejects_empty_values() {
        assert_eq!(normalize_sp1_version(" v6.1.0\n").unwrap(), "v6.1.0");
        assert!(matches!(
            normalize_sp1_version(" \n"),
            Err(ProverError::Backend(_))
        ));
    }

    #[test]
    fn prover_config_requires_admission_manifest() {
        let mut manifest = test_manifest(ProofMode::Sp1Plonk);
        manifest.security.admission_eligible = false;
        let err = Sp1ProverConfig::new(Sp1ProofKind::Plonk, manifest).unwrap_err();
        assert!(matches!(err, ProverBackendError::ManifestMismatch(_)));
    }

    #[test]
    fn prover_config_allows_compressed_preflight_manifest() {
        let manifest = test_preflight_manifest(ProofMode::Sp1Compressed);

        assert!(!manifest.security.admission_eligible);
        assert!(!manifest.security.zero_knowledge);
        Sp1ProverConfig::new(Sp1ProofKind::Compressed, manifest).unwrap();
    }

    #[test]
    fn guest_input_builder_uses_manifest_protocol_binding() {
        let manifest = test_manifest(ProofMode::Sp1Plonk);
        let fixture = production_fixture_with_protocol_binding(manifest.protocol_binding());
        let input =
            build_sp1_leaf_guest_input(manifest.clone(), fixture.inputs.clone(), fixture.witness)
                .unwrap();

        assert_eq!(
            input.statement_config.protocol_binding,
            manifest.protocol_binding()
        );
        assert_eq!(input.statement_config.limits, StatementLimits::default());
        encode_sp1_leaf_guest_input(&input).unwrap();
    }

    #[test]
    fn guest_input_builder_rejects_public_input_protocol_mismatch() {
        let manifest = test_manifest(ProofMode::Sp1Plonk);
        let mut fixture = production_fixture_with_protocol_binding(manifest.protocol_binding());
        fixture.inputs.protocol_hash =
            ghostpool_primitives::ProtocolHash::from_raw(B256::repeat_byte(0x99));

        let err = match build_sp1_leaf_guest_input(manifest, fixture.inputs, fixture.witness) {
            Ok(_) => panic!("protocol mismatch unexpectedly accepted"),
            Err(err) => err,
        };
        assert!(matches!(err, ProverError::ManifestMismatch(_)));
    }
}
