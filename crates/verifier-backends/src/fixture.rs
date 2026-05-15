//! Deterministic leaf-proof backend for tests.
//!
//! This backend is not cryptographically secure. It exists to exercise mempool
//! policy and RPC flows without a proving system.

use alloy_primitives::{B256, keccak256};
use async_trait::async_trait;
use ghostpool_primitives::{LeafProof, LeafPublicInputs};
use ghostpool_proof_types::ProofBackendManifest;
use ghostpool_verifier::{LeafVerifier, ProofReport, VerifyError, VerifyResult};
use std::time::Instant;

/// Deterministic insecure fixture verifier.
#[derive(Debug, Clone)]
pub struct InsecureFixtureVerifier {
    manifest: ProofBackendManifest,
    reject_all: bool,
}

impl Default for InsecureFixtureVerifier {
    fn default() -> Self {
        Self {
            manifest: ProofBackendManifest::insecure_fixture(),
            reject_all: false,
        }
    }
}

impl InsecureFixtureVerifier {
    /// Create a new fixture verifier.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a fixture verifier with an explicit manifest.
    ///
    /// This is useful for production-like harnesses that need fixture proof
    /// bytes while still exercising the same protocol binding selected by the
    /// client preparation path.
    pub fn with_manifest(manifest: ProofBackendManifest) -> VerifyResult<Self> {
        manifest
            .validate_common_invariants()
            .map_err(VerifyError::ManifestMismatch)?;
        if !manifest.is_insecure_fixture() {
            return Err(VerifyError::ManifestMismatch(
                "fixture verifier requires a fixture manifest".into(),
            ));
        }
        Ok(Self {
            manifest,
            reject_all: false,
        })
    }

    /// Create a backend that rejects all proofs.
    pub fn rejecting() -> Self {
        Self {
            reject_all: true,
            ..Self::default()
        }
    }

    fn compute_leaf_hash(
        manifest: &ProofBackendManifest,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<B256> {
        let mut input = Vec::new();
        input.extend_from_slice(b"INSECURE_FIXTURE_LEAF_PROOF");
        input.extend_from_slice(manifest.leaf_public_inputs_hash(inputs)?.as_slice());
        Ok(keccak256(input))
    }
}

#[async_trait]
impl LeafVerifier for InsecureFixtureVerifier {
    fn manifest(&self) -> &ProofBackendManifest {
        &self.manifest
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        let started = Instant::now();

        if self.reject_all {
            return Err(VerifyError::InvalidProof);
        }

        let expected_protocol_hash = self.protocol_hash()?;
        if inputs.protocol_hash != expected_protocol_hash {
            return Err(VerifyError::ProtocolHashMismatch {
                expected: expected_protocol_hash,
                got: inputs.protocol_hash,
            });
        }

        if proof.data.len() != 32 {
            return Err(VerifyError::MalformedProof(format!(
                "expected 32 bytes, got {}",
                proof.data.len()
            )));
        }

        let expected = Self::compute_leaf_hash(&self.manifest, inputs)?;
        if proof.data.as_ref() == expected.as_slice() {
            Ok(
                ProofReport::new(self.manifest(), proof, inputs, started.elapsed())?
                    .with_warning("fixture proof is deterministic and test-only"),
            )
        } else {
            Err(VerifyError::InvalidProof)
        }
    }
}

/// Fixture proof generation helpers.
pub mod fixtures {
    use super::*;

    /// Create a deterministic insecure proof for leaf inputs and manifest.
    pub fn make_insecure_leaf_proof_with_manifest(
        manifest: &ProofBackendManifest,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<LeafProof> {
        let hash = InsecureFixtureVerifier::compute_leaf_hash(manifest, inputs)?;
        Ok(LeafProof::new(hash.as_slice().to_vec()))
    }

    /// Create a deterministic insecure proof for leaf inputs.
    pub fn make_insecure_leaf_proof(inputs: &LeafPublicInputs) -> LeafProof {
        let manifest = ProofBackendManifest::insecure_fixture();
        make_insecure_leaf_proof_with_manifest(&manifest, inputs)
            .expect("fixture manifest uses a supported commitment suite")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;
    use ghostpool_primitives::{
        ChainAnchor, CiphertextCommitment, NullifierIndex, PayloadCommitment, PublicMetaCommitment,
        TxCommit,
    };
    use ghostpool_proof_types::ProofBackendKind;

    fn test_leaf_inputs() -> LeafPublicInputs {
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
            ProofBackendManifest::insecure_fixture()
                .protocol_hash()
                .unwrap(),
            1,
        )
    }

    #[tokio::test]
    async fn leaf_proof_roundtrip() {
        let backend = InsecureFixtureVerifier::new();
        let inputs = test_leaf_inputs();
        let proof = fixtures::make_insecure_leaf_proof(&inputs);

        let report = LeafVerifier::verify(&backend, &proof, &inputs)
            .await
            .unwrap();
        assert_eq!(report.backend_kind, ProofBackendKind::Fixture);
        assert_eq!(report.protocol_hash, backend.protocol_hash().unwrap());
    }

    #[tokio::test]
    async fn leaf_proof_wrong_inputs() {
        let backend = InsecureFixtureVerifier::new();
        let inputs1 = test_leaf_inputs();
        let mut inputs2 = test_leaf_inputs();
        inputs2.chain_id = 2;

        let proof = fixtures::make_insecure_leaf_proof(&inputs1);

        assert!(
            LeafVerifier::verify(&backend, &proof, &inputs2)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rejecting_backend() {
        let backend = InsecureFixtureVerifier::rejecting();
        let inputs = test_leaf_inputs();
        let proof = fixtures::make_insecure_leaf_proof(&inputs);

        assert!(
            LeafVerifier::verify(&backend, &proof, &inputs)
                .await
                .is_err()
        );
    }
}
