//! Deterministic leaf-proof backend for tests.
//!
//! This backend is not cryptographically secure. It exists to exercise mempool
//! policy and RPC flows without a proving system.

use alloy_primitives::B256;
use async_trait::async_trait;
use ghostpool_primitives::LeafProof;
use sha3::{Digest, Keccak256};

use crate::{LeafPublicInputs, LeafVerifier, VerifyError, VerifyResult};

/// Deterministic test backend.
#[derive(Debug, Clone, Default)]
pub struct StubBackend {
    reject_all: bool,
}

impl StubBackend {
    /// Create a new stub backend.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a backend that rejects all proofs.
    pub fn rejecting() -> Self {
        Self { reject_all: true }
    }

    /// Backend identifier.
    pub fn backend_id(&self) -> &'static str {
        "stub"
    }

    /// Backend version.
    pub fn version(&self) -> u8 {
        1
    }

    /// Create a deterministic proof for leaf inputs.
    pub fn make_leaf_proof(inputs: &LeafPublicInputs) -> LeafProof {
        let hash = Self::compute_leaf_hash(inputs);
        LeafProof::new(hash.as_slice().to_vec())
    }

    fn compute_leaf_hash(inputs: &LeafPublicInputs) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(b"STUB_LEAF_PROOF");
        hasher.update(inputs.hash().as_slice());
        B256::from_slice(&hasher.finalize())
    }
}

#[async_trait]
impl LeafVerifier for StubBackend {
    async fn verify(&self, proof: &LeafProof, inputs: &LeafPublicInputs) -> VerifyResult<()> {
        if self.reject_all {
            return Err(VerifyError::InvalidProof);
        }

        if proof.data.len() != 32 {
            return Err(VerifyError::MalformedProof(format!(
                "expected 32 bytes, got {}",
                proof.data.len()
            )));
        }

        let expected = Self::compute_leaf_hash(inputs);
        if proof.data.as_ref() == expected.as_slice() {
            Ok(())
        } else {
            Err(VerifyError::InvalidProof)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LeafVerifier;
    use ghostpool_primitives::{Nullifier, TxCommit};

    fn test_leaf_inputs() -> LeafPublicInputs {
        LeafPublicInputs::new(
            Nullifier::from_raw(B256::repeat_byte(0x01)),
            B256::repeat_byte(0x02),
            B256::repeat_byte(0x03),
            1,
            B256::repeat_byte(0x04),
            1,
            B256::repeat_byte(0x05),
            TxCommit::from_raw(B256::repeat_byte(0x06)),
        )
    }

    #[tokio::test]
    async fn leaf_proof_roundtrip() {
        let backend = StubBackend::new();
        let inputs = test_leaf_inputs();
        let proof = StubBackend::make_leaf_proof(&inputs);

        LeafVerifier::verify(&backend, &proof, &inputs)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn leaf_proof_wrong_inputs() {
        let backend = StubBackend::new();
        let inputs1 = test_leaf_inputs();
        let mut inputs2 = test_leaf_inputs();
        inputs2.chain_id = 2;

        let proof = StubBackend::make_leaf_proof(&inputs1);

        assert!(
            LeafVerifier::verify(&backend, &proof, &inputs2)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn rejecting_backend() {
        let backend = StubBackend::rejecting();
        let inputs = test_leaf_inputs();
        let proof = StubBackend::make_leaf_proof(&inputs);

        assert!(
            LeafVerifier::verify(&backend, &proof, &inputs)
                .await
                .is_err()
        );
    }
}
