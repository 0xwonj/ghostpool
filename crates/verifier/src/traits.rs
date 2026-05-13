//! Proof verification traits.

use async_trait::async_trait;
use ghostpool_primitives::{LeafProof, LeafPublicInputs, ProtocolHash};
use ghostpool_proof_types::ProofBackendManifest;

use crate::{ProofReport, VerifyError, VerifyResult};

/// Trait for leaf proof verification.
#[async_trait]
pub trait LeafVerifier: Send + Sync {
    /// Configured backend manifest.
    fn manifest(&self) -> &ProofBackendManifest;

    /// Manifest-derived protocol hash used by admission and public inputs.
    fn protocol_hash(&self) -> VerifyResult<ProtocolHash> {
        self.manifest().protocol_hash().map_err(VerifyError::from)
    }

    /// Verify a single leaf proof.
    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport>;

    /// Batch verify multiple leaf proofs.
    ///
    /// Default implementation verifies sequentially; real backends may optimize.
    async fn batch_verify(
        &self,
        proofs: &[LeafProof],
        inputs: &[LeafPublicInputs],
    ) -> VerifyResult<Vec<ProofReport>> {
        if proofs.len() != inputs.len() {
            return Err(VerifyError::InvalidInputs(
                "proof and input count mismatch".into(),
            ));
        }

        let mut reports = Vec::with_capacity(proofs.len());
        for (proof, input) in proofs.iter().zip(inputs.iter()) {
            reports.push(self.verify(proof, input).await?);
        }
        Ok(reports)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn _leaf_verifier_object_safe(_: &dyn LeafVerifier) {}
}
