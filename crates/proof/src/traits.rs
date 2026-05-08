//! Proof verification traits.

use async_trait::async_trait;
use ghostpool_primitives::LeafProof;
use thiserror::Error;

use crate::LeafPublicInputs;

/// Errors from proof verification.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// Proof verification failed.
    #[error("proof verification failed")]
    InvalidProof,

    /// Proof data is malformed.
    #[error("malformed proof data: {0}")]
    MalformedProof(String),

    /// Public inputs do not match the expected format.
    #[error("invalid public inputs: {0}")]
    InvalidInputs(String),

    /// Backend error.
    #[error("backend error: {0}")]
    Backend(String),

    /// Verification timed out.
    #[error("verification timed out")]
    Timeout,
}

/// Result type for verification operations.
pub type VerifyResult<T> = Result<T, VerifyError>;

/// Trait for leaf proof verification.
#[async_trait]
pub trait LeafVerifier: Send + Sync {
    /// Verify a single leaf proof.
    async fn verify(&self, proof: &LeafProof, inputs: &LeafPublicInputs) -> VerifyResult<()>;

    /// Batch verify multiple leaf proofs.
    ///
    /// Default implementation verifies sequentially; real backends may optimize.
    async fn batch_verify(
        &self,
        proofs: &[LeafProof],
        inputs: &[LeafPublicInputs],
    ) -> VerifyResult<()> {
        if proofs.len() != inputs.len() {
            return Err(VerifyError::InvalidInputs(
                "proof and input count mismatch".into(),
            ));
        }

        for (proof, input) in proofs.iter().zip(inputs.iter()) {
            self.verify(proof, input).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn _leaf_verifier_object_safe(_: &dyn LeafVerifier) {}
}
