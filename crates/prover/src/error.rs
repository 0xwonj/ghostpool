//! Error types for proof generation.

use thiserror::Error;

/// Errors from proof generation.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProverError {
    /// Commitment suite resolution failed.
    #[error(transparent)]
    Commitment(#[from] ghostpool_commitments::CommitmentError),

    /// The configured backend manifest is not valid for this prover.
    #[error("manifest mismatch: {0}")]
    ManifestMismatch(String),

    /// Witness does not satisfy the requested public inputs.
    #[error("witness rejected: {0}")]
    WitnessRejected(String),

    /// Prover backend is unavailable.
    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),

    /// Backend-specific prover failure.
    #[error("backend error: {0}")]
    Backend(String),

    /// Proving timed out.
    #[error("proving timed out")]
    Timeout,
}

/// Result type for proving operations.
pub type ProverResult<T> = Result<T, ProverError>;
