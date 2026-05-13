//! Error types for concrete prover backends.

use thiserror::Error;

/// Result type for prover backend operations.
pub type ProverBackendResult<T> = Result<T, ProverBackendError>;

/// Errors from concrete prover host adapters.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ProverBackendError {
    /// Backend manifest does not match this prover.
    #[error("manifest mismatch: {0}")]
    ManifestMismatch(String),

    /// Backend is not available in this build or environment.
    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),

    /// Proof artifact generation or loading failed.
    #[error("artifact error: {0}")]
    Artifact(String),

    /// Generic prover-port error.
    #[error(transparent)]
    Prover(#[from] ghostpool_prover::ProverError),
}
