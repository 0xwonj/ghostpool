//! Error types for user-side client operations.

use thiserror::Error;

/// Result type for client operations.
pub type ClientResult<T> = Result<T, ClientError>;

/// Errors from witness fetching, envelope preparation, proving, or submission.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ClientError {
    /// Client configuration is invalid.
    #[error("invalid client configuration: {0}")]
    InvalidConfig(&'static str),

    /// Transaction or request bytes are malformed.
    #[error("invalid transaction request: {0}")]
    InvalidRequest(&'static str),

    /// Witness provider failed.
    #[error("witness provider error: {0}")]
    WitnessProvider(String),

    /// Exact-block witness requirement was not satisfied.
    #[error("exact-block witness requirement failed: {0}")]
    ExactBlockWitness(String),

    /// Payload encryption failed.
    #[error("encryption error: {0}")]
    Encryption(String),

    /// Prover failed.
    #[error(transparent)]
    Prover(#[from] ghostpool_prover::ProverError),

    /// Validator submission failed.
    #[error("submission error: {0}")]
    Submission(String),

    /// Functionality is intentionally left for a later milestone slice.
    #[error("not implemented yet: {0}")]
    NotImplemented(&'static str),
}
