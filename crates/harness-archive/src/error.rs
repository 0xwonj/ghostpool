//! Harness error types.

use thiserror::Error;

/// Result type for harness operations.
pub type HarnessResult<T> = Result<T, HarnessError>;

/// Errors returned by the harness.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HarnessError {
    /// Filesystem failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Chain provider failure.
    #[error("chain error: {0}")]
    Chain(#[from] ghostpool_chain::Error),
    /// Client preparation failure.
    #[error("client error: {0}")]
    Client(#[from] ghostpool_client::ClientError),
    /// Mempool failure.
    #[error("mempool error: {0}")]
    Mempool(#[from] ghostpool_mempool::Error),
    /// Prover failure.
    #[error("prover error: {0}")]
    Prover(#[from] ghostpool_prover::ProverError),
    /// Concrete prover backend failure.
    #[error("prover backend error: {0}")]
    ProverBackend(#[from] ghostpool_prover_backends::ProverBackendError),
    /// Verifier failure.
    #[error("verifier error: {0}")]
    Verifier(#[from] ghostpool_verifier::VerifyError),
    /// Cryptographic primitive failure.
    #[error("crypto error: {0}")]
    Crypto(#[from] ghostpool_crypto::CryptoError),
    /// Invalid harness configuration.
    #[error("invalid harness config: {0}")]
    InvalidConfig(String),
    /// Scenario assertion failed.
    #[error("scenario assertion failed: {0}")]
    ScenarioAssertion(String),
    /// Requested mode is not available in this build.
    #[error("unsupported harness mode: {0}")]
    Unsupported(String),
}
