//! Error types for proof verification.

use ghostpool_commitments::CommitmentError;
use ghostpool_primitives::ProtocolHash;
use thiserror::Error;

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

    /// Proof format is not supported by this backend.
    #[error("unsupported proof format: {0}")]
    UnsupportedProofFormat(String),

    /// Backend feature is not compiled or configured.
    #[error("unsupported backend feature: {0}")]
    UnsupportedBackendFeature(String),

    /// Proof or configuration does not match the backend manifest.
    #[error("manifest mismatch: {0}")]
    ManifestMismatch(String),

    /// Public inputs were constructed for a different protocol hash.
    #[error("protocol hash mismatch: expected {expected}, got {got}")]
    ProtocolHashMismatch {
        /// Expected manifest-derived protocol hash.
        expected: ProtocolHash,
        /// Protocol hash carried in public inputs.
        got: ProtocolHash,
    },

    /// Verifier identity does not match the configured backend manifest.
    #[error("verifier identity mismatch: {0}")]
    VerifierIdentityMismatch(String),

    /// Public input encoding does not match the configured backend manifest.
    #[error("public input encoding mismatch: {0}")]
    PublicInputEncodingMismatch(String),

    /// Public inputs do not match the proof or backend journal.
    #[error("public input mismatch: {0}")]
    PublicInputMismatch(String),

    /// Commitment suite resolution failed.
    #[error(transparent)]
    Commitment(#[from] CommitmentError),

    /// Public inputs do not match the expected format.
    #[error("invalid public inputs: {0}")]
    InvalidInputs(String),

    /// Guest program rejected the statement.
    #[error("guest rejected statement: {0}")]
    GuestRejectedStatement(String),

    /// Backend is unavailable.
    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),

    /// Backend error.
    #[error("backend error: {0}")]
    Backend(String),

    /// Internal verifier error.
    #[error("internal verifier error: {0}")]
    InternalVerifierError(String),

    /// Verification timed out.
    #[error("verification timed out")]
    Timeout,
}

/// Result type for verification operations.
pub type VerifyResult<T> = Result<T, VerifyError>;
