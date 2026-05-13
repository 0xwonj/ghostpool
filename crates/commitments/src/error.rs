//! Errors from GhostPool commitment suite resolution.

use bytes::Bytes;
use thiserror::Error;

/// Result type for commitment-suite operations.
pub type CommitmentResult<T> = Result<T, CommitmentError>;

/// Errors from GhostPool commitment suite resolution.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum CommitmentError {
    /// The requested public commitment suite is not supported by this build.
    #[error("unsupported commitment suite: {suite_id:?}")]
    UnsupportedCommitmentSuite {
        /// Unsupported suite identifier.
        suite_id: Bytes,
    },
}
