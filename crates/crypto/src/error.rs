//! Error types for GhostPool cryptographic primitives.

use bytes::Bytes;
use thiserror::Error;

/// Errors from GhostPool cryptographic primitives.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum CryptoError {
    /// The requested slot hash-to-curve suite is not supported by this build.
    #[error("unsupported nullifier H2C suite: {suite_id:?}")]
    UnsupportedNullifierH2cSuite {
        /// Unsupported suite identifier.
        suite_id: Bytes,
    },

    /// SEC1 point encoding is malformed or unsupported.
    #[error("invalid compressed SEC1 point encoding")]
    InvalidSec1Encoding,

    /// SEC1 point does not decode to a valid secp256k1 point.
    #[error("invalid secp256k1 curve point")]
    InvalidCurvePoint,

    /// The identity point is not accepted.
    #[error("identity point is not accepted")]
    IdentityPoint,

    /// Scalar is zero or outside the secp256k1 scalar field.
    #[error("invalid secp256k1 scalar")]
    InvalidScalar,

    /// Hash-to-curve failed.
    #[error("hash-to-curve failed")]
    HashToCurveFailed,

    /// DLEQ proof verification failed.
    #[error("DLEQ verification failed")]
    DleqVerificationFailed,

    /// Sender address derived from the public key does not match the slot address.
    #[error("DLEQ public key address does not match slot address")]
    AddressMismatch,

    /// Encrypted-envelope binding transcript is malformed.
    #[error("invalid encryption binding transcript")]
    InvalidEncryptionTranscript,

    /// Encrypted-envelope binding witness is malformed.
    #[error("invalid encryption binding witness")]
    InvalidEncryptionWitness,

    /// Encrypted-envelope binding verification failed.
    #[error("encryption binding verification failed")]
    EncryptionBindingFailed,
}
