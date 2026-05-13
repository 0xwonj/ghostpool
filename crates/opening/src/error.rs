//! Error types for authenticated ciphertext opening.

/// Coarse failure class suitable for persisted opening state.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum OpeningFailureKind {
    /// Adapter could not decrypt or authenticate the ciphertext.
    InvalidCiphertext,
    /// Transcript scheme does not match the adapter or envelope.
    UnsupportedScheme,
    /// Adapter returned a non-secret implementation error.
    AdapterError,
}

/// Error returned by concrete opening adapters.
#[derive(Debug, Clone, thiserror::Error)]
#[non_exhaustive]
pub enum OpeningError {
    /// Ciphertext authentication or decryption failed.
    #[error("invalid ciphertext or decryption transcript")]
    InvalidCiphertext,
    /// Unsupported scheme identifier.
    #[error("unsupported opening scheme: {0}")]
    UnsupportedScheme(u16),
    /// Non-secret adapter error.
    #[error("opening adapter error: {0}")]
    Adapter(String),
}

impl OpeningError {
    pub(crate) fn failure_kind(&self) -> OpeningFailureKind {
        match self {
            Self::InvalidCiphertext => OpeningFailureKind::InvalidCiphertext,
            Self::UnsupportedScheme(_) => OpeningFailureKind::UnsupportedScheme,
            Self::Adapter(_) => OpeningFailureKind::AdapterError,
        }
    }
}
