//! Node-level errors.

use std::path::PathBuf;

/// Result type for node operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors that can occur during node operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Pool error.
    #[error("pool error")]
    Pool(#[source] ghostpool_mempool::Error),

    /// Chain error.
    #[error("chain error")]
    Chain(#[source] ghostpool_chain::Error),

    /// Configuration error.
    #[error("config error: {0}")]
    Config(String),

    /// Configuration file could not be read.
    #[error("failed to read config at {}: {source}", path.display())]
    ConfigRead {
        /// Config file path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Configuration file could not be parsed.
    #[error("failed to parse config at {}: {source}", path.display())]
    ConfigParse {
        /// Config file path.
        path: PathBuf,
        /// Underlying TOML parse error.
        #[source]
        source: toml::de::Error,
    },

    /// Configuration could not be serialized.
    #[error("failed to serialize config: {source}")]
    ConfigSerialize {
        /// Underlying TOML serialization error.
        #[source]
        source: toml::ser::Error,
    },

    /// Configuration file could not be written.
    #[error("failed to write config to {}: {source}", path.display())]
    ConfigWrite {
        /// Config file path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// A configured proof backend is not compiled in.
    #[error("{backend} verifier backend requires the validator {feature} feature")]
    ProofBackendUnavailable {
        /// Human-readable backend name.
        backend: &'static str,
        /// Required validator crate feature.
        feature: &'static str,
    },

    /// A non-fixture proof backend was selected without a manifest path.
    #[error("{backend} backend requires proof.manifest_path")]
    MissingProofManifestPath {
        /// Human-readable backend name.
        backend: &'static str,
    },

    /// Proof backend manifest could not be read.
    #[error("failed to read proof manifest at {}: {source}", path.display())]
    ProofManifestRead {
        /// Manifest file path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// JSON proof backend manifest could not be parsed.
    #[error("failed to parse JSON proof manifest at {}: {source}", path.display())]
    ProofManifestJsonParse {
        /// Manifest file path.
        path: PathBuf,
        /// Underlying JSON parse error.
        #[source]
        source: serde_json::Error,
    },

    /// TOML proof backend manifest could not be parsed.
    #[error("failed to parse TOML proof manifest at {}: {source}", path.display())]
    ProofManifestTomlParse {
        /// Manifest file path.
        path: PathBuf,
        /// Underlying TOML parse error.
        #[source]
        source: toml::de::Error,
    },

    /// Proof backend manifest extension is not supported.
    #[error("manifest path {} must end in .json or .toml", path.display())]
    UnsupportedProofManifestExtension {
        /// Manifest file path.
        path: PathBuf,
    },

    /// Proof backend manifest failed common structural validation.
    #[error("invalid proof backend manifest: {reason}")]
    ProofManifestInvariant {
        /// Validation failure message.
        reason: String,
    },

    /// Proof backend manifest was rejected by the selected verifier adapter.
    #[error("invalid proof backend manifest: {source}")]
    InvalidProofBackendManifest {
        /// Verifier-side manifest rejection.
        #[source]
        source: ghostpool_verifier::VerifyError,
    },

    /// Proof backend manifest does not match node domain configuration.
    #[error("proof manifest {field} mismatch: expected {expected}, got {got}")]
    ProofManifestMismatch {
        /// Mismatched manifest field.
        field: &'static str,
        /// Expected value.
        expected: String,
        /// Manifest value.
        got: String,
    },

    /// Node is already running.
    #[error("node already running")]
    AlreadyRunning,

    /// The configured chain event source ended unexpectedly.
    #[error("chain event source exhausted")]
    ChainEventSourceExhausted,

    /// Shutdown timed out.
    #[error("shutdown timed out")]
    ShutdownTimeout,
}

impl From<ghostpool_mempool::Error> for Error {
    fn from(e: ghostpool_mempool::Error) -> Self {
        Self::Pool(e)
    }
}

impl From<ghostpool_chain::Error> for Error {
    fn from(e: ghostpool_chain::Error) -> Self {
        Self::Chain(e)
    }
}
