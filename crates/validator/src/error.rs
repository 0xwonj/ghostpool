//! Node-level errors.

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

    /// Node is already running.
    #[error("node already running")]
    AlreadyRunning,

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
