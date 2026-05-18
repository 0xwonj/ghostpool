//! Error types for chain operations.

use alloy_primitives::B256;

/// Result type for chain operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors that can occur during chain operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Block not found by hash.
    #[error("block not found: {0}")]
    BlockNotFound(B256),

    /// Block not found by number.
    #[error("block number not found: {0}")]
    BlockNumberNotFound(u64),

    /// State not available for the requested block.
    #[error("state not available for block: {0}")]
    StateNotAvailable(B256),

    /// Database error.
    #[error("database error: {0}")]
    Database(String),

    /// Invalid provider request or configuration.
    #[error("invalid request: {0}")]
    InvalidRequest(String),

    /// Local synthetic projection was rejected before block append.
    #[error("local synthetic projection rejected: {0}")]
    ProjectionRejected(String),

    /// External provider error.
    #[error("provider error: {0}")]
    Provider(String),

    /// Provider not initialized or unavailable.
    #[error("provider unavailable: {0}")]
    ProviderUnavailable(String),

    /// Chain event receiver lagged and missed events.
    #[error("{stream} event receiver lagged by {skipped} events")]
    EventLagged {
        /// Event stream name.
        stream: &'static str,
        /// Number of skipped events reported by the broadcast channel.
        skipped: u64,
    },
}
