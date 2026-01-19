//! Error types for GhostPool operations.

use alloy_primitives::{Address, B256};
use reth_storage_errors::provider::ProviderError;
use thiserror::Error;

/// Result type alias for GhostPool operations.
pub type Result<T> = std::result::Result<T, GhostPoolError>;

/// Errors that can occur during GhostPool operations.
#[derive(Debug, Error)]
pub enum GhostPoolError {
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Pool Errors
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    #[error("Pool is at capacity: {current}/{max}")]
    PoolFull { current: usize, max: usize },

    #[error("Transaction already exists: {0}")]
    DuplicateTransaction(B256),

    #[error("Transaction not found: {0}")]
    TransactionNotFound(B256),

    #[error("Orphan pool timeout for transaction: {0}")]
    OrphanTimeout(B256),

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // ZKP Verification Errors
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    #[error("Invalid leaf STARK proof for transaction: {0}")]
    InvalidLeafProof(B256),

    #[error("Invalid aggregate STARK proof")]
    InvalidAggregateProof,

    #[error("Proof verification timeout")]
    ProofVerificationTimeout,

    #[error("Nullifier already used: {0}")]
    NullifierReuse(B256),

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Fee/DoS Protection Errors
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    #[error("Insufficient occupancy fee: provided {provided}, required {required}")]
    InsufficientOccupancyFee { provided: u128, required: u128 },

    #[error("Account balance too low for 75% minimum occupancy: {address}")]
    InsufficientBalance { address: Address },

    #[error("Invalid nonce: expected {expected}, got {actual}")]
    InvalidNonce { expected: u64, actual: u64 },

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Dependency Errors (LogUp Hidden Dependencies)
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    #[error("Dependency cycle detected involving transaction: {0}")]
    DependencyCycle(B256),

    #[error("Parent transaction not found: {0}")]
    ParentNotFound(B256),

    #[error("Maximum dependency depth exceeded: {depth}/{max}")]
    MaxDependencyDepth { depth: usize, max: usize },

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // State Bridge Errors
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    #[error("State database error: {0}")]
    StateDb(String),

    #[error("Account not found: {0}")]
    AccountNotFound(Address),

    #[error("State root mismatch: expected {expected}, got {actual}")]
    StateRootMismatch { expected: B256, actual: B256 },

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Network Errors
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    #[error("Network error: {0}")]
    Network(String),

    #[error("Peer disconnected: {0}")]
    PeerDisconnected(String),

    #[error("Invalid protocol message")]
    InvalidProtocolMessage,

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Aggregator Errors
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    #[error("Aggregation failed: {0}")]
    AggregationFailed(String),

    #[error("Not enough transactions for aggregation: {count}/{min}")]
    InsufficientTransactionsForAggregation { count: usize, min: usize },

    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    // Generic Errors
    // ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Internal error: {0}")]
    Internal(String),

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Provider error: {0}")]
    Provider(#[from] ProviderError),

    #[error("Database error: {0}")]
    Database(#[from] eyre::Report),
}
