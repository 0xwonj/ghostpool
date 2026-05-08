//! Pool-specific errors.

use alloy_primitives::{B256, U256};
use ghostpool_primitives::{Nullifier, TxCommit};
use ghostpool_proof::VerifyError;

/// Result type for pool operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Errors that can occur during pool operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Pool is at capacity.
    #[error("pool full: {current}/{max}")]
    PoolFull { current: usize, max: usize },

    /// Transaction with this nullifier already exists.
    #[error("duplicate transaction: {0}")]
    DuplicateTransaction(Nullifier),

    /// Transaction not found in pool.
    #[error("transaction not found: {0}")]
    TransactionNotFound(Nullifier),

    /// Nullifier already confirmed on-chain.
    #[error("nullifier already used on-chain: {0}")]
    NullifierUsed(Nullifier),

    /// Proof verification failed.
    #[error("proof verification failed")]
    ProofVerification(#[source] VerifyError),

    /// Chain provider error.
    #[error("chain provider error")]
    Chain(#[from] ghostpool_chain::Error),

    /// Anchor block is outside the freshness window or not canonical.
    #[error(
        "stale or non-canonical leaf anchor {anchor} at height {current_height} (window {window})"
    )]
    StaleLeafAnchor {
        anchor: B256,
        current_height: u64,
        window: u64,
    },

    /// Ciphertext commitment does not match the encrypted payload.
    #[error("invalid ciphertext commitment: expected {expected}, got {got}")]
    InvalidCiphertextCommitment { expected: B256, got: B256 },

    /// Transaction commitment does not match the canonical envelope commitment.
    #[error("invalid transaction commitment: expected {expected}, got {got}")]
    InvalidTxCommitment { expected: TxCommit, got: TxCommit },

    /// Envelope exceeds maximum size.
    #[error("envelope too large: {size} > {max}")]
    EnvelopeTooLarge { size: usize, max: usize },

    /// Domain binding mismatch.
    #[error("invalid domain binding: expected chain {expected_chain}, got {got_chain}")]
    InvalidDomainBinding { expected_chain: u64, got_chain: u64 },

    /// Protocol version mismatch.
    #[error("version mismatch: expected {expected}, got {got}")]
    VersionMismatch { expected: u8, got: u8 },

    /// Replacement transaction does not meet minimum fee-cap bump.
    #[error("replacement rejected: fee cap {new_fee_cap} < {existing_fee_cap} + {min_bump}%")]
    ReplacementRejected {
        existing_fee_cap: U256,
        new_fee_cap: U256,
        min_bump: u64,
    },

    /// Invalid configuration value.
    #[error("invalid config: {0}")]
    InvalidConfig(String),
}

impl Error {
    /// Whether this error is transient and the operation may succeed on retry.
    pub fn is_retriable(&self) -> bool {
        matches!(self, Self::PoolFull { .. } | Self::Chain(_))
    }

    /// Whether the transaction should be permanently dropped.
    pub fn should_drop(&self) -> bool {
        matches!(
            self,
            Self::ProofVerification(_)
                | Self::NullifierUsed(_)
                | Self::StaleLeafAnchor { .. }
                | Self::InvalidCiphertextCommitment { .. }
                | Self::InvalidTxCommitment { .. }
                | Self::InvalidDomainBinding { .. }
                | Self::VersionMismatch { .. }
                | Self::EnvelopeTooLarge { .. }
        )
    }
}
