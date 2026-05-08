//! Pool traits and shared types.

use std::sync::Arc;

use async_trait::async_trait;
use ghostpool_primitives::{Nullifier, TxEnvelope};
use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Origin of a submitted transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionOrigin {
    /// Submitted by this node's user — never evicted by capacity limits.
    Local,
    /// Received from P2P network.
    External,
    /// Submitted via private channel.
    Private,
}

/// Outcome of a successful submission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitResult {
    /// Transaction was added to the verified pool.
    Verified,
    /// Transaction replaced an existing one with the same nullifier.
    Replaced { old_nullifier: Nullifier },
}

/// Pool statistics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolStats {
    /// Number of verified transactions.
    pub verified_count: usize,
    /// Total size of verified transactions in bytes.
    pub verified_size_bytes: usize,
    /// Current block height tracked by the pool.
    pub current_height: u64,
}

/// Checks nullifier conflicts against pool and confirmed sets.
///
/// This trait abstracts nullifier lookups so the admission pipeline
/// can check without holding DashMap guards.
pub trait NullifierChecker: Send + Sync {
    /// Whether the nullifier exists in the pending pool.
    fn contains(&self, nullifier: &Nullifier) -> bool;

    /// Whether the nullifier has been confirmed on-chain.
    fn is_confirmed(&self, nullifier: &Nullifier) -> bool;
}

/// Core pool interface.
///
/// Uses `#[async_trait]` for `dyn` dispatch compatibility.
#[async_trait]
pub trait TransactionPool: Send + Sync + 'static {
    /// Submit a transaction through the admission pipeline.
    async fn add_transaction(
        &self,
        origin: TransactionOrigin,
        tx: TxEnvelope,
    ) -> Result<SubmitResult>;

    /// Get a transaction by nullifier.
    fn get(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>>;

    /// Remove a transaction by nullifier.
    fn remove(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>>;

    /// Check if a nullifier exists in the pool.
    fn contains(&self, id: &Nullifier) -> bool;

    /// Number of transactions in the pool.
    fn pool_size(&self) -> usize;

    /// Pool statistics snapshot.
    fn stats(&self) -> PoolStats;

    /// Update the current block height.
    fn set_block_height(&self, height: u64);
}
