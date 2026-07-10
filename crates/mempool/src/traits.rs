//! Pool traits and shared types.

use std::sync::Arc;

use async_trait::async_trait;
use ghostpool_primitives::{NullifierIndex, PublicMeta, TxEnvelope};
use serde::{Deserialize, Serialize};

use crate::error::Result;

/// Origin of a submitted transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionOrigin {
    /// Submitted by this node's user.
    ///
    /// Currently informational only: capacity limits and stale-anchor
    /// eviction apply uniformly to all origins.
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
    Replaced { old_nullifier: NullifierIndex },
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
    fn contains(&self, nullifier: &NullifierIndex) -> bool;

    /// Whether the nullifier has been confirmed in the GhostPool admission domain.
    fn is_confirmed(&self, nullifier: &NullifierIndex) -> bool;

    /// Public metadata for a pending transaction with this nullifier, if any.
    fn pending_public_meta(&self, nullifier: &NullifierIndex) -> Option<PublicMeta>;

    /// Whether the verified pool is at capacity. Used to reject a new-nullifier
    /// envelope before proof verification when the pool is full (replacements of
    /// an existing pending nullifier must still proceed). Defaults to `false`
    /// so the authoritative post-proof capacity check remains the gate.
    fn is_full(&self) -> bool {
        false
    }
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

    /// Get a raw admitted envelope by nullifier for RPC/debugging.
    fn raw_envelope(&self, id: &NullifierIndex) -> Option<Arc<TxEnvelope>>;

    /// Remove a raw admitted envelope by nullifier.
    fn remove_raw_envelope(&self, id: &NullifierIndex) -> Option<Arc<TxEnvelope>>;

    /// Check if a nullifier exists in the pool.
    fn contains(&self, id: &NullifierIndex) -> bool;

    /// Number of transactions in the pool.
    fn pool_size(&self) -> usize;

    /// Pool statistics snapshot.
    fn stats(&self) -> PoolStats;
}
