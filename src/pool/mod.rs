//! GhostPool Engine - Core mempool logic with ZKP verification and LogUp dependencies.
//!
//! The pool is split into two sub-pools:
//! - **VerifiedPool**: Transactions with valid aggregate proofs, ready for inclusion
//! - **OrphanPool**: Valid transactions waiting for parent dependencies

mod dependency;
mod orphan;
mod verified;

pub use dependency::DependencyTracker;
pub use orphan::OrphanPool;
pub use verified::VerifiedPool;

use crate::config::PoolConfig;
use crate::error::{GhostPoolError, Result};
use crate::types::{
    AggregateStarkProof, DependencyHash, GhostTransaction, GhostTxId, Nullifier, PoolStats,
};

use dashmap::DashSet;
use parking_lot::RwLock;
use std::sync::Arc;
use tokio::sync::mpsc;
use tracing::{debug, info, instrument, warn};

/// Events emitted by the pool.
#[derive(Debug, Clone)]
pub enum PoolEvent {
    /// A new transaction was added to the verified pool
    TransactionVerified(GhostTxId),

    /// A transaction was added to the orphan pool
    TransactionOrphaned(GhostTxId),

    /// An orphan was promoted to verified (dependency resolved)
    OrphanPromoted(GhostTxId),

    /// A transaction was removed (included in block or expired)
    TransactionRemoved(GhostTxId),

    /// An aggregate proof is ready
    AggregateReady(AggregateStarkProof),

    /// Pool capacity warning
    CapacityWarning { current: usize, max: usize },
}

/// The main GhostPool engine.
///
/// Thread-safe, lock-free (mostly) mempool for encrypted transactions.
pub struct GhostPool {
    /// Configuration
    config: PoolConfig,

    /// Verified transactions ready for aggregation
    verified: Arc<VerifiedPool>,

    /// Orphan transactions waiting for dependencies
    orphan: Arc<OrphanPool>,

    /// Dependency tracking for LogUp resolution
    dependencies: Arc<DependencyTracker>,

    /// Global nullifier set to prevent double-spending
    nullifiers: Arc<DashSet<Nullifier>>,

    /// Event sender for pool notifications
    event_tx: mpsc::UnboundedSender<PoolEvent>,

    /// Event receiver (to be taken by the consumer)
    event_rx: RwLock<Option<mpsc::UnboundedReceiver<PoolEvent>>>,
}

impl GhostPool {
    /// Create a new GhostPool with the given configuration.
    pub fn new(config: PoolConfig) -> Self {
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        Self {
            verified: Arc::new(VerifiedPool::new(config.max_verified_pool_size)),
            orphan: Arc::new(OrphanPool::new(
                config.max_orphan_pool_size,
                config.orphan_timeout,
            )),
            dependencies: Arc::new(DependencyTracker::new(config.max_dependency_depth)),
            nullifiers: Arc::new(DashSet::new()),
            config,
            event_tx,
            event_rx: RwLock::new(Some(event_rx)),
        }
    }

    /// Take the event receiver (can only be called once).
    pub fn take_event_receiver(&self) -> Option<mpsc::UnboundedReceiver<PoolEvent>> {
        self.event_rx.write().take()
    }

    /// Submit a new transaction to the pool.
    ///
    /// The transaction will be validated and placed in either:
    /// - VerifiedPool: if all dependencies are satisfied
    /// - OrphanPool: if waiting for parent transactions
    #[instrument(skip(self, tx), fields(tx_id = %tx.id))]
    pub async fn submit(&self, tx: GhostTransaction) -> Result<()> {
        // 1. Check for duplicate
        if self.contains(&tx.id) {
            return Err(GhostPoolError::DuplicateTransaction(tx.id));
        }

        // 2. Check nullifier
        if self.config.strict_nullifier_check && !self.nullifiers.insert(tx.nullifier) {
            return Err(GhostPoolError::NullifierReuse(tx.nullifier));
        }

        // 3. Verify leaf proof (stub - would call actual STARK verifier)
        self.verify_leaf_proof(&tx).await?;

        // 4. Check dependency depth
        let depth = tx.max_dependency_depth() as usize;
        if depth > self.config.max_dependency_depth {
            return Err(GhostPoolError::MaxDependencyDepth {
                depth,
                max: self.config.max_dependency_depth,
            });
        }

        // 5. Track dependencies and determine pool placement
        let unresolved = self.dependencies.register_transaction(&tx)?;

        if unresolved.is_empty() {
            // All dependencies satisfied - add to verified pool
            self.add_to_verified(tx)?;
        } else {
            // Has unresolved dependencies - add to orphan pool
            self.add_to_orphan(tx, unresolved)?;
        }

        Ok(())
    }

    /// Add a transaction directly to the verified pool.
    fn add_to_verified(&self, tx: GhostTransaction) -> Result<()> {
        let tx_id = tx.id;

        // Check capacity
        if self.verified.len() >= self.config.max_verified_pool_size {
            let _ = self.event_tx.send(PoolEvent::CapacityWarning {
                current: self.verified.len(),
                max: self.config.max_verified_pool_size,
            });

            // Try to evict lowest priority transaction
            if !self.verified.try_evict_lowest() {
                return Err(GhostPoolError::PoolFull {
                    current: self.verified.len(),
                    max: self.config.max_verified_pool_size,
                });
            }
        }

        self.verified.insert(tx);

        info!(tx_id = %tx_id, "Transaction added to verified pool");
        let _ = self.event_tx.send(PoolEvent::TransactionVerified(tx_id));

        // Check if this transaction resolves any orphans
        self.try_promote_orphans(&tx_id);

        Ok(())
    }

    /// Add a transaction to the orphan pool.
    fn add_to_orphan(&self, tx: GhostTransaction, unresolved: Vec<DependencyHash>) -> Result<()> {
        let tx_id = tx.id;

        if self.orphan.len() >= self.config.max_orphan_pool_size {
            return Err(GhostPoolError::PoolFull {
                current: self.orphan.len(),
                max: self.config.max_orphan_pool_size,
            });
        }

        self.orphan.insert(tx, unresolved);

        debug!(tx_id = %tx_id, "Transaction added to orphan pool");
        let _ = self.event_tx.send(PoolEvent::TransactionOrphaned(tx_id));

        Ok(())
    }

    /// Try to promote orphans whose dependencies are now satisfied.
    fn try_promote_orphans(&self, resolved_tx_id: &GhostTxId) {
        // Get the provisions (resources) that the resolved transaction provides
        let provisions = self.dependencies.get_provisions(resolved_tx_id);

        for provision_hash in provisions {
            // Find orphans waiting for this provision
            let promotable = self.orphan.find_waiting_for(&provision_hash);

            for orphan_id in promotable {
                // Mark dependency as resolved
                if self.orphan.resolve_dependency(&orphan_id, &provision_hash) {
                    // Check if all dependencies are now resolved
                    if self.orphan.is_fully_resolved(&orphan_id)
                        && let Some(tx) = self.orphan.remove(&orphan_id)
                        && self.add_to_verified(tx).is_ok()
                    {
                        info!(tx_id = %orphan_id, "Orphan promoted to verified pool");
                        let _ = self.event_tx.send(PoolEvent::OrphanPromoted(orphan_id));
                    }
                }
            }
        }
    }

    /// Verify a leaf STARK proof.
    ///
    /// This is a stub that would integrate with actual STARK verification.
    async fn verify_leaf_proof(&self, tx: &GhostTransaction) -> Result<()> {
        // TODO: Integrate with actual STARK verifier (e.g., winterfell, plonky2, or custom)
        //
        // The proof should verify:
        // 1. Valid signature without revealing signer
        // 2. Balance >= 75% * max_gas_price * gas_limit (occupancy fee)
        // 3. Valid nonce transition
        // 4. Nullifier is derived correctly
        // 5. Encrypted blob is well-formed

        // For now, just check proof data is non-empty
        if tx.leaf_proof.proof_data.is_empty() {
            return Err(GhostPoolError::InvalidLeafProof(tx.id));
        }

        // Simulate verification delay
        tokio::time::sleep(std::time::Duration::from_micros(100)).await;

        debug!(tx_id = %tx.id, "Leaf proof verified (stub)");
        Ok(())
    }

    /// Check if a transaction exists in either pool.
    pub fn contains(&self, tx_id: &GhostTxId) -> bool {
        self.verified.contains(tx_id) || self.orphan.contains(tx_id)
    }

    /// Get a transaction by ID from either pool.
    pub fn get(&self, tx_id: &GhostTxId) -> Option<GhostTransaction> {
        self.verified.get(tx_id).or_else(|| self.orphan.get(tx_id))
    }

    /// Remove a transaction from the pool (e.g., after block inclusion).
    pub fn remove(&self, tx_id: &GhostTxId) -> Option<GhostTransaction> {
        let tx = self
            .verified
            .remove(tx_id)
            .or_else(|| self.orphan.remove(tx_id));

        if let Some(ref t) = tx {
            // Remove nullifier
            self.nullifiers.remove(&t.nullifier);
            // Clean up dependency tracking
            self.dependencies.unregister_transaction(tx_id);

            let _ = self.event_tx.send(PoolEvent::TransactionRemoved(*tx_id));
        }

        tx
    }

    /// Get transactions ready for aggregation (from verified pool).
    ///
    /// Returns up to `max_count` transactions ordered by priority.
    pub fn get_pending_for_aggregation(&self, max_count: usize) -> Vec<GhostTransaction> {
        self.verified.get_top_by_priority(max_count)
    }

    /// Clean up expired orphans.
    pub fn cleanup_expired_orphans(&self) -> Vec<GhostTxId> {
        let expired = self.orphan.remove_expired();

        for tx_id in &expired {
            self.dependencies.unregister_transaction(tx_id);
            let _ = self.event_tx.send(PoolEvent::TransactionRemoved(*tx_id));
        }

        if !expired.is_empty() {
            warn!(count = expired.len(), "Removed expired orphan transactions");
        }

        expired
    }

    /// Get current pool statistics.
    pub fn stats(&self) -> PoolStats {
        PoolStats {
            verified_count: self.verified.len(),
            orphan_count: self.orphan.len(),
            verified_size_bytes: self.verified.total_size(),
            orphan_size_bytes: self.orphan.total_size(),
            nullifier_count: self.nullifiers.len(),
            pending_dependencies: self.dependencies.pending_count(),
            ..Default::default()
        }
    }

    /// Get the verified pool reference for direct access.
    pub fn verified_pool(&self) -> &Arc<VerifiedPool> {
        &self.verified
    }

    /// Get the orphan pool reference for direct access.
    pub fn orphan_pool(&self) -> &Arc<OrphanPool> {
        &self.orphan
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{GhostTxMeta, LeafStarkProof};
    use alloy_primitives::{B256, Bytes, U256};

    fn create_test_tx() -> GhostTransaction {
        use rand::Rng;

        let meta = GhostTxMeta {
            sender_commitment: B256::random(),
            max_gas_price: U256::from(100_000_000_000u64), // 100 gwei
            gas_limit: 21000,
            occupancy_fee: U256::from(1_575_000_000_000_000u64), // 75% of max
            nonce_commitment: B256::random(),
        };

        // Generate random blob to ensure unique tx IDs
        let mut rng = rand::rng();
        let blob: Vec<u8> = (0..32).map(|_| rng.random()).collect();

        GhostTransaction::new(
            Bytes::from(blob),
            B256::random(),
            meta,
            LeafStarkProof::stub(),
        )
    }

    #[tokio::test]
    async fn test_submit_transaction() {
        let config = PoolConfig::default();
        let pool = GhostPool::new(config);

        let tx = create_test_tx();
        let tx_id = tx.id;

        pool.submit(tx).await.unwrap();

        assert!(pool.contains(&tx_id));
        assert_eq!(pool.verified.len(), 1);
    }

    #[tokio::test]
    async fn test_duplicate_rejection() {
        let config = PoolConfig::default();
        let pool = GhostPool::new(config);

        let tx = create_test_tx();
        let tx_clone = tx.clone();

        pool.submit(tx).await.unwrap();
        let result = pool.submit(tx_clone).await;

        assert!(matches!(
            result,
            Err(GhostPoolError::DuplicateTransaction(_))
        ));
    }

    #[tokio::test]
    async fn test_nullifier_reuse() {
        let config = PoolConfig::default();
        let pool = GhostPool::new(config);

        let nullifier = B256::random();

        let meta = GhostTxMeta {
            sender_commitment: B256::random(),
            max_gas_price: U256::from(100_000_000_000u64),
            gas_limit: 21000,
            occupancy_fee: U256::from(1_575_000_000_000_000u64),
            nonce_commitment: B256::random(),
        };

        let tx1 = GhostTransaction::new(
            Bytes::from(vec![1, 2, 3]),
            nullifier,
            meta.clone(),
            LeafStarkProof::stub(),
        );

        let tx2 = GhostTransaction::new(
            Bytes::from(vec![4, 5, 6]),
            nullifier, // Same nullifier
            meta,
            LeafStarkProof::stub(),
        );

        pool.submit(tx1).await.unwrap();
        let result = pool.submit(tx2).await;

        assert!(matches!(result, Err(GhostPoolError::NullifierReuse(_))));
    }
}
