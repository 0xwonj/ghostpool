//! Orphan Pool - Stores transactions waiting for parent dependencies.

use crate::types::{DependencyHash, GhostTransaction, GhostTxId};

use dashmap::{DashMap, DashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// An orphan transaction with its unresolved dependencies.
#[derive(Debug)]
struct OrphanEntry {
    /// The transaction
    transaction: GhostTransaction,

    /// Dependencies still waiting to be resolved
    unresolved: DashSet<DependencyHash>,

    /// When this entry was created
    created_at: Instant,
}

/// Thread-safe orphan transaction pool.
///
/// Tracks transactions that have valid proofs but are waiting for
/// parent transactions to be added to the verified pool.
pub struct OrphanPool {
    /// Orphan transaction storage
    orphans: DashMap<GhostTxId, OrphanEntry>,

    /// Index: dependency hash -> waiting transaction IDs
    waiting_for: DashMap<DependencyHash, DashSet<GhostTxId>>,

    /// Maximum capacity
    max_size: usize,

    /// Timeout for orphan transactions
    timeout: Duration,

    /// Current total size in bytes
    total_size: AtomicUsize,
}

impl OrphanPool {
    /// Create a new orphan pool.
    pub fn new(max_size: usize, timeout: Duration) -> Self {
        Self {
            orphans: DashMap::with_capacity(max_size),
            waiting_for: DashMap::new(),
            max_size,
            timeout,
            total_size: AtomicUsize::new(0),
        }
    }

    /// Insert a transaction with its unresolved dependencies.
    pub fn insert(&self, tx: GhostTransaction, unresolved: Vec<DependencyHash>) {
        let tx_id = tx.id;
        let size = tx.size;

        // Create index entries for each unresolved dependency
        for dep_hash in &unresolved {
            self.waiting_for.entry(*dep_hash).or_default().insert(tx_id);
        }

        // Create the orphan entry
        let entry = OrphanEntry {
            transaction: tx,
            unresolved: unresolved.into_iter().collect(),
            created_at: Instant::now(),
        };

        self.orphans.insert(tx_id, entry);
        self.total_size.fetch_add(size, Ordering::Relaxed);
    }

    /// Check if a transaction exists in the orphan pool.
    pub fn contains(&self, tx_id: &GhostTxId) -> bool {
        self.orphans.contains_key(tx_id)
    }

    /// Get a transaction by ID.
    pub fn get(&self, tx_id: &GhostTxId) -> Option<GhostTransaction> {
        self.orphans.get(tx_id).map(|e| e.transaction.clone())
    }

    /// Remove a transaction from the orphan pool.
    pub fn remove(&self, tx_id: &GhostTxId) -> Option<GhostTransaction> {
        self.orphans.remove(tx_id).map(|(_, entry)| {
            self.total_size
                .fetch_sub(entry.transaction.size, Ordering::Relaxed);

            // Clean up waiting_for index
            for dep_hash in entry.unresolved.iter() {
                if let Some(waiting) = self.waiting_for.get(&*dep_hash) {
                    waiting.remove(tx_id);
                }
            }

            entry.transaction
        })
    }

    /// Find all transactions waiting for a specific dependency.
    pub fn find_waiting_for(&self, dep_hash: &DependencyHash) -> Vec<GhostTxId> {
        self.waiting_for
            .get(dep_hash)
            .map(|set| set.iter().map(|r| *r).collect())
            .unwrap_or_default()
    }

    /// Mark a dependency as resolved for a specific transaction.
    ///
    /// Returns true if the dependency existed and was removed.
    pub fn resolve_dependency(&self, tx_id: &GhostTxId, dep_hash: &DependencyHash) -> bool {
        if let Some(entry) = self.orphans.get(tx_id) {
            let removed = entry.unresolved.remove(dep_hash).is_some();

            // Clean up waiting_for index
            if removed && let Some(waiting) = self.waiting_for.get(dep_hash) {
                waiting.remove(tx_id);
            }

            removed
        } else {
            false
        }
    }

    /// Check if all dependencies for a transaction are resolved.
    pub fn is_fully_resolved(&self, tx_id: &GhostTxId) -> bool {
        self.orphans
            .get(tx_id)
            .map(|e| e.unresolved.is_empty())
            .unwrap_or(false)
    }

    /// Get the number of unresolved dependencies for a transaction.
    pub fn unresolved_count(&self, tx_id: &GhostTxId) -> usize {
        self.orphans
            .get(tx_id)
            .map(|e| e.unresolved.len())
            .unwrap_or(0)
    }

    /// Remove all expired orphan transactions.
    ///
    /// Returns the IDs of removed transactions.
    pub fn remove_expired(&self) -> Vec<GhostTxId> {
        let now = Instant::now();
        let mut expired = Vec::new();

        // Find expired entries
        for entry in self.orphans.iter() {
            if now.duration_since(entry.created_at) > self.timeout {
                expired.push(*entry.key());
            }
        }

        // Remove them
        for tx_id in &expired {
            self.remove(tx_id);
        }

        expired
    }

    /// Get the number of orphan transactions.
    pub fn len(&self) -> usize {
        self.orphans.len()
    }

    /// Check if the orphan pool is empty.
    pub fn is_empty(&self) -> bool {
        self.orphans.is_empty()
    }

    /// Get the total size of all orphan transactions in bytes.
    pub fn total_size(&self) -> usize {
        self.total_size.load(Ordering::Relaxed)
    }

    /// Get the maximum capacity.
    pub fn capacity(&self) -> usize {
        self.max_size
    }

    /// Get all transactions waiting for any dependency (for debugging).
    pub fn get_all_waiting(&self) -> Vec<(GhostTxId, Vec<DependencyHash>)> {
        self.orphans
            .iter()
            .map(|entry| {
                let deps: Vec<_> = entry.unresolved.iter().map(|r| *r).collect();
                (*entry.key(), deps)
            })
            .collect()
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
            max_gas_price: U256::from(100_000_000_000u64),
            gas_limit: 21000,
            occupancy_fee: U256::from(1_575_000_000_000_000u64),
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

    #[test]
    fn test_insert_with_dependencies() {
        let pool = OrphanPool::new(100, Duration::from_secs(300));
        let tx = create_test_tx();
        let tx_id = tx.id;

        let dep1 = B256::random();
        let dep2 = B256::random();

        pool.insert(tx, vec![dep1, dep2]);

        assert!(pool.contains(&tx_id));
        assert_eq!(pool.unresolved_count(&tx_id), 2);
        assert!(!pool.is_fully_resolved(&tx_id));
    }

    #[test]
    fn test_resolve_dependencies() {
        let pool = OrphanPool::new(100, Duration::from_secs(300));
        let tx = create_test_tx();
        let tx_id = tx.id;

        let dep1 = B256::random();
        let dep2 = B256::random();

        pool.insert(tx, vec![dep1, dep2]);

        // Resolve first dependency
        assert!(pool.resolve_dependency(&tx_id, &dep1));
        assert_eq!(pool.unresolved_count(&tx_id), 1);
        assert!(!pool.is_fully_resolved(&tx_id));

        // Resolve second dependency
        assert!(pool.resolve_dependency(&tx_id, &dep2));
        assert_eq!(pool.unresolved_count(&tx_id), 0);
        assert!(pool.is_fully_resolved(&tx_id));
    }

    #[test]
    fn test_find_waiting_for() {
        let pool = OrphanPool::new(100, Duration::from_secs(300));

        let tx1 = create_test_tx();
        let tx2 = create_test_tx();
        let tx1_id = tx1.id;
        let tx2_id = tx2.id;

        let common_dep = B256::random();

        pool.insert(tx1, vec![common_dep]);
        pool.insert(tx2, vec![common_dep, B256::random()]);

        let waiting = pool.find_waiting_for(&common_dep);
        assert_eq!(waiting.len(), 2);
        assert!(waiting.contains(&tx1_id));
        assert!(waiting.contains(&tx2_id));
    }
}
