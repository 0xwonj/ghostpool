//! Verified Pool - Stores transactions with valid proofs ready for aggregation.

use crate::types::{GhostTransaction, GhostTxId};

use alloy_primitives::U256;
use dashmap::DashMap;
use parking_lot::RwLock;
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Entry in the priority queue.
#[derive(Debug, Clone, Eq, PartialEq)]
struct PriorityEntry {
    tx_id: GhostTxId,
    priority: U256,
}

impl Ord for PriorityEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.priority.cmp(&other.priority)
    }
}

impl PartialOrd for PriorityEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Thread-safe verified transaction pool.
///
/// Uses a lock-free DashMap for storage and a separate priority queue for ordering.
pub struct VerifiedPool {
    /// Transaction storage (lock-free concurrent map)
    transactions: DashMap<GhostTxId, GhostTransaction>,

    /// Priority queue for ordering (needs lock for modification)
    priority_queue: RwLock<BinaryHeap<PriorityEntry>>,

    /// Minimum priority heap for eviction (lowest priority first)
    eviction_queue: RwLock<BinaryHeap<Reverse<PriorityEntry>>>,

    /// Maximum capacity
    max_size: usize,

    /// Current total size in bytes
    total_size: AtomicUsize,
}

impl VerifiedPool {
    /// Create a new verified pool with the given capacity.
    pub fn new(max_size: usize) -> Self {
        Self {
            transactions: DashMap::with_capacity(max_size),
            priority_queue: RwLock::new(BinaryHeap::with_capacity(max_size)),
            eviction_queue: RwLock::new(BinaryHeap::with_capacity(max_size)),
            max_size,
            total_size: AtomicUsize::new(0),
        }
    }

    /// Insert a transaction into the pool.
    pub fn insert(&self, tx: GhostTransaction) {
        let tx_id = tx.id;
        let priority = tx.priority_score();
        let size = tx.size;

        self.transactions.insert(tx_id, tx);
        self.total_size.fetch_add(size, Ordering::Relaxed);

        // Add to priority queues
        let entry = PriorityEntry { tx_id, priority };
        self.priority_queue.write().push(entry.clone());
        self.eviction_queue.write().push(Reverse(entry));
    }

    /// Check if a transaction exists in the pool.
    pub fn contains(&self, tx_id: &GhostTxId) -> bool {
        self.transactions.contains_key(tx_id)
    }

    /// Get a transaction by ID.
    pub fn get(&self, tx_id: &GhostTxId) -> Option<GhostTransaction> {
        self.transactions.get(tx_id).map(|r| r.clone())
    }

    /// Remove a transaction from the pool.
    pub fn remove(&self, tx_id: &GhostTxId) -> Option<GhostTransaction> {
        self.transactions.remove(tx_id).map(|(_, tx)| {
            self.total_size.fetch_sub(tx.size, Ordering::Relaxed);
            // Note: Priority queue entries become stale but are cleaned up lazily
            tx
        })
    }

    /// Get top N transactions by priority.
    pub fn get_top_by_priority(&self, n: usize) -> Vec<GhostTransaction> {
        let queue = self.priority_queue.read();
        let mut result = Vec::with_capacity(n.min(queue.len()));

        // Clone and sort to get top N
        let mut entries: Vec<_> = queue.iter().cloned().collect();
        entries.sort_by(|a, b| b.priority.cmp(&a.priority));

        for entry in entries.into_iter().take(n) {
            if let Some(tx) = self.transactions.get(&entry.tx_id) {
                result.push(tx.clone());
            }
        }

        result
    }

    /// Try to evict the lowest priority transaction.
    ///
    /// Returns true if a transaction was evicted.
    pub fn try_evict_lowest(&self) -> bool {
        let mut eviction_queue = self.eviction_queue.write();

        while let Some(Reverse(entry)) = eviction_queue.pop() {
            // Check if transaction still exists (might have been removed already)
            if self.transactions.contains_key(&entry.tx_id) {
                self.remove(&entry.tx_id);
                return true;
            }
            // Entry was stale, continue to next
        }

        false
    }

    /// Get the number of transactions in the pool.
    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    /// Check if the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    /// Get the total size of all transactions in bytes.
    pub fn total_size(&self) -> usize {
        self.total_size.load(Ordering::Relaxed)
    }

    /// Get the maximum capacity.
    pub fn capacity(&self) -> usize {
        self.max_size
    }

    /// Clean up stale entries from priority queues.
    ///
    /// This removes entries for transactions that no longer exist.
    pub fn cleanup_stale_entries(&self) {
        {
            let mut queue = self.priority_queue.write();
            let mut new_queue = BinaryHeap::with_capacity(queue.len());

            for entry in queue.drain() {
                if self.transactions.contains_key(&entry.tx_id) {
                    new_queue.push(entry);
                }
            }

            *queue = new_queue;
        }

        {
            let mut queue = self.eviction_queue.write();
            let mut new_queue = BinaryHeap::with_capacity(queue.len());

            for entry in queue.drain() {
                if self.transactions.contains_key(&entry.0.tx_id) {
                    new_queue.push(entry);
                }
            }

            *queue = new_queue;
        }
    }

    /// Iterate over all transactions (for aggregation).
    pub fn iter(&self) -> impl Iterator<Item = GhostTransaction> + '_ {
        self.transactions.iter().map(|r| r.value().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{GhostTxMeta, LeafStarkProof};
    use alloy_primitives::{B256, Bytes};

    fn create_test_tx(gas_price: u64) -> GhostTransaction {
        use rand::Rng;

        let meta = GhostTxMeta {
            sender_commitment: B256::random(),
            max_gas_price: U256::from(gas_price),
            gas_limit: 21000,
            occupancy_fee: U256::from(gas_price * 21000 * 75 / 100),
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
    fn test_insert_and_get() {
        let pool = VerifiedPool::new(100);
        let tx = create_test_tx(100_000_000_000);
        let tx_id = tx.id;

        pool.insert(tx);

        assert!(pool.contains(&tx_id));
        assert_eq!(pool.len(), 1);
    }

    #[test]
    fn test_priority_ordering() {
        let pool = VerifiedPool::new(100);

        let tx_low = create_test_tx(10);
        let tx_high = create_test_tx(1000);

        pool.insert(tx_low.clone());
        pool.insert(tx_high.clone());

        let top = pool.get_top_by_priority(1);
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].id, tx_high.id);
    }

    #[test]
    fn test_eviction() {
        let pool = VerifiedPool::new(2);

        let tx1 = create_test_tx(10);
        let tx2 = create_test_tx(100);
        let tx3 = create_test_tx(1000);

        pool.insert(tx1.clone());
        pool.insert(tx2.clone());

        // Pool is full, evict lowest
        assert!(pool.try_evict_lowest());
        assert!(!pool.contains(&tx1.id)); // tx1 had lowest priority

        pool.insert(tx3);
        assert_eq!(pool.len(), 2);
    }
}
