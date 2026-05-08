//! Concurrent verified transaction storage.
//!
//! # DashMap Guard Discipline
//!
//! All public methods extract values (via `Arc::clone`) and drop guards
//! immediately. No guard is ever returned or held across function boundaries.
//!
//! # Atomic Ordering
//!
//! `size_bytes` uses `Relaxed` ordering (stats counter, no ordering dependency).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_primitives::U256;
use dashmap::DashMap;
use ghostpool_primitives::{Nullifier, TxEnvelope};

use crate::config::PoolConfig;
use crate::error::{Error, Result};

/// Outcome of an insert-or-replace operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Transaction was newly inserted.
    Inserted,
    /// Transaction replaced an existing one with the same nullifier.
    Replaced { old_nullifier: Nullifier },
}

/// Concurrent storage for verified transactions.
pub struct VerifiedPool {
    txs: DashMap<Nullifier, Arc<TxEnvelope>>,
    size_bytes: AtomicUsize,
    config: PoolConfig,
}

impl VerifiedPool {
    /// Create a new verified pool with the given config.
    pub fn new(config: PoolConfig) -> Self {
        Self {
            txs: DashMap::new(),
            size_bytes: AtomicUsize::new(0),
            config,
        }
    }

    /// Insert a new transaction, or replace an existing one atomically.
    ///
    /// - If nullifier is new: inserts (checking capacity first)
    /// - If nullifier exists: replaces if fee-cap bump is sufficient
    ///
    /// Uses `DashMap::entry()` to avoid TOCTOU races between check and insert.
    /// Capacity is pre-checked before `entry()` to avoid deadlock (cannot call
    /// `self.txs.len()` while holding an entry guard).
    pub fn insert_or_replace(&self, tx: TxEnvelope) -> Result<InsertOutcome> {
        let nullifier = tx.nullifier();

        // Pre-check capacity BEFORE acquiring entry guard.
        // This is slightly racy (another thread could insert between check and entry),
        // but worst case is slightly over capacity — acceptable for Phase 1.
        if self.txs.len() >= self.config.max_verified_size && !self.txs.contains_key(&nullifier) {
            return Err(Error::PoolFull {
                current: self.txs.len(),
                max: self.config.max_verified_size,
            });
        }

        match self.txs.entry(nullifier) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                // Replacement path: check fee-cap bump.
                let existing_fee_cap = entry.get().replacement_fee_cap();
                let new_fee_cap = tx.replacement_fee_cap();
                let min_bump = Self::compute_min_bump(existing_fee_cap, self.config.min_price_bump);

                if new_fee_cap < existing_fee_cap.saturating_add(min_bump) {
                    return Err(Error::ReplacementRejected {
                        existing_fee_cap,
                        new_fee_cap,
                        min_bump: self.config.min_price_bump,
                    });
                }

                let old_size = entry.get().size();
                let new_size = tx.size();
                entry.insert(Arc::new(tx));
                // Adjust size tracking
                self.size_bytes.fetch_sub(old_size, Ordering::Relaxed);
                self.size_bytes.fetch_add(new_size, Ordering::Relaxed);

                Ok(InsertOutcome::Replaced {
                    old_nullifier: nullifier,
                })
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                let tx_size = tx.size();
                entry.insert(Arc::new(tx));
                self.size_bytes.fetch_add(tx_size, Ordering::Relaxed);
                Ok(InsertOutcome::Inserted)
            }
        }
    }

    /// Get a transaction by nullifier. Clones the `Arc`, drops the guard immediately.
    pub fn get(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>> {
        self.txs.get(id).map(|entry| Arc::clone(entry.value()))
    }

    /// Remove a transaction by nullifier.
    pub fn remove(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>> {
        self.txs.remove(id).map(|(_, tx)| {
            self.size_bytes.fetch_sub(tx.size(), Ordering::Relaxed);
            tx
        })
    }

    /// Check if a nullifier exists in the pool.
    pub fn contains(&self, id: &Nullifier) -> bool {
        self.txs.contains_key(id)
    }

    /// Number of transactions in the pool.
    pub fn len(&self) -> usize {
        self.txs.len()
    }

    /// Whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    /// Approximate total size of all transactions in bytes.
    pub fn size_bytes(&self) -> usize {
        self.size_bytes.load(Ordering::Relaxed)
    }

    /// Whether the pool is at capacity.
    pub fn is_full(&self) -> bool {
        self.txs.len() >= self.config.max_verified_size
    }

    fn compute_min_bump(existing_price: U256, bump_pct: u64) -> U256 {
        existing_price
            .saturating_mul(U256::from(bump_pct))
            .wrapping_div(U256::from(100u64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use ghostpool_primitives::*;

    fn test_config() -> PoolConfig {
        PoolConfig {
            max_verified_size: 3,
            ..Default::default()
        }
    }

    fn make_tx(nonce_byte: u8, price: u64) -> TxEnvelope {
        let ciphertext = vec![1, 2, 3];
        let domain = DomainBinding::local();
        let nullifier = Nullifier::from_raw(B256::repeat_byte(nonce_byte));
        let anchor = B256::repeat_byte(0xFF);
        let meta = PublicMeta::new(21_000, U256::from(price), U256::from(2), 1);
        let ciphertext_commitment = compute_ciphertext_commit(&domain, &ciphertext);
        let meta_commitment = compute_meta_commit(&domain, &meta);
        let tx_commit = compute_tx_commit(
            &domain,
            &ciphertext_commitment,
            &nullifier,
            &meta_commitment,
            &anchor,
        );

        TxEnvelopeBuilder::new()
            .ciphertext(ciphertext)
            .ciphertext_commitment(ciphertext_commitment)
            .nullifier(nullifier)
            .leaf_proof(LeafProof::new(vec![0xAA; 32]))
            .public_meta(meta)
            .tx_commit(tx_commit)
            .anchor_block_hash(anchor)
            .chain_id(domain.chain_id)
            .build()
            .unwrap()
    }

    #[test]
    fn insert_and_get() {
        let pool = VerifiedPool::new(test_config());
        let tx = make_tx(0x01, 100);
        let nullifier = tx.nullifier();

        pool.insert_or_replace(tx).unwrap();
        assert!(pool.contains(&nullifier));

        let found = pool.get(&nullifier).unwrap();
        assert_eq!(found.nullifier(), nullifier);
    }

    #[test]
    fn pool_full() {
        let pool = VerifiedPool::new(test_config());

        pool.insert_or_replace(make_tx(0x01, 100)).unwrap();
        pool.insert_or_replace(make_tx(0x02, 100)).unwrap();
        pool.insert_or_replace(make_tx(0x03, 100)).unwrap();

        let err = pool.insert_or_replace(make_tx(0x04, 100)).unwrap_err();
        assert!(matches!(err, Error::PoolFull { .. }));
    }

    #[test]
    fn duplicate_triggers_replacement() {
        let pool = VerifiedPool::new(test_config());
        pool.insert_or_replace(make_tx(0x01, 100)).unwrap();

        // Same nullifier, higher price → replacement
        let result = pool.insert_or_replace(make_tx(0x01, 120)).unwrap();
        assert!(matches!(result, InsertOutcome::Replaced { .. }));

        let found = pool
            .get(&Nullifier::from_raw(B256::repeat_byte(0x01)))
            .unwrap();
        assert_eq!(found.replacement_fee_cap(), U256::from(120));
    }

    #[test]
    fn insufficient_bump_rejected() {
        let pool = VerifiedPool::new(test_config());
        pool.insert_or_replace(make_tx(0x01, 100)).unwrap();

        // 10% bump needed: 105 < 110
        let err = pool.insert_or_replace(make_tx(0x01, 105)).unwrap_err();
        assert!(matches!(err, Error::ReplacementRejected { .. }));
    }

    #[test]
    fn remove() {
        let pool = VerifiedPool::new(test_config());
        let tx = make_tx(0x01, 100);
        let nullifier = tx.nullifier();

        pool.insert_or_replace(tx).unwrap();
        assert_eq!(pool.len(), 1);

        let removed = pool.remove(&nullifier).unwrap();
        assert_eq!(removed.nullifier(), nullifier);
        assert_eq!(pool.len(), 0);
    }

    #[test]
    fn size_tracking() {
        let pool = VerifiedPool::new(test_config());
        assert_eq!(pool.size_bytes(), 0);

        let tx = make_tx(0x01, 100);
        let expected_size = tx.size();
        pool.insert_or_replace(tx).unwrap();
        assert_eq!(pool.size_bytes(), expected_size);

        pool.remove(&Nullifier::from_raw(B256::repeat_byte(0x01)));
        assert_eq!(pool.size_bytes(), 0);
    }

    #[test]
    fn is_full_and_is_empty() {
        let pool = VerifiedPool::new(test_config());
        assert!(pool.is_empty());
        assert!(!pool.is_full());

        pool.insert_or_replace(make_tx(0x01, 100)).unwrap();
        pool.insert_or_replace(make_tx(0x02, 100)).unwrap();
        pool.insert_or_replace(make_tx(0x03, 100)).unwrap();

        assert!(pool.is_full());
        assert!(!pool.is_empty());
    }
}
