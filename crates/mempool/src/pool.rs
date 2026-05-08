//! Main pool struct combining admission + verified storage.
//!
//! # Lock Ordering
//!
//! When acquiring multiple locks: `confirmed` before `verified` (never reverse).
//!
//! # Atomic Ordering
//!
//! `current_height` uses `Release` (store) / `Acquire` (load) because
//! it publishes freshness information consumed by admission checks.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ghostpool_chain::ChainProvider;
use ghostpool_primitives::{DomainBinding, Nullifier, TxEnvelope};
use ghostpool_proof::LeafVerifier;
use parking_lot::RwLock;

use crate::admission::AdmissionPipeline;
use crate::config::PoolConfig;
use crate::error::Result;
use crate::traits::{
    NullifierChecker, PoolStats, SubmitResult, TransactionOrigin, TransactionPool,
};
use crate::verified::{InsertOutcome, VerifiedPool};

/// Main pool instance combining admission and verified storage.
pub struct GhostPool {
    verified: VerifiedPool,
    confirmed: RwLock<HashSet<Nullifier>>,
    admission: AdmissionPipeline,
    config: PoolConfig,
    current_height: AtomicU64,
}

impl GhostPool {
    /// Create a new pool.
    pub fn new(
        config: PoolConfig,
        domain: DomainBinding,
        chain: Arc<dyn ChainProvider>,
        leaf_verifier: Arc<dyn LeafVerifier>,
    ) -> Self {
        let current_height = chain.current_height();
        let admission = AdmissionPipeline::new(
            domain,
            config.clone(),
            Arc::clone(&chain),
            Arc::clone(&leaf_verifier),
        );

        Self {
            verified: VerifiedPool::new(config.clone()),
            confirmed: RwLock::new(HashSet::new()),
            admission,
            config,
            current_height: AtomicU64::new(current_height),
        }
    }

    /// Submit a transaction through the admission pipeline.
    pub async fn submit(
        &self,
        _origin: TransactionOrigin,
        envelope: TxEnvelope,
    ) -> Result<SubmitResult> {
        // Run admission checks (no DashMap guards held here)
        self.admission.process(&envelope, self).await?;

        // Atomically insert or replace via entry() API
        match self.verified.insert_or_replace(envelope)? {
            InsertOutcome::Inserted => Ok(SubmitResult::Verified),
            InsertOutcome::Replaced { old_nullifier } => {
                Ok(SubmitResult::Replaced { old_nullifier })
            }
        }
    }

    /// Get a transaction by nullifier.
    pub fn get(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>> {
        self.verified.get(id)
    }

    /// Remove a transaction by nullifier.
    pub fn remove(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>> {
        self.verified.remove(id)
    }

    /// Check if a nullifier exists in the pool.
    pub fn pool_contains(&self, id: &Nullifier) -> bool {
        self.verified.contains(id)
    }

    /// Pool statistics.
    pub fn stats(&self) -> PoolStats {
        PoolStats {
            verified_count: self.verified.len(),
            verified_size_bytes: self.verified.size_bytes(),
            current_height: self.current_height.load(Ordering::Acquire),
        }
    }

    /// Update the current block height.
    ///
    /// Called by the validator when a new block arrives.
    pub fn set_block_height(&self, height: u64) {
        self.current_height.store(height, Ordering::Release);
    }

    /// Mark nullifiers as confirmed on-chain.
    ///
    /// Confirmed nullifiers are moved from the verified pool to the confirmed set,
    /// preventing re-admission. Prunes oldest entries if over capacity.
    pub fn mark_included(&self, nullifiers: &[Nullifier]) {
        let mut confirmed = self.confirmed.write();
        for nullifier in nullifiers {
            self.verified.remove(nullifier);
            confirmed.insert(*nullifier);
        }

        // Prune confirmed set if over limit
        if confirmed.len() > self.config.max_confirmed_size {
            let excess = confirmed.len() - self.config.max_confirmed_size;
            let to_remove: Vec<_> = confirmed.iter().take(excess).copied().collect();
            for n in &to_remove {
                confirmed.remove(n);
            }
        }
    }

    /// Unmark nullifiers that were previously confirmed (reorg rollback).
    ///
    /// Removes nullifiers from the confirmed set so they can be re-admitted.
    /// Does NOT re-add them to the verified pool — they must be re-submitted.
    pub fn unmark_included(&self, nullifiers: &[Nullifier]) {
        let mut confirmed = self.confirmed.write();
        for nullifier in nullifiers {
            confirmed.remove(nullifier);
        }
    }
}

/// `GhostPool` acts as its own `NullifierChecker` for the admission pipeline.
impl NullifierChecker for GhostPool {
    fn contains(&self, nullifier: &Nullifier) -> bool {
        self.verified.contains(nullifier)
    }

    fn is_confirmed(&self, nullifier: &Nullifier) -> bool {
        self.confirmed.read().contains(nullifier)
    }
}

#[async_trait]
impl TransactionPool for GhostPool {
    async fn add_transaction(
        &self,
        origin: TransactionOrigin,
        tx: TxEnvelope,
    ) -> Result<SubmitResult> {
        self.submit(origin, tx).await
    }

    fn get(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>> {
        self.get(id)
    }

    fn remove(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>> {
        self.remove(id)
    }

    fn contains(&self, id: &Nullifier) -> bool {
        self.pool_contains(id)
    }

    fn pool_size(&self) -> usize {
        self.verified.len()
    }

    fn stats(&self) -> PoolStats {
        self.stats()
    }

    fn set_block_height(&self, height: u64) {
        self.set_block_height(height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};
    use ghostpool_chain::{BlockInfo, MockChainProvider};
    use ghostpool_primitives::*;
    use ghostpool_proof::StubBackend;

    fn test_domain() -> DomainBinding {
        DomainBinding::local()
    }

    fn test_config() -> PoolConfig {
        PoolConfig {
            max_verified_size: 100,
            ..Default::default()
        }
    }

    fn mock_chain(anchor: B256) -> Arc<dyn ChainProvider> {
        let chain = MockChainProvider::new(100);
        chain.add_block(BlockInfo::new(100, anchor, B256::ZERO, B256::ZERO, 1_000));
        chain
    }

    fn make_valid_envelope(domain: &DomainBinding, nonce_byte: u8, price: u64) -> TxEnvelope {
        let ciphertext = vec![1, 2, 3, 4];
        let nullifier = Nullifier::from_raw(B256::repeat_byte(nonce_byte));
        let anchor_hash = B256::repeat_byte(0xFF);
        let meta = PublicMeta::new(21_000, U256::from(price), U256::from(2), PROTOCOL_VERSION);

        let ciphertext_commit =
            ghostpool_primitives::compute_ciphertext_commit(domain, &ciphertext);
        let meta_commit = ghostpool_primitives::compute_meta_commit(domain, &meta);
        let tx_commit = ghostpool_primitives::compute_tx_commit(
            domain,
            &ciphertext_commit,
            &nullifier,
            &meta_commit,
            &anchor_hash,
        );

        let inputs = ghostpool_proof::LeafPublicInputs::new(
            nullifier,
            ciphertext_commit,
            anchor_hash,
            domain.chain_id,
            domain.params_hash(),
            domain.version,
            meta_commit,
            tx_commit,
        );

        let leaf_proof = StubBackend::make_leaf_proof(&inputs);

        TxEnvelopeBuilder::new()
            .ciphertext(ciphertext)
            .ciphertext_commitment(ciphertext_commit)
            .nullifier(nullifier)
            .leaf_proof(leaf_proof)
            .public_meta(meta)
            .tx_commit(tx_commit)
            .anchor_block_hash(anchor_hash)
            .chain_id(domain.chain_id)
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn submit_verified() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(StubBackend::new()),
        );

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let result = pool
            .submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        assert_eq!(result, SubmitResult::Verified);
        assert_eq!(pool.stats().verified_count, 1);
    }

    #[tokio::test]
    async fn submit_duplicate_attempts_replacement() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(StubBackend::new()),
        );

        let envelope1 = make_valid_envelope(&domain, 0x01, 100);
        pool.submit(TransactionOrigin::Local, envelope1)
            .await
            .unwrap();

        // Same nullifier, higher price -> replacement
        let envelope2 = make_valid_envelope(&domain, 0x01, 120);
        let result = pool
            .submit(TransactionOrigin::Local, envelope2)
            .await
            .unwrap();
        assert!(matches!(result, SubmitResult::Replaced { .. }));
        assert_eq!(pool.stats().verified_count, 1);
    }

    #[tokio::test]
    async fn submit_duplicate_insufficient_bump() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(StubBackend::new()),
        );

        let envelope1 = make_valid_envelope(&domain, 0x01, 100);
        pool.submit(TransactionOrigin::Local, envelope1)
            .await
            .unwrap();

        // Same nullifier, insufficient price bump
        let envelope2 = make_valid_envelope(&domain, 0x01, 105);
        let err = pool
            .submit(TransactionOrigin::Local, envelope2)
            .await
            .unwrap_err();
        assert!(matches!(err, crate::Error::ReplacementRejected { .. }));
    }

    #[tokio::test]
    async fn mark_included() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(StubBackend::new()),
        );

        let nullifier = Nullifier::from_raw(B256::repeat_byte(0x01));
        let envelope = make_valid_envelope(&domain, 0x01, 100);
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        assert_eq!(pool.stats().verified_count, 1);

        pool.mark_included(&[nullifier]);
        assert_eq!(pool.stats().verified_count, 0);
        assert!(pool.is_confirmed(&nullifier));

        // Re-submission should fail
        let envelope2 = make_valid_envelope(&domain, 0x01, 200);
        let err = pool
            .submit(TransactionOrigin::Local, envelope2)
            .await
            .unwrap_err();
        assert!(matches!(err, crate::Error::NullifierUsed(_)));
    }

    #[tokio::test]
    async fn set_block_height() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain,
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(StubBackend::new()),
        );

        assert_eq!(pool.stats().current_height, 100);
        pool.set_block_height(100);
        assert_eq!(pool.stats().current_height, 100);
    }

    #[tokio::test]
    async fn get_and_remove() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(StubBackend::new()),
        );

        let nullifier = Nullifier::from_raw(B256::repeat_byte(0x01));
        let envelope = make_valid_envelope(&domain, 0x01, 100);
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();

        assert!(pool.get(&nullifier).is_some());
        assert!(pool.pool_contains(&nullifier));

        let removed = pool.remove(&nullifier);
        assert!(removed.is_some());
        assert!(!pool.pool_contains(&nullifier));
    }
}
