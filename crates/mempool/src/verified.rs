//! Concurrent lifecycle-aware verified transaction storage.
//!
//! Public methods clone values before returning. No DashMap guard crosses a
//! function boundary.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use dashmap::DashMap;
use ghostpool_commitments::CommitmentSuite;
use ghostpool_opening::{LifecycleStamp, OpeningContext, OpeningState};
use ghostpool_primitives::{NullifierIndex, PublicMeta, TxCommit, TxEnvelope};
use parking_lot::Mutex;

use crate::config::PoolConfig;
use crate::entry::{EncryptedInclusionCandidate, OpenedPayloadDiagnostic, VerifiedEntry};
use crate::error::{Error, ReplacementRejection, Result};

/// Outcome of an insert-or-replace operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertOutcome {
    /// Transaction was newly inserted.
    Inserted,
    /// Transaction replaced an existing one with the same nullifier.
    Replaced { old_nullifier: NullifierIndex },
}

/// Concurrent storage for proof-verified entries.
pub struct VerifiedPool {
    entries: DashMap<NullifierIndex, VerifiedEntry>,
    size_bytes: AtomicUsize,
    insert_lock: Mutex<()>,
    config: PoolConfig,
}

impl VerifiedPool {
    /// Create a new verified pool with the given config.
    pub fn new(config: PoolConfig) -> Self {
        Self {
            entries: DashMap::new(),
            size_bytes: AtomicUsize::new(0),
            insert_lock: Mutex::new(()),
            config,
        }
    }

    /// Insert a new transaction, or replace an existing one atomically.
    pub fn insert_or_replace(
        &self,
        tx: TxEnvelope,
        admitted_at: LifecycleStamp,
    ) -> Result<InsertOutcome> {
        self.insert_entry_or_replace(VerifiedEntry::new(tx, admitted_at))
    }

    /// Insert a new transaction with an encrypted-candidate sequence, or replace atomically.
    pub fn insert_or_replace_with_sequence(
        &self,
        tx: TxEnvelope,
        admitted_at: LifecycleStamp,
        candidate_sequence: u64,
    ) -> Result<InsertOutcome> {
        self.insert_entry_or_replace(VerifiedEntry::new_with_sequence(
            tx,
            admitted_at,
            candidate_sequence,
        ))
    }

    /// Insert a lifecycle entry, or replace an existing one atomically.
    pub fn insert_entry_or_replace(&self, entry: VerifiedEntry) -> Result<InsertOutcome> {
        let _insert_guard = self.insert_lock.lock();
        let nullifier = entry.nullifier();

        if self.entries.len() >= self.config.max_verified_size
            && !self.entries.contains_key(&nullifier)
        {
            return Err(Error::PoolFull {
                current: self.entries.len(),
                max: self.config.max_verified_size,
            });
        }

        match self.entries.entry(nullifier) {
            dashmap::mapref::entry::Entry::Occupied(mut current) => {
                check_replacement_bump(
                    entry.envelope().public_meta(),
                    current.get().envelope().public_meta(),
                    self.config.min_price_bump,
                )?;

                let old_size = current.get().size();
                let new_size = entry.size();
                current.insert(entry);
                self.size_bytes.fetch_sub(old_size, Ordering::Relaxed);
                self.size_bytes.fetch_add(new_size, Ordering::Relaxed);
                Ok(InsertOutcome::Replaced {
                    old_nullifier: nullifier,
                })
            }
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                let size = entry.size();
                vacant.insert(entry);
                self.size_bytes.fetch_add(size, Ordering::Relaxed);
                Ok(InsertOutcome::Inserted)
            }
        }
    }

    /// Get a lifecycle entry by nullifier.
    pub fn get_entry(&self, id: &NullifierIndex) -> Option<VerifiedEntry> {
        self.entries.get(id).map(|entry| entry.value().clone())
    }

    /// Get a raw transaction envelope by nullifier for explicit RPC/debug APIs.
    pub fn raw_envelope(&self, id: &NullifierIndex) -> Option<Arc<TxEnvelope>> {
        self.get_entry(id)
            .map(|entry| Arc::new(entry.clone_envelope()))
    }

    /// Remove a lifecycle entry by nullifier.
    pub fn remove_entry(&self, id: &NullifierIndex) -> Option<VerifiedEntry> {
        self.entries.remove(id).map(|(_, entry)| {
            self.size_bytes.fetch_sub(entry.size(), Ordering::Relaxed);
            entry
        })
    }

    /// Remove a lifecycle entry only if the current transaction commitment matches.
    pub fn remove_entry_if_current(
        &self,
        id: &NullifierIndex,
        tx_commit: TxCommit,
    ) -> Option<VerifiedEntry> {
        let _insert_guard = self.insert_lock.lock();
        let current = self.entries.get(id)?;
        if current.tx_commit() != tx_commit {
            return None;
        }
        drop(current);
        self.remove_entry(id)
    }

    /// Remove a raw transaction envelope by nullifier.
    pub fn remove_raw_envelope(&self, id: &NullifierIndex) -> Option<Arc<TxEnvelope>> {
        self.remove_entry(id)
            .map(|entry| Arc::new(entry.clone_envelope()))
    }

    /// Check if a nullifier exists in the pool.
    pub fn contains(&self, id: &NullifierIndex) -> bool {
        self.entries.contains_key(id)
    }

    /// Public metadata for a pending entry.
    pub fn pending_public_meta(&self, id: &NullifierIndex) -> Option<PublicMeta> {
        self.entries
            .get(id)
            .map(|entry| entry.value().envelope().public_meta().clone())
    }

    /// Build an opening context for the current entry.
    pub fn opening_context(
        &self,
        suite: &impl CommitmentSuite,
        id: &NullifierIndex,
        tx_commit: TxCommit,
    ) -> Result<OpeningContext> {
        let entry = self
            .entries
            .get(id)
            .ok_or(Error::TransactionNotFound(*id))?;
        if entry.tx_commit() != tx_commit {
            return Err(Error::StaleOpening {
                nullifier: *id,
                tx_commit,
                current_tx_commit: entry.tx_commit(),
            });
        }
        Ok(OpeningContext::from_envelope(suite, entry.envelope()))
    }

    /// Apply an opening state only if `(nullifier, tx_commit)` is still current.
    pub fn apply_opening_state(
        &self,
        id: &NullifierIndex,
        tx_commit: TxCommit,
        state: OpeningState,
    ) -> Result<OpeningState> {
        let mut entry = self
            .entries
            .get_mut(id)
            .ok_or(Error::TransactionNotFound(*id))?;
        if entry.tx_commit() != tx_commit {
            return Err(Error::StaleOpening {
                nullifier: *id,
                tx_commit,
                current_tx_commit: entry.tx_commit(),
            });
        }
        if !matches!(entry.opening_state(), OpeningState::AdmittedPreDecryption) {
            return Err(Error::TerminalOpeningState {
                nullifier: *id,
                tx_commit,
            });
        }
        entry.set_opening_state(state.clone());
        Ok(state)
    }

    /// Mark the current encrypted entry as revalidated and return a candidate
    /// snapshot while the entry guard is still held.
    pub fn encrypted_candidate_if_current(
        &self,
        id: &NullifierIndex,
        tx_commit: TxCommit,
        stamp: LifecycleStamp,
    ) -> Result<Option<EncryptedInclusionCandidate>> {
        let Some(mut entry) = self.entries.get_mut(id) else {
            return Ok(None);
        };
        if entry.tx_commit() != tx_commit {
            return Ok(None);
        }
        if matches!(entry.opening_state(), OpeningState::ExpiredUnopened { .. }) {
            return Ok(None);
        }

        let candidate = EncryptedInclusionCandidate::from_entry(&entry);
        entry.set_last_revalidated_at(stamp);
        Ok(Some(candidate))
    }

    /// Mark the current opened-valid entry as revalidated and return a diagnostic
    /// snapshot while the entry guard is still held.
    pub fn opened_payload_diagnostic_if_current(
        &self,
        id: &NullifierIndex,
        tx_commit: TxCommit,
        stamp: LifecycleStamp,
    ) -> Result<Option<OpenedPayloadDiagnostic>> {
        let mut entry = self
            .entries
            .get_mut(id)
            .ok_or(Error::TransactionNotFound(*id))?;
        if entry.tx_commit() != tx_commit {
            return Err(Error::StaleOpening {
                nullifier: *id,
                tx_commit,
                current_tx_commit: entry.tx_commit(),
            });
        }

        let OpeningState::OpenedValid {
            payload, opened_at, ..
        } = entry.opening_state()
        else {
            return Ok(None);
        };
        let ready = OpenedPayloadDiagnostic::from_entry(&entry, payload, *opened_at);
        entry.set_last_revalidated_at(stamp);
        Ok(Some(ready))
    }

    /// Expire unopened entries with anchors before `min_anchor_height`.
    pub fn expire_unopened_before(
        &self,
        min_anchor_height: u64,
        expired_at: LifecycleStamp,
    ) -> usize {
        let mut expired = 0;
        for mut entry in self.entries.iter_mut() {
            let should_expire =
                matches!(entry.opening_state(), OpeningState::AdmittedPreDecryption)
                    && entry.envelope().anchor_block_number() < min_anchor_height;
            if should_expire {
                entry.set_opening_state(OpeningState::ExpiredUnopened { expired_at });
                expired += 1;
            }
        }
        expired
    }

    /// Snapshot all lifecycle entries.
    pub fn entries(&self) -> Vec<VerifiedEntry> {
        self.entries
            .iter()
            .map(|entry| entry.value().clone())
            .collect()
    }

    /// Number of transactions in the pool.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the pool is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Approximate total size of all admitted envelopes in bytes.
    pub fn size_bytes(&self) -> usize {
        self.size_bytes.load(Ordering::Relaxed)
    }

    /// Whether the pool is at capacity.
    pub fn is_full(&self) -> bool {
        self.entries.len() >= self.config.max_verified_size
    }
}

pub(crate) fn check_replacement_bump(
    new_meta: &PublicMeta,
    existing_meta: &PublicMeta,
    min_bump_pct: u64,
) -> Result<()> {
    if new_meta.has_replacement_bump(existing_meta, min_bump_pct) {
        Ok(())
    } else {
        Err(Error::ReplacementRejected {
            details: Box::new(ReplacementRejection {
                existing_max_fee_per_gas: existing_meta.max_fee_per_gas,
                existing_max_priority_fee_per_gas: existing_meta.max_priority_fee_per_gas,
                new_max_fee_per_gas: new_meta.max_fee_per_gas,
                new_max_priority_fee_per_gas: new_meta.max_priority_fee_per_gas,
                min_bump_pct,
            }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};
    use ghostpool_commitments::{
        CiphertextCommitmentInput, CommitmentSuite, Keccak256WireV1, TxCommitInput,
        default_protocol_hash,
    };
    use ghostpool_opening::LifecycleStamp;
    use ghostpool_primitives::*;

    fn test_config() -> PoolConfig {
        PoolConfig {
            max_verified_size: 3,
            ..Default::default()
        }
    }

    fn make_tx(nonce_byte: u8, price: u64) -> TxEnvelope {
        let ciphertext = vec![1, 2, 3];
        let payload = vec![0x02, nonce_byte];
        let domain = DomainBinding::local();
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(nonce_byte));
        let anchor = ChainAnchor::new(
            B256::repeat_byte(0xFF),
            100,
            B256::repeat_byte(0xEE),
            U256::from(10),
        );
        let meta = PublicMeta::new(21_000, U256::from(price), U256::from(price / 10));
        let encryption_header =
            EncryptionHeader::new(1, B256::repeat_byte(0xA1), vec![0x01], vec![0x02, 0x03]);
        let suite = Keccak256WireV1;
        let payload_commitment =
            suite.payload_commitment(domain.chain_id, domain.version, &payload);
        let meta_commitment = suite.public_meta_commitment(&meta);
        let ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            encryption_header: &encryption_header,
            anchor: &anchor,
            public_meta_commitment: meta_commitment,
            nullifier,
            payload_commitment,
            ciphertext: &ciphertext,
        });
        let tx_commit = suite.tx_commit(TxCommitInput {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            protocol_hash: default_protocol_hash(),
            payload_commitment,
            ciphertext_commitment,
            nullifier,
            public_meta_commitment: meta_commitment,
            anchor: &anchor,
        });

        TxEnvelopeBuilder::new()
            .ciphertext(ciphertext)
            .encryption_header(encryption_header)
            .payload_commitment(payload_commitment)
            .ciphertext_commitment(ciphertext_commitment)
            .nullifier(nullifier)
            .leaf_proof(LeafProof::new(vec![0xAA; 32]))
            .public_meta(meta)
            .tx_commit(tx_commit)
            .anchor(anchor)
            .chain_id(domain.chain_id)
            .protocol_version(domain.version)
            .build()
            .unwrap()
    }

    fn stamp() -> LifecycleStamp {
        LifecycleStamp::at_block(100)
    }

    #[test]
    fn insert_and_get_entry() {
        let pool = VerifiedPool::new(test_config());
        let tx = make_tx(0x01, 100);
        let nullifier = tx.nullifier();
        let tx_commit = tx.tx_commit();

        pool.insert_or_replace(tx, stamp()).unwrap();
        let found = pool.get_entry(&nullifier).unwrap();
        assert_eq!(found.nullifier(), nullifier);
        assert_eq!(found.tx_commit(), tx_commit);
        assert!(matches!(
            found.opening_state(),
            OpeningState::AdmittedPreDecryption
        ));
    }

    #[test]
    fn raw_envelope_getter_is_explicit() {
        let pool = VerifiedPool::new(test_config());
        let tx = make_tx(0x01, 100);
        let nullifier = tx.nullifier();

        pool.insert_or_replace(tx, stamp()).unwrap();
        let found = pool.raw_envelope(&nullifier).unwrap();
        assert_eq!(found.nullifier(), nullifier);
    }

    #[test]
    fn pool_full() {
        let pool = VerifiedPool::new(test_config());

        pool.insert_or_replace(make_tx(0x01, 100), stamp()).unwrap();
        pool.insert_or_replace(make_tx(0x02, 100), stamp()).unwrap();
        pool.insert_or_replace(make_tx(0x03, 100), stamp()).unwrap();

        let err = pool
            .insert_or_replace(make_tx(0x04, 100), stamp())
            .unwrap_err();
        assert!(matches!(err, Error::PoolFull { .. }));
    }

    #[test]
    fn duplicate_triggers_replacement_and_resets_opening() {
        let pool = VerifiedPool::new(test_config());
        let first = make_tx(0x01, 100);
        let first_commit = first.tx_commit();
        pool.insert_or_replace(first, stamp()).unwrap();
        pool.apply_opening_state(
            &NullifierIndex::from_raw(B256::repeat_byte(0x01)),
            first_commit,
            OpeningState::ExpiredUnopened {
                expired_at: stamp(),
            },
        )
        .unwrap();

        let result = pool.insert_or_replace(make_tx(0x01, 120), stamp()).unwrap();
        assert!(matches!(result, InsertOutcome::Replaced { .. }));

        let found = pool
            .get_entry(&NullifierIndex::from_raw(B256::repeat_byte(0x01)))
            .unwrap();
        assert_eq!(found.envelope().replacement_fee_cap(), U256::from(120));
        assert!(matches!(
            found.opening_state(),
            OpeningState::AdmittedPreDecryption
        ));
    }

    #[test]
    fn remove_entry_if_current_preserves_replacement() {
        let pool = VerifiedPool::new(test_config());
        let first = make_tx(0x01, 100);
        let first_commit = first.tx_commit();
        pool.insert_or_replace(first, stamp()).unwrap();
        let replacement = make_tx(0x01, 120);
        let replacement_commit = replacement.tx_commit();
        pool.insert_or_replace(replacement, stamp()).unwrap();

        assert!(
            pool.remove_entry_if_current(
                &NullifierIndex::from_raw(B256::repeat_byte(0x01)),
                first_commit,
            )
            .is_none()
        );

        let found = pool
            .get_entry(&NullifierIndex::from_raw(B256::repeat_byte(0x01)))
            .unwrap();
        assert_eq!(found.tx_commit(), replacement_commit);
        assert_eq!(found.envelope().replacement_fee_cap(), U256::from(120));
    }

    #[test]
    fn insufficient_bump_rejected() {
        let pool = VerifiedPool::new(test_config());
        pool.insert_or_replace(make_tx(0x01, 100), stamp()).unwrap();

        let err = pool
            .insert_or_replace(make_tx(0x01, 105), stamp())
            .unwrap_err();
        assert!(matches!(err, Error::ReplacementRejected { .. }));
    }

    #[test]
    fn stale_opening_rejected() {
        let pool = VerifiedPool::new(test_config());
        let first = make_tx(0x01, 100);
        let first_commit = first.tx_commit();
        pool.insert_or_replace(first, stamp()).unwrap();
        pool.insert_or_replace(make_tx(0x01, 120), stamp()).unwrap();

        let err = pool
            .apply_opening_state(
                &NullifierIndex::from_raw(B256::repeat_byte(0x01)),
                first_commit,
                OpeningState::ExpiredUnopened {
                    expired_at: stamp(),
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::StaleOpening { .. }));
    }

    #[test]
    fn terminal_opening_state_cannot_be_rewritten() {
        let pool = VerifiedPool::new(test_config());
        let tx = make_tx(0x01, 100);
        let tx_commit = tx.tx_commit();
        let nullifier = tx.nullifier();
        pool.insert_or_replace(tx, stamp()).unwrap();

        pool.apply_opening_state(
            &nullifier,
            tx_commit,
            OpeningState::ExpiredUnopened {
                expired_at: stamp(),
            },
        )
        .unwrap();
        let err = pool
            .apply_opening_state(&nullifier, tx_commit, OpeningState::AdmittedPreDecryption)
            .unwrap_err();
        assert!(matches!(err, Error::TerminalOpeningState { .. }));
    }

    #[test]
    fn remove_entry_updates_size() {
        let pool = VerifiedPool::new(test_config());
        let tx = make_tx(0x01, 100);
        let nullifier = tx.nullifier();
        let expected_size = tx.size();

        pool.insert_or_replace(tx, stamp()).unwrap();
        assert_eq!(pool.size_bytes(), expected_size);

        let removed = pool.remove_entry(&nullifier).unwrap();
        assert_eq!(removed.nullifier(), nullifier);
        assert_eq!(pool.size_bytes(), 0);
    }

    #[test]
    fn expire_unopened_entries() {
        let pool = VerifiedPool::new(test_config());
        pool.insert_or_replace(make_tx(0x01, 100), stamp()).unwrap();
        assert_eq!(pool.expire_unopened_before(101, stamp()), 1);

        let found = pool
            .get_entry(&NullifierIndex::from_raw(B256::repeat_byte(0x01)))
            .unwrap();
        assert!(matches!(
            found.opening_state(),
            OpeningState::ExpiredUnopened { .. }
        ));
    }
}
