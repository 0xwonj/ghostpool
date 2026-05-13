//! Block-indexed confirmed-nullifier retention.

use std::collections::{BTreeMap, HashMap, HashSet};

use alloy_primitives::B256;
use ghostpool_chain::BlockInfo;
use ghostpool_primitives::{ConfirmedNullifierArtifact, NullifierIndex};

/// Canonical block identity for confirmed nullifier retention.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct BlockKey {
    number: u64,
    hash: B256,
}

impl BlockKey {
    fn from_block(block: &BlockInfo) -> Self {
        Self {
            number: block.number,
            hash: block.hash,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ConfirmationRecord {
    block_number: u64,
    block_hash: B256,
}

impl ConfirmationRecord {
    fn key(self) -> BlockKey {
        BlockKey {
            number: self.block_number,
            hash: self.block_hash,
        }
    }
}

/// In-memory block-indexed confirmed-nullifier store.
#[derive(Debug, Clone, Default)]
pub(crate) struct ConfirmedNullifierStore {
    by_nullifier: HashMap<NullifierIndex, ConfirmationRecord>,
    by_block: BTreeMap<BlockKey, HashSet<NullifierIndex>>,
}

impl ConfirmedNullifierStore {
    /// Whether a nullifier is retained as confirmed.
    pub(crate) fn contains(&self, nullifier: &NullifierIndex) -> bool {
        self.by_nullifier.contains_key(nullifier)
    }

    /// Number of retained confirmed nullifiers.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.by_nullifier.len()
    }

    /// Record confirmed nullifiers for a canonical block and prune older records.
    pub(crate) fn record_block(
        &mut self,
        block: &BlockInfo,
        artifacts: &[ConfirmedNullifierArtifact],
        retention_horizon_blocks: u64,
    ) -> crate::Result<()> {
        let key = BlockKey::from_block(block);
        let unique_nullifiers: HashSet<NullifierIndex> = artifacts
            .iter()
            .map(|artifact| artifact.nullifier_index)
            .collect();
        for nullifier in &unique_nullifiers {
            if let Some(existing) = self.by_nullifier.get(nullifier).copied()
                && existing.key() != key
            {
                return Err(crate::Error::ConflictingConfirmedNullifier {
                    nullifier: *nullifier,
                    existing_block_hash: existing.block_hash,
                    new_block_hash: key.hash,
                });
            }
        }

        for nullifier in unique_nullifiers {
            self.by_nullifier.insert(
                nullifier,
                ConfirmationRecord {
                    block_number: key.number,
                    block_hash: key.hash,
                },
            );
            self.by_block.entry(key).or_default().insert(nullifier);
        }

        self.prune_older_than(block.number.saturating_sub(retention_horizon_blocks));
        Ok(())
    }

    /// Roll back all retained confirmations belonging to the supplied blocks.
    pub(crate) fn rollback_blocks(&mut self, blocks: &[BlockInfo]) -> Vec<NullifierIndex> {
        let mut removed = Vec::new();
        for block in blocks {
            let key = BlockKey::from_block(block);
            let Some(nullifiers) = self.by_block.remove(&key) else {
                continue;
            };
            for nullifier in nullifiers {
                if self
                    .by_nullifier
                    .get(&nullifier)
                    .is_some_and(|record| record.key() == key)
                {
                    self.by_nullifier.remove(&nullifier);
                    removed.push(nullifier);
                }
            }
        }
        removed
    }

    fn prune_older_than(&mut self, min_retained_block: u64) {
        let stale_keys: Vec<BlockKey> = self
            .by_block
            .keys()
            .take_while(|key| key.number < min_retained_block)
            .copied()
            .collect();

        for key in stale_keys {
            let Some(nullifiers) = self.by_block.remove(&key) else {
                continue;
            };
            for nullifier in nullifiers {
                if self
                    .by_nullifier
                    .get(&nullifier)
                    .is_some_and(|record| record.key() == key)
                {
                    self.by_nullifier.remove(&nullifier);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;
    use ghostpool_primitives::{CommitmentSuiteId, DomainBinding, NullifierH2cSuiteId};

    fn block(number: u64, byte: u8) -> BlockInfo {
        BlockInfo::new(
            number,
            B256::repeat_byte(byte),
            B256::ZERO,
            B256::ZERO,
            1_000 + number,
            U256::from(10),
        )
    }

    fn nullifier(byte: u8) -> NullifierIndex {
        NullifierIndex::from_raw(B256::repeat_byte(byte))
    }

    fn artifact(nullifier: NullifierIndex) -> ConfirmedNullifierArtifact {
        ConfirmedNullifierArtifact::encrypted_envelope(
            &DomainBinding::local(),
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            nullifier,
            None,
            None,
        )
    }

    #[test]
    fn records_and_rolls_back_by_block_identity() {
        let mut store = ConfirmedNullifierStore::default();
        let block = block(10, 0x10);
        let n = nullifier(0x01);

        store.record_block(&block, &[artifact(n)], 64).unwrap();
        assert!(store.contains(&n));
        assert_eq!(store.len(), 1);

        let removed = store.rollback_blocks(&[block]);
        assert_eq!(removed, vec![n]);
        assert!(!store.contains(&n));
    }

    #[test]
    fn rejects_conflicting_confirmation_without_reorg() {
        let mut store = ConfirmedNullifierStore::default();
        let n = nullifier(0x01);

        store
            .record_block(&block(10, 0x10), &[artifact(n)], 64)
            .unwrap();
        let err = store
            .record_block(&block(11, 0x11), &[artifact(n)], 64)
            .unwrap_err();
        assert!(matches!(
            err,
            crate::Error::ConflictingConfirmedNullifier { nullifier, .. } if nullifier == n
        ));
    }

    #[test]
    fn conflict_does_not_partially_insert_earlier_nullifiers() {
        let mut store = ConfirmedNullifierStore::default();
        let existing = nullifier(0x01);
        let candidate = nullifier(0x02);

        store
            .record_block(&block(10, 0x10), &[artifact(existing)], 64)
            .unwrap();
        let err = store
            .record_block(
                &block(11, 0x11),
                &[artifact(candidate), artifact(existing)],
                64,
            )
            .unwrap_err();

        assert!(matches!(
            err,
            crate::Error::ConflictingConfirmedNullifier { nullifier, .. } if nullifier == existing
        ));
        assert!(!store.contains(&candidate));
        assert!(store.contains(&existing));
    }

    #[test]
    fn prunes_only_records_older_than_horizon() {
        let mut store = ConfirmedNullifierStore::default();
        let old = nullifier(0x01);
        let retained = nullifier(0x02);

        store
            .record_block(&block(10, 0x10), &[artifact(old)], 2)
            .unwrap();
        store
            .record_block(&block(12, 0x12), &[artifact(retained)], 2)
            .unwrap();
        assert!(store.contains(&old));

        store.record_block(&block(13, 0x13), &[], 2).unwrap();
        assert!(!store.contains(&old));
        assert!(store.contains(&retained));
    }
}
