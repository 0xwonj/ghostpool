//! RethChainProvider — reads chain data from reth's MDBX database.
//!
//! Uses `reth-db` / `reth-db-api` to open the MDBX database read-only
//! and query header tables directly (`CanonicalHeaders`, `Headers`).

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::{Address, B256, U256};
use reth_db::DatabaseEnv;
use reth_db_api::database::Database;
use reth_db_api::tables;
use reth_db_api::transaction::DbTx;

use crate::error::{Error, Result};
use crate::traits::{ChainProvider, StateProvider};
use crate::types::{AccountState, BlockId, BlockInfo};

/// Chain provider backed by reth's MDBX database (read-only).
pub struct RethChainProvider {
    db: Arc<DatabaseEnv>,
    height: AtomicU64,
}

impl RethChainProvider {
    /// Open a read-only connection to the reth MDBX database.
    pub fn open(db_path: &Path) -> Result<Arc<Self>> {
        let db = reth_db::open_db_read_only(db_path, Default::default())
            .map_err(|e| Error::Database(format!("failed to open reth db: {e}")))?;
        Self::from_database(Arc::new(db))
    }

    /// Wrap an already-open reth database environment.
    ///
    /// MDBX forbids opening the same environment twice within a process, so
    /// embedders (and tests) that already hold an environment must share it.
    pub fn from_database(db: Arc<DatabaseEnv>) -> Result<Arc<Self>> {
        let tx = db
            .tx()
            .map_err(|e| Error::Database(format!("failed to open read tx: {e}")))?;

        // Find the current tip by scanning CanonicalHeaders backwards
        let height = Self::find_tip_height(&tx)?;
        drop(tx);

        Ok(Arc::new(Self {
            db,
            height: AtomicU64::new(height),
        }))
    }

    /// Find the highest block number in CanonicalHeaders.
    fn find_tip_height(tx: &impl DbTx) -> Result<u64> {
        use reth_db_api::cursor::DbCursorRO;

        let mut cursor = tx
            .cursor_read::<tables::CanonicalHeaders>()
            .map_err(|e| Error::Database(format!("cursor error: {e}")))?;

        // Seek to last entry
        match cursor
            .last()
            .map_err(|e| Error::Database(format!("cursor last error: {e}")))?
        {
            Some((number, _)) => Ok(number),
            None => Ok(0),
        }
    }

    /// Read a single block's info from the database.
    fn read_block_info_from_tx(tx: &impl DbTx, number: u64) -> Result<Option<BlockInfo>> {
        let Some(hash) = tx
            .get::<tables::CanonicalHeaders>(number)
            .map_err(|e| Error::Database(format!("read CanonicalHeaders: {e}")))?
        else {
            return Ok(None);
        };

        let Some(header) = tx
            .get::<tables::Headers>(number)
            .map_err(|e| Error::Database(format!("read Headers: {e}")))?
        else {
            return Ok(None);
        };

        Ok(Some(BlockInfo::new(
            number,
            hash,
            header.state_root,
            header.parent_hash,
            header.timestamp,
            header
                .base_fee_per_gas
                .map(U256::from)
                .unwrap_or(U256::ZERO),
        )))
    }

    /// Re-read the canonical tip from the database and update the cached height.
    ///
    /// `current_height` must follow the live database: a height frozen at
    /// `open()` time would pin the freshness window forever (new anchors
    /// rejected as future, old anchors fresh indefinitely).
    fn refresh_height(&self) -> Result<u64> {
        let tx = self
            .db
            .tx()
            .map_err(|e| Error::Database(format!("tx error: {e}")))?;
        let height = Self::find_tip_height(&tx)?;
        self.height.store(height, Ordering::Release);
        Ok(height)
    }

    /// Resolve a hash only if it is the canonical hash for its block number.
    fn canonical_number_for_hash(tx: &impl DbTx, hash: B256) -> Result<Option<u64>> {
        let Some(number) = tx
            .get::<tables::HeaderNumbers>(hash)
            .map_err(|e| Error::Database(format!("read HeaderNumbers: {e}")))?
        else {
            return Ok(None);
        };

        let canonical_hash = tx
            .get::<tables::CanonicalHeaders>(number)
            .map_err(|e| Error::Database(format!("read CanonicalHeaders: {e}")))?;
        if canonical_hash == Some(hash) {
            Ok(Some(number))
        } else {
            Ok(None)
        }
    }
}

impl ChainProvider for RethChainProvider {
    fn current_height(&self) -> u64 {
        // Fall back to the last observed height only if the DB read fails.
        self.refresh_height()
            .unwrap_or_else(|_| self.height.load(Ordering::Acquire))
    }

    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>> {
        let tx = self
            .db
            .tx()
            .map_err(|e| Error::Database(format!("tx error: {e}")))?;

        match id {
            BlockId::Number(num) => Self::read_block_info_from_tx(&tx, num),
            BlockId::Hash(hash) => {
                let Some(number) = Self::canonical_number_for_hash(&tx, hash)? else {
                    return Ok(None);
                };
                Self::read_block_info_from_tx(&tx, number)
            }
        }
    }

    fn finalized_height(&self) -> Result<Option<u64>> {
        let height = self.refresh_height()?;
        // Approximate: finalized ≈ latest - 64 (2 epochs)
        Ok(if height > 64 { Some(height - 64) } else { None })
    }
}

impl StateProvider for RethChainProvider {
    fn account_state(&self, _address: Address, _at_block: BlockId) -> Result<Option<AccountState>> {
        Err(Error::ProviderUnavailable(
            "RethChainProvider does not expose account witnesses on the validator-facing path"
                .into(),
        ))
    }

    fn has_state(&self, at_block: BlockId) -> Result<bool> {
        let tx = self
            .db
            .tx()
            .map_err(|e| Error::Database(format!("tx error: {e}")))?;

        match at_block {
            BlockId::Number(n) => Ok(tx
                .get::<tables::CanonicalHeaders>(n)
                .map_err(|e| Error::Database(format!("read error: {e}")))?
                .is_some()),
            BlockId::Hash(hash) => Self::canonical_number_for_hash(&tx, hash).map(|n| n.is_some()),
        }
    }
}

// Reth DB access is anchor-only until a canonical `ChainEventSource` can be
// backed by a chain-specific confirmed-nullifier extractor and reorg metadata.

#[cfg(all(test, feature = "reth"))]
mod tests {
    use super::*;

    use reth_alloy_consensus::Header;
    use reth_db::mdbx::DatabaseArguments;
    use reth_db_api::transaction::{DbTx, DbTxMut};

    #[test]
    fn opens_minimal_reth_canonical_header_db() {
        let temp = tempfile::tempdir().expect("create reth db tempdir");
        let db_path = temp.path();
        let header = Header {
            number: 7,
            parent_hash: B256::repeat_byte(0x11),
            state_root: B256::repeat_byte(0x22),
            timestamp: 1_714_000_007,
            base_fee_per_gas: Some(42),
            ..Default::default()
        };
        let header_hash = header.hash_slow();

        let db = Arc::new(
            reth_db::init_db(db_path, DatabaseArguments::test()).expect("initialize reth db"),
        );
        {
            let tx = db.tx_mut().expect("open write tx");
            tx.put::<tables::CanonicalHeaders>(header.number, header_hash)
                .expect("write canonical header");
            tx.put::<tables::HeaderNumbers>(header_hash, header.number)
                .expect("write header number index");
            tx.put::<tables::Headers>(header.number, header.clone())
                .expect("write header body");
            tx.commit().expect("commit reth fixture");
        }

        let provider = RethChainProvider::from_database(db.clone()).expect("open reth db provider");

        assert_eq!(provider.current_height(), header.number);

        let by_number = provider
            .block_info(BlockId::Number(header.number))
            .expect("read block by number")
            .expect("header exists by number");
        assert_eq!(by_number.number, header.number);
        assert_eq!(by_number.hash, header_hash);
        assert_eq!(by_number.state_root, header.state_root);
        assert_eq!(by_number.parent_hash, header.parent_hash);
        assert_eq!(by_number.timestamp, header.timestamp);
        assert_eq!(by_number.base_fee_per_gas, U256::from(42));

        let by_hash = provider
            .block_info(BlockId::Hash(header_hash))
            .expect("read block by hash")
            .expect("header exists by hash");
        assert_eq!(by_hash, by_number);

        assert!(
            provider
                .has_state(BlockId::Hash(header_hash))
                .expect("hash resolves as canonical")
        );
        assert!(
            !provider
                .has_state(BlockId::Hash(B256::repeat_byte(0xFF)))
                .expect("unknown hash does not resolve")
        );

        // The provider must observe canonical blocks appended after open():
        // a height frozen at startup would pin the freshness window.
        let next_header = Header {
            number: 8,
            parent_hash: header_hash,
            state_root: B256::repeat_byte(0x33),
            timestamp: 1_714_000_019,
            base_fee_per_gas: Some(43),
            ..Default::default()
        };
        let next_hash = next_header.hash_slow();
        {
            let tx = db.tx_mut().expect("open write tx");
            tx.put::<tables::CanonicalHeaders>(next_header.number, next_hash)
                .expect("write canonical header");
            tx.put::<tables::HeaderNumbers>(next_hash, next_header.number)
                .expect("write header number index");
            tx.put::<tables::Headers>(next_header.number, next_header.clone())
                .expect("write header body");
            tx.commit().expect("commit appended block");
        }

        assert_eq!(provider.current_height(), next_header.number);
        assert!(
            provider
                .has_state(BlockId::Hash(next_hash))
                .expect("appended hash resolves as canonical")
        );
    }
}
