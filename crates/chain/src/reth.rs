//! RethChainProvider — reads chain data from reth's MDBX database.
//!
//! Uses `reth-db` / `reth-db-api` to open the MDBX database read-only
//! and query tables directly (`CanonicalHeaders`, `Headers`, `PlainAccountState`).
//! A background poller detects new blocks and emits events.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use alloy_primitives::{Address, B256};
use reth_db::DatabaseEnv;
use reth_db_api::database::Database;
use reth_db_api::tables;
use reth_db_api::transaction::DbTx;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};

use crate::error::{Error, Result};
use crate::traits::{
    BlockEventReceiver, ChainNotifier, ChainProvider, ReorgEventReceiver, StateProvider,
};
use crate::types::{AccountState, BlockId, BlockInfo, NewBlockEvent, ReorgEvent};

/// Chain provider backed by reth's MDBX database (read-only).
pub struct RethChainProvider {
    db: Arc<DatabaseEnv>,
    block_tx: broadcast::Sender<NewBlockEvent>,
    reorg_tx: broadcast::Sender<ReorgEvent>,
    height: AtomicU64,
    /// Hash of each tracked block number, for reorg detection.
    /// Stores hash at the tip so we can detect if it changes.
    tip_hash: parking_lot::Mutex<B256>,
}

impl RethChainProvider {
    /// Open a read-only connection to the reth MDBX database.
    pub fn open(db_path: &Path) -> Result<Arc<Self>> {
        let db = reth_db::open_db_read_only(db_path, Default::default())
            .map_err(|e| Error::Database(format!("failed to open reth db: {e}")))?;

        let tx = db
            .tx()
            .map_err(|e| Error::Database(format!("failed to open read tx: {e}")))?;

        // Find the current tip by scanning CanonicalHeaders backwards
        let height = Self::find_tip_height(&tx)?;

        let tip_hash = tx
            .get::<tables::CanonicalHeaders>(height)
            .map_err(|e| Error::Database(format!("failed to read tip hash: {e}")))?
            .unwrap_or_default();

        let (block_tx, _) = broadcast::channel(256);
        let (reorg_tx, _) = broadcast::channel(64);

        Ok(Arc::new(Self {
            db: Arc::new(db),
            block_tx,
            reorg_tx,
            height: AtomicU64::new(height),
            tip_hash: parking_lot::Mutex::new(tip_hash),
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

    /// Spawn a background poller that checks for new blocks.
    pub fn spawn_poller(
        self: &Arc<Self>,
        interval: Duration,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            info!(?interval, "starting reth chain poller");
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = ticker.tick() => {
                        if let Err(e) = this.poll_once() {
                            error!(%e, "reth poll error");
                        }
                    }
                }
            }

            info!("reth chain poller stopped");
        })
    }

    /// Perform a single poll: check for new blocks or reorgs.
    fn poll_once(&self) -> Result<()> {
        let tx = self
            .db
            .tx()
            .map_err(|e| Error::Database(format!("tx error: {e}")))?;

        let db_height = Self::find_tip_height(&tx)?;
        let known_height = self.height.load(Ordering::Acquire);

        if db_height < known_height {
            // Height decreased — reorg
            self.handle_reorg(&tx, db_height, known_height)?;
            return Ok(());
        }

        if db_height == known_height {
            // Check if tip hash changed (same-height reorg)
            let current_hash = tx
                .get::<tables::CanonicalHeaders>(db_height)
                .map_err(|e| Error::Database(format!("read error: {e}")))?
                .unwrap_or_default();

            let known_hash = *self.tip_hash.lock();
            if current_hash != known_hash {
                self.handle_reorg(&tx, db_height.saturating_sub(1), known_height)?;
                return Ok(());
            }

            return Ok(());
        }

        // New blocks: known_height+1 .. db_height
        for number in (known_height + 1)..=db_height {
            if let Some(block_info) = self.read_block_info(&tx, number)? {
                debug!(number, "new block detected");

                let event = NewBlockEvent {
                    block: block_info,
                    // TODO: Extract confirmed GhostPool nullifiers from block body.
                    confirmed_nullifiers: vec![],
                };

                let _ = self.block_tx.send(event);
            }
        }

        // Update tip
        let tip_hash = tx
            .get::<tables::CanonicalHeaders>(db_height)
            .map_err(|e| Error::Database(format!("read error: {e}")))?
            .unwrap_or_default();

        *self.tip_hash.lock() = tip_hash;
        self.height.store(db_height, Ordering::Release);
        Ok(())
    }

    /// Handle a chain reorganization.
    fn handle_reorg(&self, tx: &impl DbTx, new_height: u64, old_height: u64) -> Result<()> {
        // Walk backwards from old_height to find the common ancestor
        let mut split = new_height;
        for number in (0..=new_height).rev() {
            let current_hash = tx
                .get::<tables::CanonicalHeaders>(number)
                .map_err(|e| Error::Database(format!("read error: {e}")))?;

            if current_hash.is_some() {
                split = number;
                break;
            }
        }

        warn!(
            split_block = split,
            old_tip = old_height,
            new_tip = new_height,
            "chain reorg detected"
        );

        let mut added = Vec::new();
        for number in (split + 1)..=new_height {
            if let Some(info) = self.read_block_info(tx, number)? {
                added.push(info);
            }
        }

        let event = ReorgEvent {
            split_block: split,
            removed: vec![], // Old blocks already gone from the DB
            added,
            unconfirmed_nullifiers: vec![],
            confirmed_nullifiers: vec![],
        };

        let _ = self.reorg_tx.send(event);

        let tip_hash = tx
            .get::<tables::CanonicalHeaders>(new_height)
            .map_err(|e| Error::Database(format!("read error: {e}")))?
            .unwrap_or_default();

        *self.tip_hash.lock() = tip_hash;
        self.height.store(new_height, Ordering::Release);
        Ok(())
    }

    /// Read a single block's info from the database.
    fn read_block_info(&self, tx: &impl DbTx, number: u64) -> Result<Option<BlockInfo>> {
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
        )))
    }
}

impl ChainProvider for RethChainProvider {
    fn current_height(&self) -> u64 {
        self.height.load(Ordering::Acquire)
    }

    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>> {
        let tx = self
            .db
            .tx()
            .map_err(|e| Error::Database(format!("tx error: {e}")))?;

        match id {
            BlockId::Number(num) => self.read_block_info(&tx, num),
            BlockId::Hash(hash) => {
                let Some(number) = tx
                    .get::<tables::HeaderNumbers>(hash)
                    .map_err(|e| Error::Database(format!("read HeaderNumbers: {e}")))?
                else {
                    return Ok(None);
                };
                self.read_block_info(&tx, number)
            }
        }
    }

    fn finalized_height(&self) -> Result<Option<u64>> {
        let height = self.height.load(Ordering::Acquire);
        // Approximate: finalized ≈ latest - 64 (2 epochs)
        Ok(if height > 64 { Some(height - 64) } else { None })
    }
}

impl StateProvider for RethChainProvider {
    fn account_state(&self, address: Address, at_block: BlockId) -> Result<Option<AccountState>> {
        let tx = self
            .db
            .tx()
            .map_err(|e| Error::Database(format!("tx error: {e}")))?;

        // Validate the block exists
        let _block_number = match at_block {
            BlockId::Number(n) => {
                if tx
                    .get::<tables::CanonicalHeaders>(n)
                    .map_err(|e| Error::Database(format!("read error: {e}")))?
                    .is_none()
                {
                    return Ok(None);
                }
                n
            }
            BlockId::Hash(hash) => {
                let Some(n) = tx
                    .get::<tables::HeaderNumbers>(hash)
                    .map_err(|e| Error::Database(format!("read error: {e}")))?
                else {
                    return Ok(None);
                };
                n
            }
        };

        // Read current account state from PlainAccountState.
        // Note: This reads the *latest* state, not historical state at `at_block`.
        // For historical state, we'd need to walk AccountsHistory + ChangeSet tables.
        // This is sufficient for the current use case (proving against recent state).
        let account = tx
            .get::<tables::PlainAccountState>(address)
            .map_err(|e| Error::Database(format!("read PlainAccountState: {e}")))?;

        Ok(account.map(|a| AccountState::new(a.balance, a.nonce)))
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
            BlockId::Hash(hash) => Ok(tx
                .get::<tables::HeaderNumbers>(hash)
                .map_err(|e| Error::Database(format!("read error: {e}")))?
                .is_some()),
        }
    }
}

/// Broadcast-based receiver for new block events from reth.
pub struct RethBlockReceiver(broadcast::Receiver<NewBlockEvent>);

impl BlockEventReceiver for RethBlockReceiver {
    async fn recv(&mut self) -> Option<NewBlockEvent> {
        self.0.recv().await.ok()
    }
}

/// Broadcast-based receiver for reorg events from reth.
pub struct RethReorgReceiver(broadcast::Receiver<ReorgEvent>);

impl ReorgEventReceiver for RethReorgReceiver {
    async fn recv(&mut self) -> Option<ReorgEvent> {
        self.0.recv().await.ok()
    }
}

impl ChainNotifier for RethChainProvider {
    type BlockReceiver = RethBlockReceiver;
    type ReorgReceiver = RethReorgReceiver;

    fn subscribe_new_blocks(&self) -> Self::BlockReceiver {
        RethBlockReceiver(self.block_tx.subscribe())
    }

    fn subscribe_reorgs(&self) -> Self::ReorgReceiver {
        RethReorgReceiver(self.reorg_tx.subscribe())
    }
}
