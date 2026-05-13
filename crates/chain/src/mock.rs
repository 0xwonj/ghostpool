//! Mock chain provider for testing.
//!
//! Provides an in-memory implementation of [`ChainProvider`], [`StateProvider`],
//! and [`ChainNotifier`] for unit and integration tests.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use alloy_primitives::{Address, B256};
use parking_lot::RwLock;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use crate::error::Result;
use crate::traits::{
    BlockEventReceiver, ChainNotifier, ChainProvider, ReorgEventReceiver, StateProvider,
};
use crate::types::{AccountState, BlockId, BlockInfo, NewBlockEvent, ReorgEvent};

/// In-memory mock chain provider for testing.
///
/// Thread-safe: all state is behind atomic operations or `RwLock`.
pub struct MockChainProvider {
    height: AtomicU64,
    finalized: AtomicU64,
    blocks_by_number: RwLock<HashMap<u64, BlockInfo>>,
    blocks_by_hash: RwLock<HashMap<B256, u64>>,
    accounts: RwLock<HashMap<(Address, u64), AccountState>>,
    block_tx: broadcast::Sender<NewBlockEvent>,
    reorg_tx: broadcast::Sender<ReorgEvent>,
}

impl MockChainProvider {
    /// Create a new mock provider at the given initial height.
    pub fn new(initial_height: u64) -> Arc<Self> {
        let (block_tx, _) = broadcast::channel(64);
        let (reorg_tx, _) = broadcast::channel(16);

        Arc::new(Self {
            height: AtomicU64::new(initial_height),
            finalized: AtomicU64::new(u64::MAX),
            blocks_by_number: RwLock::new(HashMap::new()),
            blocks_by_hash: RwLock::new(HashMap::new()),
            accounts: RwLock::new(HashMap::new()),
            block_tx,
            reorg_tx,
        })
    }

    /// Add a block to the mock chain.
    pub fn add_block(&self, info: BlockInfo) {
        let number = info.number;
        let hash = info.hash;
        if let Some(previous) = self.blocks_by_number.write().insert(number, info) {
            self.blocks_by_hash.write().remove(&previous.hash);
        }
        self.blocks_by_hash.write().insert(hash, number);
    }

    fn remove_block(&self, info: &BlockInfo) {
        let mut by_number = self.blocks_by_number.write();
        if by_number
            .get(&info.number)
            .is_some_and(|block| block.hash == info.hash)
        {
            by_number.remove(&info.number);
        }
        drop(by_number);
        self.blocks_by_hash.write().remove(&info.hash);
    }

    /// Advance the chain height (does NOT add a block to storage).
    pub fn advance_height(&self, new_height: u64) {
        self.height.store(new_height, Ordering::Release);
    }

    /// Set the finalized height.
    pub fn set_finalized(&self, height: u64) {
        self.finalized.store(height, Ordering::Release);
    }

    /// Set account state at a given block height.
    pub fn set_account(&self, address: Address, at_block: u64, state: AccountState) {
        self.accounts.write().insert((address, at_block), state);
    }

    /// Emit a new block event to all subscribers.
    pub fn emit_block(&self, event: NewBlockEvent) {
        self.add_block(event.block.clone());
        self.height.store(event.block.number, Ordering::Release);
        // Ignore send errors (no active receivers is fine)
        let _ = self.block_tx.send(event);
    }

    /// Emit a reorg event to all subscribers.
    pub fn emit_reorg(&self, event: ReorgEvent) {
        for block in &event.removed {
            self.remove_block(&block.block);
        }
        for block in &event.added {
            self.add_block(block.block.clone());
        }
        let new_height = event
            .added
            .last()
            .map(|block| block.block.number)
            .unwrap_or(event.split_block);
        self.height.store(new_height, Ordering::Release);
        let _ = self.reorg_tx.send(event);
    }
}

impl ChainProvider for MockChainProvider {
    fn current_height(&self) -> u64 {
        self.height.load(Ordering::Acquire)
    }

    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>> {
        match id {
            BlockId::Number(num) => Ok(self.blocks_by_number.read().get(&num).cloned()),
            BlockId::Hash(hash) => {
                let by_hash = self.blocks_by_hash.read();
                let Some(&number) = by_hash.get(&hash) else {
                    return Ok(None);
                };
                // Drop the by_hash guard before acquiring by_number
                drop(by_hash);
                Ok(self.blocks_by_number.read().get(&number).cloned())
            }
        }
    }

    fn finalized_height(&self) -> Result<Option<u64>> {
        let h = self.finalized.load(Ordering::Acquire);
        Ok(if h == u64::MAX { None } else { Some(h) })
    }
}

impl StateProvider for MockChainProvider {
    fn account_state(&self, address: Address, at_block: BlockId) -> Result<Option<AccountState>> {
        let block_num = match at_block {
            BlockId::Number(n) => n,
            BlockId::Hash(hash) => {
                let Some(&n) = self.blocks_by_hash.read().get(&hash) else {
                    return Ok(None);
                };
                n
            }
        };
        Ok(self.accounts.read().get(&(address, block_num)).copied())
    }

    fn has_state(&self, at_block: BlockId) -> Result<bool> {
        match at_block {
            BlockId::Number(n) => Ok(self.blocks_by_number.read().contains_key(&n)),
            BlockId::Hash(hash) => Ok(self.blocks_by_hash.read().contains_key(&hash)),
        }
    }
}

/// Broadcast-based receiver for new block events.
pub struct MockBlockReceiver(broadcast::Receiver<NewBlockEvent>);

impl BlockEventReceiver for MockBlockReceiver {
    async fn recv(&mut self) -> Result<Option<NewBlockEvent>> {
        match self.0.recv().await {
            Ok(event) => Ok(Some(event)),
            Err(RecvError::Closed) => Ok(None),
            Err(RecvError::Lagged(skipped)) => Err(crate::Error::EventLagged {
                stream: "new-block",
                skipped,
            }),
        }
    }
}

/// Broadcast-based receiver for reorg events.
pub struct MockReorgReceiver(broadcast::Receiver<ReorgEvent>);

impl ReorgEventReceiver for MockReorgReceiver {
    async fn recv(&mut self) -> Result<Option<ReorgEvent>> {
        match self.0.recv().await {
            Ok(event) => Ok(Some(event)),
            Err(RecvError::Closed) => Ok(None),
            Err(RecvError::Lagged(skipped)) => Err(crate::Error::EventLagged {
                stream: "reorg",
                skipped,
            }),
        }
    }
}

impl ChainNotifier for MockChainProvider {
    type BlockReceiver = MockBlockReceiver;
    type ReorgReceiver = MockReorgReceiver;

    fn subscribe_new_blocks(&self) -> Self::BlockReceiver {
        MockBlockReceiver(self.block_tx.subscribe())
    }

    fn subscribe_reorgs(&self) -> Self::ReorgReceiver {
        MockReorgReceiver(self.reorg_tx.subscribe())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_block(number: u64) -> BlockInfo {
        BlockInfo::new(
            number,
            B256::from(alloy_primitives::U256::from(number)),
            B256::ZERO,
            B256::ZERO,
            1000 + number,
            alloy_primitives::U256::from(10),
        )
    }

    #[test]
    fn initial_height() {
        let chain = MockChainProvider::new(100);
        assert_eq!(chain.current_height(), 100);
    }

    #[test]
    fn add_and_get_block() {
        let chain = MockChainProvider::new(10);
        let block = mock_block(10);
        let hash = block.hash;
        chain.add_block(block.clone());

        // By number
        let found = chain.block_info(BlockId::Number(10)).unwrap().unwrap();
        assert_eq!(found.number, 10);

        // By hash
        let found = chain.block_info(BlockId::Hash(hash)).unwrap().unwrap();
        assert_eq!(found.number, 10);
    }

    #[test]
    fn block_not_found() {
        let chain = MockChainProvider::new(10);
        assert!(chain.block_info(BlockId::Number(999)).unwrap().is_none());
        assert!(
            chain
                .block_info(BlockId::Hash(B256::ZERO))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn advance_height() {
        let chain = MockChainProvider::new(10);
        assert_eq!(chain.current_height(), 10);

        chain.advance_height(20);
        assert_eq!(chain.current_height(), 20);
    }

    #[test]
    fn canonical_within_window() {
        let chain = MockChainProvider::new(100);
        let block = mock_block(90);
        let hash = block.hash;
        chain.add_block(block);

        // Block 90 within window of 64 from height 100: yes
        assert!(chain.is_canonical_within_window(hash, 64).unwrap());

        // Block 90 within window of 5 from height 100: no
        assert!(!chain.is_canonical_within_window(hash, 5).unwrap());

        // Unknown hash: no
        assert!(
            !chain
                .is_canonical_within_window(B256::repeat_byte(0xFF), 64)
                .unwrap()
        );
    }

    #[test]
    fn finalized_height() {
        let chain = MockChainProvider::new(100);
        assert_eq!(chain.finalized_height().unwrap(), None);

        chain.set_finalized(50);
        assert_eq!(chain.finalized_height().unwrap(), Some(50));
    }

    #[test]
    fn account_state() {
        let chain = MockChainProvider::new(10);
        let addr = Address::repeat_byte(0x01);
        let state = AccountState::new(alloy_primitives::U256::from(1000), 5);
        chain.set_account(addr, 10, state);

        let found = chain
            .account_state(addr, BlockId::Number(10))
            .unwrap()
            .unwrap();
        assert_eq!(found.balance, alloy_primitives::U256::from(1000));
        assert_eq!(found.nonce, 5);

        // Different block: not found
        assert!(
            chain
                .account_state(addr, BlockId::Number(11))
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn subscribe_new_blocks() {
        let chain = MockChainProvider::new(10);
        let mut rx = chain.subscribe_new_blocks();

        let block = mock_block(11);
        chain.emit_block(NewBlockEvent {
            block: block.clone(),
            confirmed_nullifier_artifacts: vec![],
        });

        let event = rx.recv().await.unwrap().unwrap();
        assert_eq!(event.block.number, 11);
    }

    #[tokio::test]
    async fn subscribe_reorgs() {
        let chain = MockChainProvider::new(10);
        let mut rx = chain.subscribe_reorgs();

        chain.emit_reorg(ReorgEvent {
            split_block: 8,
            removed: vec![
                NewBlockEvent {
                    block: mock_block(9),
                    confirmed_nullifier_artifacts: vec![],
                },
                NewBlockEvent {
                    block: mock_block(10),
                    confirmed_nullifier_artifacts: vec![],
                },
            ],
            added: vec![NewBlockEvent {
                block: mock_block(9),
                confirmed_nullifier_artifacts: vec![],
            }],
        });

        let event = rx.recv().await.unwrap().unwrap();
        assert_eq!(event.split_block, 8);
        assert_eq!(event.removed.len(), 2);
        assert_eq!(event.added.len(), 1);
    }
}
