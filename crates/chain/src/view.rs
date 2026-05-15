//! In-memory canonical chain view derived only from observed events.

use std::collections::HashMap;
use std::sync::RwLock;

use alloy_primitives::B256;
use ghostpool_primitives::ChainAnchor;

use crate::error::{Error, Result};
use crate::traits::ChainAnchorProvider;
use crate::types::{AnchorPolicy, BlockId, BlockInfo, ChainEvent, NewBlockEvent, ReorgEvent};

/// Shared canonical chain view maintained by applying ordered [`ChainEvent`]s.
#[derive(Debug, Default)]
pub struct ChainView {
    inner: RwLock<ChainViewInner>,
}

#[derive(Debug, Default)]
struct ChainViewInner {
    current_height: Option<u64>,
    finalized_height: Option<u64>,
    blocks_by_number: HashMap<u64, BlockInfo>,
    blocks_by_hash: HashMap<B256, u64>,
}

impl ChainView {
    /// Create an empty canonical view.
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one observed canonical event to the view.
    pub fn apply_event(&self, event: &ChainEvent) -> Result<()> {
        let mut inner = self.write_inner()?;
        match event {
            ChainEvent::NewBlock(event) => inner.record_new_block_event(event),
            ChainEvent::Reorg(event) => inner.record_reorg_event(event),
        }
        Ok(())
    }

    /// Select an anchor from the current canonical view using confirmation depth.
    pub fn select_anchor(&self, policy: AnchorPolicy) -> Result<ChainAnchor> {
        let inner = self.read_inner()?;
        let head = inner
            .current_height
            .ok_or_else(|| Error::ProviderUnavailable("chain view has no observed head".into()))?;
        let anchor_height = head
            .checked_sub(policy.confirmations)
            .ok_or_else(|| Error::BlockNumberNotFound(0))?;
        inner
            .blocks_by_number
            .get(&anchor_height)
            .map(BlockInfo::anchor)
            .ok_or(Error::BlockNumberNotFound(anchor_height))
    }

    /// Return the current canonical head, if any.
    pub fn head(&self) -> Result<Option<BlockInfo>> {
        let inner = self.read_inner()?;
        Ok(inner
            .current_height
            .and_then(|height| inner.blocks_by_number.get(&height).cloned()))
    }

    fn read_inner(&self) -> Result<std::sync::RwLockReadGuard<'_, ChainViewInner>> {
        self.inner
            .read()
            .map_err(|_| Error::ProviderUnavailable("chain view read lock poisoned".into()))
    }

    fn write_inner(&self) -> Result<std::sync::RwLockWriteGuard<'_, ChainViewInner>> {
        self.inner
            .write()
            .map_err(|_| Error::ProviderUnavailable("chain view write lock poisoned".into()))
    }
}

impl ChainViewInner {
    fn record_new_block_event(&mut self, event: &NewBlockEvent) {
        self.insert_block(event.block.clone());
    }

    fn record_reorg_event(&mut self, event: &ReorgEvent) {
        for removed in &event.removed {
            self.remove_block_if_matches(&removed.block);
        }

        for added in &event.added {
            self.insert_block(added.block.clone());
        }

        self.current_height = event
            .added
            .last()
            .map(|event| event.block.number)
            .or_else(|| self.highest_observed_height_at_or_below(event.split_block))
            .or_else(|| self.highest_observed_height());
    }

    fn insert_block(&mut self, block: BlockInfo) {
        if let Some(previous) = self.blocks_by_number.insert(block.number, block.clone()) {
            self.blocks_by_hash.remove(&previous.hash);
        }
        self.blocks_by_hash.insert(block.hash, block.number);
        self.current_height = Some(self.current_height.unwrap_or(0).max(block.number));
    }

    fn remove_block_if_matches(&mut self, block: &BlockInfo) {
        if self
            .blocks_by_number
            .get(&block.number)
            .is_some_and(|current| current.hash == block.hash)
        {
            self.blocks_by_number.remove(&block.number);
            self.blocks_by_hash.remove(&block.hash);
        }
    }

    fn highest_observed_height_at_or_below(&self, max_height: u64) -> Option<u64> {
        self.blocks_by_number
            .keys()
            .copied()
            .filter(|height| *height <= max_height)
            .max()
    }

    fn highest_observed_height(&self) -> Option<u64> {
        self.blocks_by_number.keys().copied().max()
    }
}

impl ChainAnchorProvider for ChainView {
    fn current_height(&self) -> u64 {
        self.read_inner()
            .ok()
            .and_then(|inner| inner.current_height)
            .unwrap_or(0)
    }

    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>> {
        let inner = self.read_inner()?;
        match id {
            BlockId::Number(number) => Ok(inner.blocks_by_number.get(&number).cloned()),
            BlockId::Hash(hash) => {
                let Some(number) = inner.blocks_by_hash.get(&hash).copied() else {
                    return Ok(None);
                };
                Ok(inner.blocks_by_number.get(&number).cloned())
            }
        }
    }

    fn finalized_height(&self) -> Result<Option<u64>> {
        Ok(self.read_inner()?.finalized_height)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;

    fn block(number: u64, byte: u8, parent_hash: B256) -> BlockInfo {
        BlockInfo::new(
            number,
            B256::repeat_byte(byte),
            B256::repeat_byte(byte.wrapping_add(1)),
            parent_hash,
            1_000 + number,
            U256::from(10 + number),
        )
    }

    #[test]
    fn derives_anchor_from_observed_new_block() {
        let view = ChainView::new();
        let block = block(100, 0x10, B256::ZERO);
        view.apply_event(&ChainEvent::NewBlock(NewBlockEvent::empty(block.clone())))
            .unwrap();

        assert_eq!(
            view.select_anchor(AnchorPolicy::default()).unwrap(),
            block.anchor()
        );
    }

    #[test]
    fn confirmation_offsets_select_older_observed_block() {
        let view = ChainView::new();
        let first = block(100, 0x10, B256::ZERO);
        let second = block(101, 0x11, first.hash);
        view.apply_event(&ChainEvent::NewBlock(NewBlockEvent::empty(first.clone())))
            .unwrap();
        view.apply_event(&ChainEvent::NewBlock(NewBlockEvent::empty(second)))
            .unwrap();

        assert_eq!(
            view.select_anchor(AnchorPolicy { confirmations: 1 })
                .unwrap(),
            first.anchor()
        );
    }

    #[test]
    fn reorg_rolls_back_and_applies_added_chain() {
        let view = ChainView::new();
        let ancestor = block(100, 0x10, B256::ZERO);
        let old = block(101, 0x11, ancestor.hash);
        let new = block(101, 0x21, ancestor.hash);
        view.apply_event(&ChainEvent::NewBlock(NewBlockEvent::empty(
            ancestor.clone(),
        )))
        .unwrap();
        view.apply_event(&ChainEvent::NewBlock(NewBlockEvent::empty(old.clone())))
            .unwrap();

        view.apply_event(&ChainEvent::Reorg(ReorgEvent {
            split_block: ancestor.number,
            removed: vec![NewBlockEvent::empty(old.clone())],
            added: vec![NewBlockEvent::empty(new.clone())],
        }))
        .unwrap();

        assert_eq!(
            view.block_info(BlockId::Hash(old.hash)).unwrap(),
            None,
            "removed block must no longer be canonical"
        );
        assert_eq!(
            view.select_anchor(AnchorPolicy::default()).unwrap(),
            new.anchor()
        );
    }

    #[test]
    fn missing_confirmed_anchor_is_an_error() {
        let view = ChainView::new();
        let block = block(100, 0x10, B256::ZERO);
        view.apply_event(&ChainEvent::NewBlock(NewBlockEvent::empty(block)))
            .unwrap();

        assert!(matches!(
            view.select_anchor(AnchorPolicy { confirmations: 1 }),
            Err(Error::BlockNumberNotFound(99))
        ));
    }
}
