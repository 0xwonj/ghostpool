//! Types for chain and state data.

use alloy_primitives::{B256, U256};
use ghostpool_primitives::{ChainAnchor, ConfirmedNullifierArtifact, NullifierIndex};

/// Account state at a specific block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountState {
    /// Account balance in wei.
    pub balance: U256,
    /// Account nonce (transaction count).
    pub nonce: u64,
}

impl AccountState {
    /// Create a new account state.
    pub fn new(balance: U256, nonce: u64) -> Self {
        Self { balance, nonce }
    }

    /// Create an empty account state (zero balance, zero nonce).
    pub fn empty() -> Self {
        Self {
            balance: U256::ZERO,
            nonce: 0,
        }
    }
}

/// Minimal block header information needed by the pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockInfo {
    /// Block number (height).
    pub number: u64,
    /// Block hash.
    pub hash: B256,
    /// State root after this block.
    pub state_root: B256,
    /// Parent block hash.
    pub parent_hash: B256,
    /// Block timestamp (seconds since epoch).
    pub timestamp: u64,
    /// EIP-1559 base fee for this block.
    pub base_fee_per_gas: U256,
}

impl BlockInfo {
    /// Create a new block info.
    pub fn new(
        number: u64,
        hash: B256,
        state_root: B256,
        parent_hash: B256,
        timestamp: u64,
        base_fee_per_gas: U256,
    ) -> Self {
        Self {
            number,
            hash,
            state_root,
            parent_hash,
            timestamp,
            base_fee_per_gas,
        }
    }

    /// Derive the compact chain anchor represented by this canonical block.
    pub fn anchor(&self) -> ChainAnchor {
        ChainAnchor::new(
            self.hash,
            self.number,
            self.state_root,
            self.base_fee_per_gas,
        )
    }
}

/// Event emitted when a new block is added to the canonical chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewBlockEvent {
    /// The new block info.
    pub block: BlockInfo,
    /// Confirmed nullifier artifacts in deterministic block/event order.
    pub confirmed_nullifier_artifacts: Vec<ConfirmedNullifierArtifact>,
}

impl NewBlockEvent {
    /// Create a new block event.
    pub fn new(
        block: BlockInfo,
        confirmed_nullifier_artifacts: Vec<ConfirmedNullifierArtifact>,
    ) -> Self {
        Self {
            block,
            confirmed_nullifier_artifacts,
        }
    }

    /// Create a block event without confirmed nullifier artifacts.
    pub fn empty(block: BlockInfo) -> Self {
        Self {
            block,
            confirmed_nullifier_artifacts: Vec::new(),
        }
    }

    /// Iterate over confirmed nullifiers carried by this block event.
    pub fn confirmed_nullifiers(&self) -> impl Iterator<Item = NullifierIndex> + '_ {
        self.confirmed_nullifier_artifacts
            .iter()
            .map(|artifact| artifact.nullifier_index)
    }
}

/// Event emitted when a chain reorganization occurs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReorgEvent {
    /// The common ancestor block number.
    pub split_block: u64,
    /// Blocks that were removed (old chain), with the nullifiers previously
    /// confirmed by each block when available.
    pub removed: Vec<NewBlockEvent>,
    /// Blocks that were added (new chain), with newly confirmed nullifiers.
    pub added: Vec<NewBlockEvent>,
}

/// Ordered canonical chain event emitted by a backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainEvent {
    /// A new block became canonical.
    NewBlock(NewBlockEvent),
    /// The canonical chain reorganized.
    Reorg(ReorgEvent),
}

/// Policy for choosing an anchor from an observed canonical chain view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorPolicy {
    /// Number of blocks to step back from the current canonical head.
    pub confirmations: u64,
}

impl Default for AnchorPolicy {
    fn default() -> Self {
        Self { confirmations: 0 }
    }
}

/// Block identifier - by hash or number.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockId {
    /// Block hash.
    Hash(B256),
    /// Block number.
    Number(u64),
}

impl From<B256> for BlockId {
    fn from(hash: B256) -> Self {
        Self::Hash(hash)
    }
}

impl From<u64> for BlockId {
    fn from(number: u64) -> Self {
        Self::Number(number)
    }
}
