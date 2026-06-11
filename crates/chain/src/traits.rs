//! Chain and state provider traits.
//!
//! These traits define the interface for reading chain data and account state.
//! GhostPool uses these to:
//! - Track current block height for freshness checks
//! - Validate anchor blocks referenced by proofs
//! - Support client/prover-side account witness construction
//! - Handle chain reorganizations
//!
//! # Implementations
//!
//! - `MockChainProvider` (test-utils feature): In-memory mock for testing
//! - `ethereum::LocalSyntheticChainProvider` (local-synthetic feature): synthetic state
//!   with Ethereum account trie rules
//! - `ethereum::JsonRpcChainProvider` (json-rpc feature): exact-block RPC anchors and
//!   account proofs
//! - `ethereum::RethChainProvider` (reth feature): Reads from reth's MDBX database

use alloy_primitives::{Address, B256};
use async_trait::async_trait;
use ghostpool_primitives::ChainAnchor;
use ghostpool_statement::AccountProofWitness;

use crate::error::Result;
use crate::types::{AccountState, BlockId, BlockInfo, ChainEvent};

/// Request for an exact-block Ethereum account proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountProofAtRequest {
    /// Expected EVM chain ID.
    pub chain_id: u64,
    /// Account address to prove.
    pub address: Address,
    /// Exact block anchor. Providers must use `anchor.block_hash`.
    pub anchor: ChainAnchor,
}

impl AccountProofAtRequest {
    /// Validate exact-block account proof requirements.
    pub fn validate_exact_block(&self) -> Result<()> {
        if self.chain_id == 0 {
            return Err(crate::Error::InvalidRequest(
                "chain_id must be nonzero".into(),
            ));
        }
        if self.anchor.block_hash == B256::ZERO {
            return Err(crate::Error::InvalidRequest(
                "anchor block_hash must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

/// Request for the RLP-encoded canonical header of an exact anchor block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorHeaderAtRequest {
    /// Expected EVM chain ID.
    pub chain_id: u64,
    /// Exact block anchor. Providers must resolve `anchor.block_hash`.
    pub anchor: ChainAnchor,
}

impl AnchorHeaderAtRequest {
    /// Validate exact-block header requirements.
    pub fn validate_exact_block(&self) -> Result<()> {
        if self.chain_id == 0 {
            return Err(crate::Error::InvalidRequest(
                "chain_id must be nonzero".into(),
            ));
        }
        if self.anchor.block_hash == B256::ZERO {
            return Err(crate::Error::InvalidRequest(
                "anchor block_hash must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

/// Provider for exact-block Ethereum account proofs.
///
/// This is chain-owned because the proof must come from the same state trie as
/// the selected block anchor. Client code may wrap this trait to satisfy its
/// private witness provider boundary.
#[async_trait]
pub trait AccountProofProvider: Send + Sync + 'static {
    /// Fetch or generate an account proof for the exact anchor block.
    async fn account_proof_at(
        &self,
        request: &AccountProofAtRequest,
    ) -> Result<AccountProofWitness>;

    /// Fetch the RLP-encoded canonical header for the exact anchor block.
    ///
    /// The returned bytes must hash (keccak256) to `anchor.block_hash`; the
    /// statement enforces this binding in-proof and clients verify it
    /// fail-fast before proving.
    async fn anchor_header_rlp_at(
        &self,
        request: &AnchorHeaderAtRequest,
    ) -> Result<alloy_primitives::Bytes>;
}

/// Object-safe ordered source of canonical chain events.
#[async_trait]
pub trait ChainEventSource: Send {
    /// Return the next canonical event, or `None` when a finite replay stream is exhausted.
    async fn next_event(&mut self) -> Result<Option<ChainEvent>>;
}

/// Read-only provider for chain/block data.
///
/// Provides access to block headers and canonical chain information.
/// Used by the pool for:
/// - Freshness checks (is anchor block within window W?)
/// - Block height tracking for lifecycle expiry and handoff revalidation
pub trait ChainProvider: Send + Sync + 'static {
    /// Get the current canonical chain height.
    fn current_height(&self) -> u64;

    /// Get block info by identifier (hash or number).
    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>>;

    /// Get block hash by number.
    ///
    /// Returns `None` if block number is not in the canonical chain.
    fn block_hash(&self, number: u64) -> Result<Option<B256>> {
        self.block_info(BlockId::Number(number))
            .map(|opt| opt.map(|info| info.hash))
    }

    /// Get block number by hash.
    ///
    /// Returns `None` if block hash is not in the canonical chain.
    fn block_number(&self, hash: B256) -> Result<Option<u64>> {
        self.block_info(BlockId::Hash(hash))
            .map(|opt| opt.map(|info| info.number))
    }

    /// Check if a block is in the canonical chain and within the freshness window.
    ///
    /// Returns `true` if:
    /// - The block hash exists in the canonical chain
    /// - The block number is within `[current_height - window, current_height]`
    fn is_canonical_within_window(&self, hash: B256, window: u64) -> Result<bool> {
        let Some(info) = self.block_info(BlockId::Hash(hash))? else {
            return Ok(false);
        };

        let current = self.current_height();
        let min_height = current.saturating_sub(window);

        Ok(info.number >= min_height && info.number <= current)
    }

    /// Get the finalized block number.
    ///
    /// Returns the highest block number that is considered finalized
    /// (i.e., will not be reorged). Implementation-dependent.
    fn finalized_height(&self) -> Result<Option<u64>>;
}

/// Validator-facing public chain anchor provider.
///
/// This trait deliberately exposes only public block/header data required by
/// admission. Address-dependent account witnesses belong on the client/prover
/// side, not in mempool admission.
pub trait ChainAnchorProvider: Send + Sync + 'static {
    /// Get the current canonical chain height.
    fn current_height(&self) -> u64;

    /// Get public block info by identifier.
    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>>;

    /// Get block hash by number.
    fn block_hash(&self, number: u64) -> Result<Option<B256>> {
        self.block_info(BlockId::Number(number))
            .map(|opt| opt.map(|info| info.hash))
    }

    /// Check if a block is in the canonical chain and within the freshness window.
    fn is_canonical_within_window(&self, hash: B256, window: u64) -> Result<bool> {
        let Some(info) = self.block_info(BlockId::Hash(hash))? else {
            return Ok(false);
        };

        let current = self.current_height();
        let min_height = current.saturating_sub(window);

        Ok(info.number >= min_height && info.number <= current)
    }

    /// Get the finalized block number.
    fn finalized_height(&self) -> Result<Option<u64>>;
}

impl<T: ChainProvider> ChainAnchorProvider for T {
    fn current_height(&self) -> u64 {
        ChainProvider::current_height(self)
    }

    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>> {
        ChainProvider::block_info(self, id)
    }

    fn block_hash(&self, number: u64) -> Result<Option<B256>> {
        ChainProvider::block_hash(self, number)
    }

    fn is_canonical_within_window(&self, hash: B256, window: u64) -> Result<bool> {
        ChainProvider::is_canonical_within_window(self, hash, window)
    }

    fn finalized_height(&self) -> Result<Option<u64>> {
        ChainProvider::finalized_height(self)
    }
}

/// Read-only provider for account state.
///
/// Provides access to account balances and nonces at specific blocks. This is
/// not part of validator-side mempool admission; address-dependent witness
/// fetching belongs in client/prover-side code.
pub trait StateProvider: Send + Sync + 'static {
    /// Get account state at a specific block.
    ///
    /// Returns `None` if:
    /// - The account doesn't exist at that block
    /// - The block is not found
    ///
    /// Returns `Err` if:
    /// - State is not available for that block (pruned)
    /// - Database error
    fn account_state(&self, address: Address, at_block: BlockId) -> Result<Option<AccountState>>;

    /// Check if state is available for a given block.
    ///
    /// State may be unavailable if:
    /// - Block is too old and has been pruned
    /// - Block is not in the canonical chain
    fn has_state(&self, at_block: BlockId) -> Result<bool>;
}

/// Extension trait for synchronous chain operations.
///
/// Some operations don't need async and can be more ergonomic as sync methods.
pub trait ChainProviderExt: ChainProvider {
    /// Get the state root for a block.
    fn state_root(&self, id: BlockId) -> Result<Option<B256>> {
        self.block_info(id)
            .map(|opt| opt.map(|info| info.state_root))
    }

    /// Get the base fee for a block.
    fn base_fee_per_gas(&self, id: BlockId) -> Result<Option<alloy_primitives::U256>> {
        self.block_info(id)
            .map(|opt| opt.map(|info| info.base_fee_per_gas))
    }

    /// Check if a block exists in the canonical chain.
    fn is_canonical(&self, hash: B256) -> Result<bool> {
        self.block_info(BlockId::Hash(hash))
            .map(|opt| opt.is_some())
    }

    /// Get the block window range `[current - window, current]`.
    fn block_window(&self, window: u64) -> std::ops::RangeInclusive<u64> {
        let current = self.current_height();
        let min = current.saturating_sub(window);
        min..=current
    }
}

// Blanket implementation
impl<T: ChainProvider> ChainProviderExt for T {}
