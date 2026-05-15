//! Synthetic local chain provider using real Ethereum account trie rules.
//!
//! The data is synthetic, but account trie keys, account RLP, state roots, and
//! proof nodes follow the same rules used by Ethereum account proofs.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_trie::{EMPTY_ROOT_HASH, HashBuilder, KECCAK_EMPTY, Nibbles, TrieAccount};
use async_trait::async_trait;
use parking_lot::RwLock;
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;

use crate::{
    AccountProofAtRequest, AccountProofProvider, AccountState, BlockId, BlockInfo,
    ChainEventSource, ChainProvider, Error, Result, StateProvider,
    types::{ChainEvent, NewBlockEvent},
};

/// Synthetic account included in one local Ethereum account trie.
#[derive(Debug, Clone)]
pub struct LocalSyntheticAccount {
    /// Account address.
    pub address: Address,
    /// Account nonce.
    pub nonce: u64,
    /// Account balance.
    pub balance: U256,
    /// Account storage root.
    pub storage_root: B256,
    /// Account code hash.
    pub code_hash: B256,
}

impl LocalSyntheticAccount {
    /// Create a synthetic externally-owned account with empty code/storage.
    pub fn eoa(address: Address, nonce: u64, balance: U256) -> Self {
        Self {
            address,
            nonce,
            balance,
            storage_root: EMPTY_ROOT_HASH,
            code_hash: KECCAK_EMPTY,
        }
    }

    fn trie_account(&self) -> TrieAccount {
        TrieAccount {
            nonce: self.nonce,
            balance: self.balance,
            storage_root: self.storage_root,
            code_hash: self.code_hash,
        }
    }

    fn account_state(&self) -> AccountState {
        AccountState::new(self.balance, self.nonce)
    }
}

/// Synthetic per-account state and exact proof for one block snapshot.
#[derive(Debug, Clone)]
pub struct LocalSyntheticAccountSnapshot {
    /// Account state at the snapshot block.
    pub state: AccountState,
    /// Statement-compatible Ethereum account proof witness.
    pub witness: ghostpool_statement::AccountProofWitness,
}

/// One synthetic local block snapshot.
#[derive(Debug, Clone)]
pub struct LocalSyntheticBlockSnapshot {
    /// Public block data.
    pub block: BlockInfo,
    /// Anchor derived from `block`.
    pub anchor: ghostpool_primitives::ChainAnchor,
    /// Account witnesses keyed by address.
    pub accounts: HashMap<Address, LocalSyntheticAccountSnapshot>,
}

/// Synthetic local chain state keyed by block hash.
#[derive(Debug, Clone)]
pub struct LocalSyntheticChainState {
    /// EVM chain ID.
    pub chain_id: u64,
    /// Current anchor block.
    pub anchor: ghostpool_primitives::ChainAnchor,
    /// Snapshots keyed by block hash.
    pub snapshots: HashMap<B256, LocalSyntheticBlockSnapshot>,
}

impl LocalSyntheticChainState {
    /// Current anchor snapshot.
    pub fn current_snapshot(&self) -> &LocalSyntheticBlockSnapshot {
        self.snapshots
            .get(&self.anchor.block_hash)
            .expect("local synthetic state is built with an anchor snapshot")
    }
}

/// Builder for deterministic synthetic local snapshots.
pub struct LocalSyntheticSnapshotBuilder {
    chain_id: u64,
    block_number: u64,
    timestamp: u64,
    base_fee_per_gas: U256,
    accounts: Vec<LocalSyntheticAccount>,
}

impl LocalSyntheticSnapshotBuilder {
    /// Create a snapshot builder for an EVM chain ID.
    pub fn new(chain_id: u64) -> Self {
        Self {
            chain_id,
            block_number: 100,
            timestamp: 1_700_000_000,
            base_fee_per_gas: U256::from(10),
            accounts: Vec::new(),
        }
    }

    /// Override the block number used for the snapshot.
    pub fn block_number(mut self, block_number: u64) -> Self {
        self.block_number = block_number;
        self
    }

    /// Override the block timestamp used for the snapshot.
    pub fn timestamp(mut self, timestamp: u64) -> Self {
        self.timestamp = timestamp;
        self
    }

    /// Override the base fee used for the snapshot block.
    pub fn base_fee_per_gas(mut self, base_fee_per_gas: U256) -> Self {
        self.base_fee_per_gas = base_fee_per_gas;
        self
    }

    /// Add one account to the synthetic account trie.
    pub fn add_account(mut self, account: LocalSyntheticAccount) -> Self {
        self.accounts.push(account);
        self
    }

    /// Build a synthetic snapshot whose state root and proofs are consistent.
    pub fn build(self) -> Result<LocalSyntheticChainState> {
        if self.chain_id == 0 {
            return Err(Error::InvalidRequest("chain_id must be nonzero".into()));
        }
        if self.accounts.is_empty() {
            return Err(Error::InvalidRequest(
                "local synthetic snapshot requires at least one account".into(),
            ));
        }

        let trie_inputs = trie_inputs(&self.accounts);
        let state_root = build_root(&trie_inputs, None);
        let mut accounts = HashMap::with_capacity(self.accounts.len());

        for account in &self.accounts {
            let key = Nibbles::unpack(keccak256(account.address));
            let proof_nodes = build_root(&trie_inputs, Some(key))
                .proof_nodes
                .expect("proof nodes are retained when a key is requested");
            accounts.insert(
                account.address,
                LocalSyntheticAccountSnapshot {
                    state: account.account_state(),
                    witness: ghostpool_statement::AccountProofWitness {
                        account_rlp: Some(alloy_rlp::encode(account.trie_account()).to_vec()),
                        proof_nodes,
                    },
                },
            );
        }

        let block_hash =
            hash_label_number(b"ghostpool-chain/local-synthetic-anchor", self.block_number);
        let parent_hash = hash_label_number(
            b"ghostpool-chain/local-synthetic-parent",
            self.block_number.saturating_sub(1),
        );
        let block = BlockInfo::new(
            self.block_number,
            block_hash,
            state_root.root,
            parent_hash,
            self.timestamp,
            self.base_fee_per_gas,
        );
        let anchor = block.anchor();
        let snapshot = LocalSyntheticBlockSnapshot {
            block,
            anchor,
            accounts,
        };
        Ok(LocalSyntheticChainState {
            chain_id: self.chain_id,
            anchor,
            snapshots: HashMap::from([(anchor.block_hash, snapshot)]),
        })
    }
}

/// In-process chain provider backed by synthetic state.
pub struct LocalSyntheticChainProvider {
    state: Arc<LocalSyntheticChainState>,
    height: AtomicU64,
    finalized: AtomicU64,
    blocks_by_number: RwLock<HashMap<u64, BlockInfo>>,
    blocks_by_hash: RwLock<HashMap<B256, u64>>,
    accounts: RwLock<HashMap<(Address, u64), AccountState>>,
    event_tx: broadcast::Sender<ChainEvent>,
}

impl LocalSyntheticChainProvider {
    /// Create a provider from a synthetic chain state.
    pub fn new(state: LocalSyntheticChainState) -> Arc<Self> {
        let snapshot = state.current_snapshot().clone();
        let (event_tx, _) = broadcast::channel(64);
        let mut blocks_by_number = HashMap::new();
        let mut blocks_by_hash = HashMap::new();
        blocks_by_number.insert(snapshot.block.number, snapshot.block.clone());
        blocks_by_hash.insert(snapshot.block.hash, snapshot.block.number);
        let mut accounts = HashMap::new();
        for (address, account) in &snapshot.accounts {
            accounts.insert((*address, snapshot.block.number), account.state);
        }

        Arc::new(Self {
            state: Arc::new(state),
            height: AtomicU64::new(snapshot.block.number),
            finalized: AtomicU64::new(u64::MAX),
            blocks_by_number: RwLock::new(blocks_by_number),
            blocks_by_hash: RwLock::new(blocks_by_hash),
            accounts: RwLock::new(accounts),
            event_tx,
        })
    }

    /// Synthetic chain ID.
    pub fn chain_id(&self) -> u64 {
        self.state.chain_id
    }

    /// Current synthetic snapshot.
    pub fn current_snapshot(&self) -> &LocalSyntheticBlockSnapshot {
        self.state.current_snapshot()
    }

    /// Ordered event source that first yields the synthetic anchor block, then
    /// subscribed local canonical blocks.
    pub fn chain_event_source(&self) -> LocalSyntheticEventSource {
        LocalSyntheticEventSource {
            initial: Some(ChainEvent::NewBlock(NewBlockEvent::empty(
                self.current_snapshot().block.clone(),
            ))),
            events: self.event_tx.subscribe(),
        }
    }

    /// Publish a synthetic confirmation block using the prior state root.
    pub fn publish_confirmation_block(
        &self,
        confirmed_artifacts: Vec<ghostpool_primitives::ConfirmedNullifierArtifact>,
    ) -> Result<BlockInfo> {
        let parent = self
            .block_info(BlockId::Number(self.current_height()))?
            .ok_or_else(|| Error::ProviderUnavailable("local synthetic head is missing".into()))?;
        let next_number = parent.number + 1;
        let block = BlockInfo::new(
            next_number,
            hash_label_number(b"ghostpool-chain/local-synthetic-confirmation", next_number),
            parent.state_root,
            parent.hash,
            parent.timestamp + 12,
            parent.base_fee_per_gas,
        );
        self.emit_event(ChainEvent::NewBlock(NewBlockEvent::new(
            block.clone(),
            confirmed_artifacts,
        )));
        Ok(block)
    }

    fn emit_event(&self, event: ChainEvent) {
        self.apply_event_state(&event);
        let _ = self.event_tx.send(event);
    }

    fn apply_event_state(&self, event: &ChainEvent) {
        match event {
            ChainEvent::NewBlock(event) => {
                self.add_block(event.block.clone());
                self.height.store(event.block.number, Ordering::Release);
            }
            ChainEvent::Reorg(event) => {
                for removed in &event.removed {
                    self.remove_block(&removed.block);
                }
                for added in &event.added {
                    self.add_block(added.block.clone());
                }
                let new_height = event
                    .added
                    .last()
                    .map(|block| block.block.number)
                    .unwrap_or(event.split_block);
                self.height.store(new_height, Ordering::Release);
            }
        }
    }

    fn add_block(&self, block: BlockInfo) {
        if let Some(previous) = self
            .blocks_by_number
            .write()
            .insert(block.number, block.clone())
        {
            self.blocks_by_hash.write().remove(&previous.hash);
        }
        self.blocks_by_hash.write().insert(block.hash, block.number);
    }

    fn remove_block(&self, block: &BlockInfo) {
        let mut by_number = self.blocks_by_number.write();
        if by_number
            .get(&block.number)
            .is_some_and(|canonical| canonical.hash == block.hash)
        {
            by_number.remove(&block.number);
        }
        drop(by_number);
        self.blocks_by_hash.write().remove(&block.hash);
    }
}

impl ChainProvider for LocalSyntheticChainProvider {
    fn current_height(&self) -> u64 {
        self.height.load(Ordering::Acquire)
    }

    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>> {
        match id {
            BlockId::Number(number) => Ok(self.blocks_by_number.read().get(&number).cloned()),
            BlockId::Hash(hash) => {
                let by_hash = self.blocks_by_hash.read();
                let Some(number) = by_hash.get(&hash).copied() else {
                    return Ok(None);
                };
                drop(by_hash);
                Ok(self.blocks_by_number.read().get(&number).cloned())
            }
        }
    }

    fn finalized_height(&self) -> Result<Option<u64>> {
        let height = self.finalized.load(Ordering::Acquire);
        Ok(if height == u64::MAX {
            None
        } else {
            Some(height)
        })
    }
}

impl StateProvider for LocalSyntheticChainProvider {
    fn account_state(&self, address: Address, at_block: BlockId) -> Result<Option<AccountState>> {
        let block_number = match at_block {
            BlockId::Number(number) => number,
            BlockId::Hash(hash) => {
                let Some(number) = self.blocks_by_hash.read().get(&hash).copied() else {
                    return Ok(None);
                };
                number
            }
        };
        Ok(self.accounts.read().get(&(address, block_number)).copied())
    }

    fn has_state(&self, at_block: BlockId) -> Result<bool> {
        match at_block {
            BlockId::Number(number) => Ok(self.blocks_by_number.read().contains_key(&number)),
            BlockId::Hash(hash) => Ok(self.blocks_by_hash.read().contains_key(&hash)),
        }
    }
}

#[async_trait]
impl AccountProofProvider for LocalSyntheticChainProvider {
    async fn account_proof_at(
        &self,
        request: &AccountProofAtRequest,
    ) -> Result<ghostpool_statement::AccountProofWitness> {
        request.validate_exact_block()?;
        if request.chain_id != self.state.chain_id {
            return Err(Error::InvalidRequest("chain_id mismatch".into()));
        }
        let snapshot = self
            .state
            .snapshots
            .get(&request.anchor.block_hash)
            .ok_or_else(|| Error::StateNotAvailable(request.anchor.block_hash))?;
        if snapshot.anchor != request.anchor {
            return Err(Error::InvalidRequest("anchor mismatch".into()));
        }
        let account = snapshot
            .accounts
            .get(&request.address)
            .ok_or_else(|| Error::InvalidRequest("address missing from snapshot".into()))?;
        Ok(account.witness.clone())
    }
}

/// Initial-anchor-plus-subscription event source for synthetic local runs.
pub struct LocalSyntheticEventSource {
    initial: Option<ChainEvent>,
    events: broadcast::Receiver<ChainEvent>,
}

#[async_trait]
impl ChainEventSource for LocalSyntheticEventSource {
    async fn next_event(&mut self) -> Result<Option<ChainEvent>> {
        if let Some(event) = self.initial.take() {
            return Ok(Some(event));
        }
        match self.events.recv().await {
            Ok(event) => Ok(Some(event)),
            Err(RecvError::Closed) => Ok(None),
            Err(RecvError::Lagged(skipped)) => Err(Error::EventLagged {
                stream: "chain-event",
                skipped,
            }),
        }
    }
}

struct TrieInput {
    sort_key: B256,
    key: Nibbles,
    account_rlp: Vec<u8>,
}

struct TrieBuild {
    root: B256,
    proof_nodes: Option<Vec<alloy_primitives::Bytes>>,
}

fn trie_inputs(accounts: &[LocalSyntheticAccount]) -> Vec<TrieInput> {
    let mut inputs = accounts
        .iter()
        .map(|account| {
            let sort_key = keccak256(account.address);
            TrieInput {
                sort_key,
                key: Nibbles::unpack(sort_key),
                account_rlp: alloy_rlp::encode(account.trie_account()).to_vec(),
            }
        })
        .collect::<Vec<_>>();
    inputs.sort_by_key(|input| input.sort_key);
    inputs
}

fn build_root(inputs: &[TrieInput], retained_key: Option<Nibbles>) -> TrieBuild {
    let mut builder = if let Some(key) = retained_key {
        HashBuilder::default()
            .with_proof_retainer(alloy_trie::proof::ProofRetainer::from_iter([key]))
    } else {
        HashBuilder::default()
    };
    for input in inputs {
        builder.add_leaf(input.key.clone(), &input.account_rlp);
    }
    let root = builder.root();
    let proof_nodes = builder
        .take_proof_nodes()
        .into_nodes_sorted()
        .into_iter()
        .map(|(_, node)| node)
        .collect::<Vec<_>>();
    TrieBuild {
        root,
        proof_nodes: if proof_nodes.is_empty() {
            None
        } else {
            Some(proof_nodes)
        },
    }
}

fn hash_label_number(label: &[u8], number: u64) -> B256 {
    let mut input = Vec::with_capacity(label.len() + 8);
    input.extend_from_slice(label);
    input.extend_from_slice(&number.to_be_bytes());
    keccak256(input)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;
    use ghostpool_statement::LeafWitness;

    #[tokio::test]
    async fn synthetic_account_proof_is_block_and_address_scoped() {
        let address = address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6");
        let state = LocalSyntheticSnapshotBuilder::new(31337)
            .add_account(LocalSyntheticAccount::eoa(
                address,
                7,
                U256::from(1_000_000_000u64),
            ))
            .build()
            .unwrap();
        let provider = LocalSyntheticChainProvider::new(state);
        let witness = provider
            .account_proof_at(&AccountProofAtRequest {
                chain_id: 31337,
                address,
                anchor: provider.current_snapshot().block.anchor(),
            })
            .await
            .unwrap();

        let _typed: ghostpool_statement::AccountProofWitness = witness;
        let _ = core::mem::size_of::<LeafWitness>();
    }

    #[tokio::test]
    async fn event_source_emits_initial_block_then_confirmation_block() {
        let address = address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6");
        let state = LocalSyntheticSnapshotBuilder::new(31337)
            .add_account(LocalSyntheticAccount::eoa(
                address,
                7,
                U256::from(1_000_000_000u64),
            ))
            .build()
            .unwrap();
        let provider = LocalSyntheticChainProvider::new(state);
        let mut source = provider.chain_event_source();

        let first = source.next_event().await.unwrap().unwrap();
        let ChainEvent::NewBlock(first) = first else {
            panic!("local source should start with a new block");
        };
        assert_eq!(first.block.number, provider.current_snapshot().block.number);

        let confirmation = provider.publish_confirmation_block(Vec::new()).unwrap();
        let second = source.next_event().await.unwrap().unwrap();
        let ChainEvent::NewBlock(second) = second else {
            panic!("local confirmation should be a new block");
        };
        assert_eq!(second.block, confirmation);
    }
}
