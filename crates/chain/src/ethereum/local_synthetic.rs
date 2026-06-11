//! Synthetic local chain provider using real Ethereum account trie rules.
//!
//! The data is synthetic, but account trie keys, account RLP, state roots, and
//! proof nodes follow the same rules used by Ethereum account proofs.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use alloy_primitives::{Address, B256, U256, keccak256};
use alloy_trie::{
    EMPTY_ROOT_HASH, KECCAK_EMPTY, Nibbles, TrieAccount, TrieMask,
    nodes::{BranchNodeRef, ExtensionNodeRef, LeafNodeRef, RlpNode},
    proof::ProofNodes,
};
use async_trait::async_trait;
use ghostpool_primitives::{
    CiphertextCommitment, ConfirmedNullifierArtifact, NullifierIndex, TxCommit,
};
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

/// Synthetic per-account state for one block snapshot.
#[derive(Debug, Clone)]
pub struct LocalSyntheticAccountSnapshot {
    /// Complete synthetic account used to rebuild future trie snapshots.
    pub account: LocalSyntheticAccount,
    /// Account state at the snapshot block.
    pub state: AccountState,
}

/// One synthetic local block snapshot.
#[derive(Debug, Clone)]
pub struct LocalSyntheticBlockSnapshot {
    /// Public block data.
    pub block: BlockInfo,
    /// RLP-encoded canonical header whose keccak hash is `block.hash`.
    pub header_rlp: alloy_primitives::Bytes,
    /// Anchor derived from `block`.
    pub anchor: ghostpool_primitives::ChainAnchor,
    /// Account snapshots keyed by address.
    pub accounts: HashMap<Address, LocalSyntheticAccountSnapshot>,
    /// Shared RLP-encoded account trie nodes keyed by trie path prefix.
    pub proof_nodes: Arc<ProofNodes>,
    /// Included encrypted candidates that backed this local projection.
    pub included_candidates: Vec<LocalSyntheticIncludedCandidate>,
    /// Projection transitions applied to build this snapshot.
    pub projection_journal: Vec<LocalSyntheticAccountTransition>,
    /// Confirmed nullifier artifacts emitted by this block event.
    pub confirmed_artifacts: Vec<ConfirmedNullifierArtifact>,
}

/// Synthetic local chain state keyed by block hash.
#[derive(Debug, Clone)]
pub struct LocalSyntheticChainState {
    /// EVM chain ID.
    pub chain_id: u64,
    /// Current anchor block.
    pub anchor: ghostpool_primitives::ChainAnchor,
    /// Canonical blocks keyed by block number.
    pub blocks_by_number: HashMap<u64, BlockInfo>,
    /// Canonical block numbers keyed by block hash.
    pub blocks_by_hash: HashMap<B256, u64>,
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

    fn current_height(&self) -> u64 {
        self.anchor.block_number
    }

    fn block_info(&self, id: BlockId) -> Option<BlockInfo> {
        match id {
            BlockId::Number(number) => self.blocks_by_number.get(&number).cloned(),
            BlockId::Hash(hash) => {
                let number = self.blocks_by_hash.get(&hash)?;
                let block = self.blocks_by_number.get(number)?;
                (block.hash == hash).then(|| block.clone())
            }
        }
    }
}

/// Public encrypted candidate identity included in a projected synthetic block.
///
/// This is intentionally limited to commitment/nullifier data. It does not carry
/// sender, nonce, value, calldata, signed transaction bytes, decrypted payload
/// bytes, or harness-private projection records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LocalSyntheticIncludedCandidate {
    /// Confirmed nullifier index for the encrypted envelope.
    pub nullifier: NullifierIndex,
    /// Encrypted envelope transaction commitment.
    pub tx_commit: TxCommit,
    /// Ciphertext commitment for the encrypted payload.
    pub ciphertext_commitment: CiphertextCommitment,
}

/// Explicit account-state transition requested by the harness materializer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalSyntheticAccountTransition {
    /// Advance an existing account nonce by a positive delta.
    NonceAdvance {
        /// Included candidate that backs this projection.
        candidate: LocalSyntheticIncludedCandidate,
        /// Account whose nonce is advanced.
        address: Address,
        /// Nonce expected in the parent canonical snapshot.
        expected_nonce: u64,
        /// Positive nonce delta.
        by: u64,
    },
    /// Optional stress-mode maximum debit. This is not exact EVM accounting.
    ConservativeDebit {
        /// Included candidate that backs this projection.
        candidate: LocalSyntheticIncludedCandidate,
        /// Account whose balance is debited.
        address: Address,
        /// Maximum amount to debit from the synthetic balance.
        max_amount: U256,
    },
}

impl LocalSyntheticAccountTransition {
    fn candidate(&self) -> LocalSyntheticIncludedCandidate {
        match self {
            Self::NonceAdvance { candidate, .. } | Self::ConservativeDebit { candidate, .. } => {
                *candidate
            }
        }
    }
}

/// Explicit projection mode for local synthetic account updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalSyntheticProjectionMode {
    /// Default model: included candidates can only advance nonces.
    NonceOnly,
    /// Stress model: conservative maximum balance debits are also permitted.
    ConservativeBalanceDebit,
}

/// Projection input for appending one local synthetic block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSyntheticBlockProjection {
    /// Projection mode for this block.
    pub mode: LocalSyntheticProjectionMode,
    /// Child block timestamp.
    pub timestamp: u64,
    /// Child block base fee.
    pub base_fee_per_gas: U256,
    /// Builder-selected encrypted candidates in block order.
    pub included_candidates: Vec<LocalSyntheticIncludedCandidate>,
    /// Explicit account-state projection transitions.
    pub account_transitions: Vec<LocalSyntheticAccountTransition>,
    /// Confirmed nullifier artifacts emitted by the child block event.
    pub confirmed_artifacts: Vec<ConfirmedNullifierArtifact>,
}

/// Result of a successful projected append.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSyntheticProjectionReceipt {
    /// Appended block.
    pub block: BlockInfo,
    /// Number of account transitions applied.
    pub applied_transition_count: usize,
    /// Confirmed artifact count emitted in the canonical event.
    pub confirmed_artifact_count: usize,
}

/// Builder for deterministic synthetic local snapshots.
pub struct LocalSyntheticSnapshotBuilder {
    chain_id: u64,
    block_number: u64,
    history_depth: u64,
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
            history_depth: 0,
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

    /// Include parent snapshots before the anchor for confirmation-depth tests.
    pub fn history_depth(mut self, history_depth: u64) -> Self {
        self.history_depth = history_depth;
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

        let BuiltAccounts {
            state_root,
            accounts,
            proof_nodes,
        } = build_account_snapshots(&self.accounts);

        let start_block = self.block_number.saturating_sub(self.history_depth);
        let mut blocks_by_number = HashMap::new();
        let mut blocks_by_hash = HashMap::new();
        let mut snapshots = HashMap::new();
        let mut anchor = None;
        let mut parent_hash =
            hash_label_number(b"ghostpool-chain/local-synthetic-parent", start_block);
        for block_number in start_block..=self.block_number {
            let timestamp = self
                .timestamp
                .saturating_sub(self.block_number.saturating_sub(block_number) * 12);
            let (block_hash, header_rlp) = build_synthetic_header(
                block_number,
                parent_hash,
                state_root,
                timestamp,
                self.base_fee_per_gas,
            )?;
            let block = BlockInfo::new(
                block_number,
                block_hash,
                state_root,
                parent_hash,
                timestamp,
                self.base_fee_per_gas,
            );
            parent_hash = block_hash;
            let block_anchor = block.anchor();
            let snapshot = LocalSyntheticBlockSnapshot {
                block: block.clone(),
                header_rlp,
                anchor: block_anchor,
                accounts: accounts.clone(),
                proof_nodes: proof_nodes.clone(),
                included_candidates: Vec::new(),
                projection_journal: Vec::new(),
                confirmed_artifacts: Vec::new(),
            };
            blocks_by_number.insert(block.number, block.clone());
            blocks_by_hash.insert(block.hash, block.number);
            snapshots.insert(block.hash, snapshot);
            anchor = Some(block_anchor);
        }
        let anchor = anchor.ok_or_else(|| {
            Error::InvalidRequest("local synthetic snapshot requires at least one block".into())
        })?;
        Ok(LocalSyntheticChainState {
            chain_id: self.chain_id,
            anchor,
            blocks_by_number,
            blocks_by_hash,
            snapshots,
        })
    }
}

/// In-process chain provider backed by synthetic state.
pub struct LocalSyntheticChainProvider {
    state: RwLock<LocalSyntheticChainState>,
    finalized: AtomicU64,
    event_tx: broadcast::Sender<ChainEvent>,
}

impl LocalSyntheticChainProvider {
    /// Create a provider from a synthetic chain state.
    pub fn new(state: LocalSyntheticChainState) -> Arc<Self> {
        let (event_tx, _) = broadcast::channel(64);

        Arc::new(Self {
            state: RwLock::new(state),
            finalized: AtomicU64::new(u64::MAX),
            event_tx,
        })
    }

    /// Synthetic chain ID.
    pub fn chain_id(&self) -> u64 {
        self.state.read().chain_id
    }

    /// Current synthetic snapshot.
    pub fn current_snapshot(&self) -> LocalSyntheticBlockSnapshot {
        self.state.read().current_snapshot().clone()
    }

    /// Ordered event source that first yields the synthetic anchor block, then
    /// subscribed local canonical blocks.
    pub fn chain_event_source(&self) -> LocalSyntheticEventSource {
        let mut initial = self
            .state
            .read()
            .blocks_by_number
            .values()
            .cloned()
            .collect::<Vec<_>>();
        initial.sort_by_key(|block| block.number);
        LocalSyntheticEventSource {
            initial: initial
                .into_iter()
                .map(|block| ChainEvent::NewBlock(NewBlockEvent::empty(block)))
                .collect(),
            events: self.event_tx.subscribe(),
        }
    }

    /// Append a projected synthetic block with explicit account transitions.
    pub fn append_projected_block(
        &self,
        parent: BlockId,
        projection: LocalSyntheticBlockProjection,
    ) -> Result<LocalSyntheticProjectionReceipt> {
        let (block, applied_transition_count, confirmed_artifact_count, confirmed_artifacts) = {
            let mut state = self.state.write();
            let parent = state.block_info(parent).ok_or_else(|| {
                Error::ProviderUnavailable("local synthetic parent is missing".into())
            })?;
            if parent.number != state.current_height() || parent.anchor() != state.anchor {
                return Err(Error::ProjectionRejected(
                    "projection parent must be the current canonical head".into(),
                ));
            }
            if projection.timestamp <= parent.timestamp {
                return Err(Error::ProjectionRejected(format!(
                    "projection timestamp {} must be greater than parent timestamp {}",
                    projection.timestamp, parent.timestamp
                )));
            }

            validate_projection_identities(&projection)?;
            let mut accounts = {
                let parent_snapshot = state
                    .snapshots
                    .get(&parent.hash)
                    .ok_or(Error::StateNotAvailable(parent.hash))?;
                if parent_snapshot.block != parent || parent_snapshot.anchor != parent.anchor() {
                    return Err(Error::ProjectionRejected(
                        "projection parent snapshot does not match canonical block".into(),
                    ));
                }
                parent_snapshot
                    .accounts
                    .iter()
                    .map(|(address, snapshot)| (*address, snapshot.account.clone()))
                    .collect::<HashMap<_, _>>()
            };
            apply_projection_transitions(&mut accounts, &projection)?;

            let next_number = parent
                .number
                .checked_add(1)
                .ok_or_else(|| Error::ProjectionRejected("block number overflow".into()))?;
            let account_list = accounts.into_values().collect::<Vec<_>>();
            let BuiltAccounts {
                state_root,
                accounts,
                proof_nodes,
            } = build_account_snapshots(&account_list);
            let (block_hash, header_rlp) = build_synthetic_header(
                next_number,
                parent.hash,
                state_root,
                projection.timestamp,
                projection.base_fee_per_gas,
            )?;
            let block = BlockInfo::new(
                next_number,
                block_hash,
                state_root,
                parent.hash,
                projection.timestamp,
                projection.base_fee_per_gas,
            );
            let anchor = block.anchor();
            let applied_transition_count = projection.account_transitions.len();
            let confirmed_artifact_count = projection.confirmed_artifacts.len();
            let confirmed_artifacts = projection.confirmed_artifacts.clone();
            let snapshot = LocalSyntheticBlockSnapshot {
                block: block.clone(),
                header_rlp,
                anchor,
                accounts,
                proof_nodes,
                included_candidates: projection.included_candidates.clone(),
                projection_journal: projection.account_transitions.clone(),
                confirmed_artifacts: confirmed_artifacts.clone(),
            };
            state.anchor = anchor;
            state.blocks_by_number.insert(block.number, block.clone());
            state.blocks_by_hash.insert(block.hash, block.number);
            state.snapshots.insert(block.hash, snapshot);
            (
                block,
                applied_transition_count,
                confirmed_artifact_count,
                confirmed_artifacts,
            )
        };
        let _ = self.event_tx.send(ChainEvent::NewBlock(NewBlockEvent::new(
            block.clone(),
            confirmed_artifacts,
        )));
        Ok(LocalSyntheticProjectionReceipt {
            block,
            applied_transition_count,
            confirmed_artifact_count,
        })
    }

    /// Append an empty projected block on top of the current canonical head.
    pub fn append_empty_block(&self, timestamp: u64, base_fee_per_gas: U256) -> Result<BlockInfo> {
        let receipt = self.append_projected_block(
            BlockId::Number(self.current_height()),
            LocalSyntheticBlockProjection {
                mode: LocalSyntheticProjectionMode::NonceOnly,
                timestamp,
                base_fee_per_gas,
                included_candidates: Vec::new(),
                account_transitions: Vec::new(),
                confirmed_artifacts: Vec::new(),
            },
        );
        receipt.map(|receipt| receipt.block)
    }
}

impl ChainProvider for LocalSyntheticChainProvider {
    fn current_height(&self) -> u64 {
        self.state.read().current_height()
    }

    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>> {
        Ok(self.state.read().block_info(id))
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
        let state = self.state.read();
        let Some(block) = state.block_info(at_block) else {
            return Ok(None);
        };
        Ok(state
            .snapshots
            .get(&block.hash)
            .and_then(|snapshot| snapshot.accounts.get(&address))
            .map(|account| account.state))
    }

    fn has_state(&self, at_block: BlockId) -> Result<bool> {
        Ok(self.state.read().block_info(at_block).is_some())
    }
}

#[async_trait]
impl AccountProofProvider for LocalSyntheticChainProvider {
    async fn account_proof_at(
        &self,
        request: &AccountProofAtRequest,
    ) -> Result<ghostpool_statement::AccountProofWitness> {
        request.validate_exact_block()?;
        let state = self.state.read();
        if request.chain_id != state.chain_id {
            return Err(Error::InvalidRequest("chain_id mismatch".into()));
        }
        let snapshot = state
            .snapshots
            .get(&request.anchor.block_hash)
            .ok_or(Error::StateNotAvailable(request.anchor.block_hash))?;
        if snapshot.anchor != request.anchor {
            return Err(Error::InvalidRequest("anchor mismatch".into()));
        }
        let account = snapshot
            .accounts
            .get(&request.address)
            .ok_or_else(|| Error::InvalidRequest("address missing from snapshot".into()))?;
        let key = Nibbles::unpack(keccak256(request.address));
        Ok(ghostpool_statement::AccountProofWitness {
            account_rlp: Some(alloy_rlp::encode(account.account.trie_account()).to_vec()),
            proof_nodes: proof_nodes_for_target(&snapshot.proof_nodes, &key),
        })
    }

    async fn anchor_header_rlp_at(
        &self,
        request: &crate::AnchorHeaderAtRequest,
    ) -> Result<alloy_primitives::Bytes> {
        request.validate_exact_block()?;
        let state = self.state.read();
        if request.chain_id != state.chain_id {
            return Err(Error::InvalidRequest("chain_id mismatch".into()));
        }
        let snapshot = state
            .snapshots
            .get(&request.anchor.block_hash)
            .ok_or(Error::StateNotAvailable(request.anchor.block_hash))?;
        if snapshot.anchor != request.anchor {
            return Err(Error::InvalidRequest("anchor mismatch".into()));
        }
        Ok(snapshot.header_rlp.clone())
    }
}

/// Initial-anchor-plus-subscription event source for synthetic local runs.
pub struct LocalSyntheticEventSource {
    initial: VecDeque<ChainEvent>,
    events: broadcast::Receiver<ChainEvent>,
}

#[async_trait]
impl ChainEventSource for LocalSyntheticEventSource {
    async fn next_event(&mut self) -> Result<Option<ChainEvent>> {
        if let Some(event) = self.initial.pop_front() {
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

struct BuiltAccounts {
    state_root: B256,
    accounts: HashMap<Address, LocalSyntheticAccountSnapshot>,
    proof_nodes: Arc<ProofNodes>,
}

fn build_account_snapshots(accounts: &[LocalSyntheticAccount]) -> BuiltAccounts {
    let trie_inputs = trie_inputs(accounts);
    let TrieBuild {
        root: state_root,
        proof_nodes,
    } = build_root(&trie_inputs);
    let mut snapshots = HashMap::with_capacity(accounts.len());

    for account in accounts {
        snapshots.insert(
            account.address,
            LocalSyntheticAccountSnapshot {
                account: account.clone(),
                state: account.account_state(),
            },
        );
    }

    BuiltAccounts {
        state_root,
        accounts: snapshots,
        proof_nodes: Arc::new(proof_nodes),
    }
}

fn validate_projection_identities(projection: &LocalSyntheticBlockProjection) -> Result<()> {
    let mut included = HashMap::with_capacity(projection.included_candidates.len());
    for candidate in &projection.included_candidates {
        if included
            .insert(candidate.nullifier, candidate.tx_commit)
            .is_some()
        {
            return Err(Error::ProjectionRejected(
                "included candidate list contains duplicate nullifiers".into(),
            ));
        }
    }

    let mut confirmed = HashSet::with_capacity(projection.confirmed_artifacts.len());
    for artifact in &projection.confirmed_artifacts {
        artifact.validate_shape().map_err(|err| {
            Error::ProjectionRejected(format!("invalid confirmed artifact shape: {err}"))
        })?;
        if !confirmed.insert(artifact.nullifier_index) {
            return Err(Error::ProjectionRejected(
                "confirmed artifact list contains duplicate nullifiers".into(),
            ));
        }
        let Some(expected_tx_commit) = included.get(&artifact.nullifier_index) else {
            return Err(Error::ProjectionRejected(
                "confirmed artifact is not backed by an included candidate".into(),
            ));
        };
        if artifact.tx_commit != Some(*expected_tx_commit) {
            return Err(Error::ProjectionRejected(
                "confirmed artifact tx_commit does not match included candidate".into(),
            ));
        }
    }

    if confirmed.len() != included.len() {
        return Err(Error::ProjectionRejected(
            "every included candidate must emit exactly one confirmed artifact".into(),
        ));
    }

    Ok(())
}

fn apply_projection_transitions(
    accounts: &mut HashMap<Address, LocalSyntheticAccount>,
    projection: &LocalSyntheticBlockProjection,
) -> Result<()> {
    let included = projection
        .included_candidates
        .iter()
        .copied()
        .collect::<HashSet<_>>();
    if included.len() != projection.included_candidates.len() {
        return Err(Error::ProjectionRejected(
            "included candidate list contains duplicates".into(),
        ));
    }
    let mut nonce_transition_candidates = HashSet::new();

    for transition in &projection.account_transitions {
        if !included.contains(&transition.candidate()) {
            return Err(Error::ProjectionRejected(
                "account transition is not backed by an included candidate".into(),
            ));
        }
        match transition {
            LocalSyntheticAccountTransition::NonceAdvance {
                address,
                expected_nonce,
                by,
                candidate,
            } => {
                if projection.mode == LocalSyntheticProjectionMode::NonceOnly && *by != 1 {
                    return Err(Error::ProjectionRejected(
                        "nonce-only projection requires nonce advance by exactly one".into(),
                    ));
                }
                if !nonce_transition_candidates.insert(*candidate) {
                    return Err(Error::ProjectionRejected(
                        "duplicate nonce transition for included candidate".into(),
                    ));
                }
                if *by == 0 {
                    return Err(Error::ProjectionRejected(
                        "nonce advance delta must be nonzero".into(),
                    ));
                }
                let account = accounts.get_mut(address).ok_or_else(|| {
                    Error::ProjectionRejected("nonce advance account is missing".into())
                })?;
                if account.nonce != *expected_nonce {
                    return Err(Error::ProjectionRejected(format!(
                        "nonce advance expected {expected_nonce}, found {}",
                        account.nonce
                    )));
                }
                account.nonce = account
                    .nonce
                    .checked_add(*by)
                    .ok_or_else(|| Error::ProjectionRejected("nonce advance overflow".into()))?;
            }
            LocalSyntheticAccountTransition::ConservativeDebit {
                address,
                max_amount,
                ..
            } => {
                if projection.mode != LocalSyntheticProjectionMode::ConservativeBalanceDebit {
                    return Err(Error::ProjectionRejected(
                        "conservative debit requires conservative-balance-debit mode".into(),
                    ));
                }
                let account = accounts.get_mut(address).ok_or_else(|| {
                    Error::ProjectionRejected("conservative debit account is missing".into())
                })?;
                account.balance = account.balance.checked_sub(*max_amount).ok_or_else(|| {
                    Error::ProjectionRejected("conservative debit underflow".into())
                })?;
            }
        }
    }

    if projection.mode == LocalSyntheticProjectionMode::NonceOnly
        && nonce_transition_candidates.len() != included.len()
    {
        return Err(Error::ProjectionRejected(
            "nonce-only projection requires one nonce transition per included candidate".into(),
        ));
    }

    Ok(())
}

struct TrieInput {
    sort_key: B256,
    key: Nibbles,
    account_rlp: Vec<u8>,
}

struct TrieBuild {
    root: B256,
    proof_nodes: ProofNodes,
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

fn build_root(inputs: &[TrieInput]) -> TrieBuild {
    let mut proof_nodes = ProofNodes::default();
    let root_node = build_trie_node(inputs, 0, &mut proof_nodes);
    let root = root_node
        .as_hash()
        .unwrap_or_else(|| keccak256(root_node.as_ref()));
    TrieBuild { root, proof_nodes }
}

fn build_trie_node(inputs: &[TrieInput], depth: usize, proof_nodes: &mut ProofNodes) -> RlpNode {
    debug_assert!(!inputs.is_empty());
    if inputs.len() == 1 {
        let input = &inputs[0];
        let key = input.key.slice(depth..);
        let leaf = LeafNodeRef::new(&key, &input.account_rlp);
        let mut rlp = Vec::new();
        let node = leaf.rlp(&mut rlp);
        proof_nodes.insert(input.key.slice(..depth), rlp.into());
        return node;
    }

    let common_prefix_len = inputs[0].key.len().min(
        inputs
            .iter()
            .skip(1)
            .fold(inputs[0].key.len(), |prefix_len, input| {
                prefix_len.min(inputs[0].key.common_prefix_length(&input.key))
            }),
    );
    if common_prefix_len > depth {
        let key = inputs[0].key.slice(depth..common_prefix_len);
        let child = build_trie_node(inputs, common_prefix_len, proof_nodes);
        let extension = ExtensionNodeRef::new(&key, child.as_ref());
        let mut rlp = Vec::new();
        let node = extension.rlp(&mut rlp);
        proof_nodes.insert(inputs[0].key.slice(..depth), rlp.into());
        return node;
    }

    let mut children = Vec::new();
    let mut mask = TrieMask::default();
    let mut start = 0usize;
    while start < inputs.len() {
        let child_nibble = inputs[start].key.get_unchecked(depth);
        let mut end = start + 1;
        while end < inputs.len() && inputs[end].key.get_unchecked(depth) == child_nibble {
            end += 1;
        }
        mask.set_bit(child_nibble);
        children.push(build_trie_node(&inputs[start..end], depth + 1, proof_nodes));
        start = end;
    }

    let branch = BranchNodeRef::new(&children, mask);
    let mut rlp = Vec::new();
    let node = branch.rlp(&mut rlp);
    proof_nodes.insert(inputs[0].key.slice(..depth), rlp.into());
    node
}

fn proof_nodes_for_target(
    proof_nodes: &ProofNodes,
    target: &Nibbles,
) -> Vec<alloy_primitives::Bytes> {
    (0..=target.len())
        .filter_map(|len| proof_nodes.get(&target.slice(..len)).cloned())
        .collect()
}

fn hash_label_number(label: &[u8], number: u64) -> B256 {
    let mut input = Vec::with_capacity(label.len() + 8);
    input.extend_from_slice(label);
    input.extend_from_slice(&number.to_be_bytes());
    keccak256(input)
}

/// Build a real `alloy_consensus::Header` for a synthetic block so anchors can
/// be verified against header RLP in-statement. Returns `(hash, header_rlp)`.
fn build_synthetic_header(
    number: u64,
    parent_hash: B256,
    state_root: B256,
    timestamp: u64,
    base_fee_per_gas: U256,
) -> Result<(B256, alloy_primitives::Bytes)> {
    let base_fee = u64::try_from(base_fee_per_gas)
        .map_err(|_| Error::InvalidRequest("synthetic base fee per gas must fit in u64".into()))?;
    let header = alloy_consensus::Header {
        number,
        parent_hash,
        state_root,
        timestamp,
        base_fee_per_gas: Some(base_fee),
        ..Default::default()
    };
    let hash = header.hash_slow();
    Ok((hash, alloy_rlp::encode(&header).into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StateProvider;
    use alloy_primitives::address;
    use alloy_rlp::Decodable;
    use alloy_trie::proof::verify_proof;
    use ghostpool_primitives::{CommitmentSuiteId, DomainBinding, NullifierH2cSuiteId};
    use ghostpool_statement::AccountProofWitness;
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
    async fn synthetic_multi_account_root_matches_alloy_hash_builder() {
        let accounts = (0..64u64)
            .map(|index| {
                let hash =
                    hash_label_number(b"ghostpool-chain/local-synthetic-test-account", index);
                LocalSyntheticAccount::eoa(
                    Address::from_slice(&hash.as_slice()[12..]),
                    7 + index,
                    U256::from(1_000_000_000u64 + index),
                )
            })
            .collect::<Vec<_>>();
        let mut builder = LocalSyntheticSnapshotBuilder::new(31337);
        for account in accounts.iter().cloned() {
            builder = builder.add_account(account);
        }
        let state = builder.build().unwrap();
        let provider = LocalSyntheticChainProvider::new(state);
        let snapshot = provider.current_snapshot();

        let trie_inputs = trie_inputs(&accounts);
        let mut alloy_builder = alloy_trie::HashBuilder::default();
        for input in &trie_inputs {
            alloy_builder.add_leaf(input.key, &input.account_rlp);
        }
        assert_eq!(snapshot.block.state_root, alloy_builder.root());

        for account in accounts {
            let witness = provider
                .account_proof_at(&AccountProofAtRequest {
                    chain_id: 31337,
                    address: account.address,
                    anchor: snapshot.block.anchor(),
                })
                .await
                .unwrap();
            assert_eq!(
                witness_nonce(account.address, snapshot.block.state_root, &witness),
                account.nonce
            );
        }
    }

    #[tokio::test]
    async fn event_source_emits_initial_block_then_projected_block() {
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

        let parent = first.block.clone();
        let candidate = candidate(1);
        let confirmed_artifacts = vec![confirmed_artifact(candidate)];
        let receipt = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![candidate],
                    account_transitions: vec![LocalSyntheticAccountTransition::NonceAdvance {
                        candidate,
                        address,
                        expected_nonce: 7,
                        by: 1,
                    }],
                    confirmed_artifacts: confirmed_artifacts.clone(),
                },
            )
            .unwrap();
        let second = source.next_event().await.unwrap().unwrap();
        let ChainEvent::NewBlock(second) = second else {
            panic!("local projection should be a new block");
        };
        assert_eq!(second.block, receipt.block);
        assert_eq!(second.confirmed_nullifier_artifacts, confirmed_artifacts);
        assert_eq!(
            provider.current_snapshot().confirmed_artifacts,
            confirmed_artifacts
        );
        assert_ne!(second.block.state_root, parent.state_root);
    }

    #[tokio::test]
    async fn projected_nonce_updates_child_state_and_keeps_parent_proof() {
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
        let parent = provider.current_snapshot().block;
        let parent_anchor = parent.anchor();
        let candidate = candidate(2);

        let receipt = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![candidate],
                    account_transitions: vec![LocalSyntheticAccountTransition::NonceAdvance {
                        candidate,
                        address,
                        expected_nonce: 7,
                        by: 1,
                    }],
                    confirmed_artifacts: vec![confirmed_artifact(candidate)],
                },
            )
            .unwrap();

        assert_ne!(receipt.block.state_root, parent.state_root);
        assert_eq!(
            provider
                .account_state(address, BlockId::Hash(parent.hash))
                .unwrap()
                .unwrap()
                .nonce,
            7
        );
        assert_eq!(
            provider
                .account_state(address, BlockId::Hash(receipt.block.hash))
                .unwrap()
                .unwrap()
                .nonce,
            8
        );

        let parent_witness = provider
            .account_proof_at(&AccountProofAtRequest {
                chain_id: 31337,
                address,
                anchor: parent_anchor,
            })
            .await
            .unwrap();
        let child_witness = provider
            .account_proof_at(&AccountProofAtRequest {
                chain_id: 31337,
                address,
                anchor: receipt.block.anchor(),
            })
            .await
            .unwrap();
        assert_eq!(
            witness_nonce(address, parent.state_root, &parent_witness),
            7
        );
        assert_eq!(
            witness_nonce(address, receipt.block.state_root, &child_witness),
            8
        );
    }

    #[test]
    fn projection_rejects_nonce_mismatch() {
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
        let parent = provider.current_snapshot().block;
        let candidate = candidate(3);

        let err = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![candidate],
                    account_transitions: vec![LocalSyntheticAccountTransition::NonceAdvance {
                        candidate,
                        address,
                        expected_nonce: 8,
                        by: 1,
                    }],
                    confirmed_artifacts: vec![confirmed_artifact(candidate)],
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::ProjectionRejected(_)));
    }

    #[test]
    fn projection_rejects_missing_account() {
        let address = address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6");
        let missing = address!("1111111111111111111111111111111111111111");
        let state = LocalSyntheticSnapshotBuilder::new(31337)
            .add_account(LocalSyntheticAccount::eoa(
                address,
                7,
                U256::from(1_000_000_000u64),
            ))
            .build()
            .unwrap();
        let provider = LocalSyntheticChainProvider::new(state);
        let parent = provider.current_snapshot().block;
        let candidate = candidate(4);

        let err = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![candidate],
                    account_transitions: vec![LocalSyntheticAccountTransition::NonceAdvance {
                        candidate,
                        address: missing,
                        expected_nonce: 0,
                        by: 1,
                    }],
                    confirmed_artifacts: vec![confirmed_artifact(candidate)],
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::ProjectionRejected(_)));
    }

    #[test]
    fn nonce_only_projection_rejects_missing_candidate_transition() {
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
        let parent = provider.current_snapshot().block;
        let candidate = candidate(30);

        let err = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![candidate],
                    account_transitions: Vec::new(),
                    confirmed_artifacts: vec![confirmed_artifact(candidate)],
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::ProjectionRejected(_)));
    }

    #[test]
    fn nonce_only_projection_rejects_duplicate_candidate_transition() {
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
        let parent = provider.current_snapshot().block;
        let candidate = candidate(31);

        let err = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![candidate],
                    account_transitions: vec![
                        LocalSyntheticAccountTransition::NonceAdvance {
                            candidate,
                            address,
                            expected_nonce: 7,
                            by: 1,
                        },
                        LocalSyntheticAccountTransition::NonceAdvance {
                            candidate,
                            address,
                            expected_nonce: 8,
                            by: 1,
                        },
                    ],
                    confirmed_artifacts: vec![confirmed_artifact(candidate)],
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::ProjectionRejected(_)));
    }

    #[test]
    fn nonce_only_projection_rejects_nonce_advance_by_more_than_one() {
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
        let parent = provider.current_snapshot().block;
        let candidate = candidate(32);

        let err = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![candidate],
                    account_transitions: vec![LocalSyntheticAccountTransition::NonceAdvance {
                        candidate,
                        address,
                        expected_nonce: 7,
                        by: 2,
                    }],
                    confirmed_artifacts: vec![confirmed_artifact(candidate)],
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::ProjectionRejected(_)));
    }

    #[test]
    fn projection_rejects_duplicate_included_nullifier() {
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
        let parent = provider.current_snapshot().block;
        let first = candidate_with_parts(5, 6, 7);
        let duplicate = candidate_with_parts(5, 8, 9);

        let err = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![first, duplicate],
                    account_transitions: vec![LocalSyntheticAccountTransition::NonceAdvance {
                        candidate: first,
                        address,
                        expected_nonce: 7,
                        by: 1,
                    }],
                    confirmed_artifacts: vec![
                        confirmed_artifact(first),
                        confirmed_artifact(duplicate),
                    ],
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::ProjectionRejected(_)));
    }

    #[test]
    fn projection_rejects_conservative_debit_in_nonce_only_mode() {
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
        let parent = provider.current_snapshot().block;
        let candidate = candidate(6);

        let err = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![candidate],
                    account_transitions: vec![LocalSyntheticAccountTransition::ConservativeDebit {
                        candidate,
                        address,
                        max_amount: U256::from(10u64),
                    }],
                    confirmed_artifacts: vec![confirmed_artifact(candidate)],
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::ProjectionRejected(_)));
    }

    #[test]
    fn projection_allows_conservative_debit_only_in_explicit_mode() {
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
        let parent = provider.current_snapshot().block;
        let candidate = candidate(7);

        let receipt = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::ConservativeBalanceDebit,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![candidate],
                    account_transitions: vec![LocalSyntheticAccountTransition::ConservativeDebit {
                        candidate,
                        address,
                        max_amount: U256::from(10u64),
                    }],
                    confirmed_artifacts: vec![confirmed_artifact(candidate)],
                },
            )
            .unwrap();
        assert_eq!(
            provider
                .account_state(address, BlockId::Hash(receipt.block.hash))
                .unwrap()
                .unwrap()
                .balance,
            U256::from(999_999_990u64)
        );
    }

    #[test]
    fn block_hash_and_number_lookup_agree_for_appended_blocks() {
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
        let mut parent = provider.current_snapshot().block;
        for index in 0..3 {
            let candidate = candidate(10 + index);
            let receipt = provider
                .append_projected_block(
                    BlockId::Hash(parent.hash),
                    LocalSyntheticBlockProjection {
                        mode: LocalSyntheticProjectionMode::NonceOnly,
                        timestamp: parent.timestamp + 12,
                        base_fee_per_gas: parent.base_fee_per_gas,
                        included_candidates: vec![candidate],
                        account_transitions: vec![LocalSyntheticAccountTransition::NonceAdvance {
                            candidate,
                            address,
                            expected_nonce: 7 + u64::from(index),
                            by: 1,
                        }],
                        confirmed_artifacts: vec![confirmed_artifact(candidate)],
                    },
                )
                .unwrap();
            let by_number = provider
                .block_info(BlockId::Number(receipt.block.number))
                .unwrap()
                .unwrap();
            let by_hash = provider
                .block_info(BlockId::Hash(receipt.block.hash))
                .unwrap()
                .unwrap();
            assert_eq!(by_number, receipt.block);
            assert_eq!(by_hash, receipt.block);
            parent = receipt.block;
        }
    }

    #[test]
    fn projection_rejects_stale_parent_after_head_moves() {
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
        let parent = provider.current_snapshot().block;
        let first_candidate = candidate(20);
        provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![first_candidate],
                    account_transitions: vec![LocalSyntheticAccountTransition::NonceAdvance {
                        candidate: first_candidate,
                        address,
                        expected_nonce: 7,
                        by: 1,
                    }],
                    confirmed_artifacts: vec![confirmed_artifact(first_candidate)],
                },
            )
            .unwrap();

        let stale_candidate = candidate(21);
        let err = provider
            .append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 24,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: vec![stale_candidate],
                    account_transitions: vec![LocalSyntheticAccountTransition::NonceAdvance {
                        candidate: stale_candidate,
                        address,
                        expected_nonce: 7,
                        by: 1,
                    }],
                    confirmed_artifacts: vec![confirmed_artifact(stale_candidate)],
                },
            )
            .unwrap_err();
        assert!(matches!(err, Error::ProjectionRejected(_)));
    }

    #[test]
    fn projection_rejects_non_increasing_timestamp() {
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
        let parent = provider.current_snapshot().block;

        let err = provider
            .append_empty_block(parent.timestamp, parent.base_fee_per_gas)
            .unwrap_err();

        assert!(matches!(err, Error::ProjectionRejected(message) if message.contains("timestamp")));
    }

    fn candidate(seed: u8) -> LocalSyntheticIncludedCandidate {
        candidate_with_parts(seed, seed.wrapping_add(1), seed.wrapping_add(2))
    }

    fn candidate_with_parts(
        nullifier_seed: u8,
        tx_seed: u8,
        ciphertext_seed: u8,
    ) -> LocalSyntheticIncludedCandidate {
        LocalSyntheticIncludedCandidate {
            nullifier: NullifierIndex::from_raw(B256::repeat_byte(nullifier_seed)),
            tx_commit: TxCommit::from_raw(B256::repeat_byte(tx_seed)),
            ciphertext_commitment: CiphertextCommitment::from_raw(B256::repeat_byte(
                ciphertext_seed,
            )),
        }
    }

    fn witness_nonce(address: Address, state_root: B256, witness: &AccountProofWitness) -> u64 {
        verify_proof(
            state_root,
            Nibbles::unpack(keccak256(address)),
            witness.account_rlp.clone(),
            witness.proof_nodes.iter(),
        )
        .unwrap();
        let account_rlp = witness.account_rlp.as_ref().unwrap();
        let mut raw = account_rlp.as_slice();
        TrieAccount::decode(&mut raw).unwrap().nonce
    }

    fn confirmed_artifact(
        candidate: LocalSyntheticIncludedCandidate,
    ) -> ConfirmedNullifierArtifact {
        ConfirmedNullifierArtifact::encrypted_envelope(
            &DomainBinding::local(),
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            candidate.nullifier,
            None,
            Some(candidate.tx_commit),
        )
    }
}
