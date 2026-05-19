//! Recorded replay backend.

use std::{
    collections::{HashMap, VecDeque},
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
    sync::Arc,
};

use alloy_primitives::{Address, B256};
use async_trait::async_trait;
use ghostpool_chain::{
    AccountState, BlockInfo, ChainEvent, ChainEventSource, NewBlockEvent, ReorgEvent,
};
use ghostpool_client::{AccountProofRequest, AccountProofResponse, PrivateWitnessProvider};
use ghostpool_primitives::{ChainAnchor, DomainBinding};
use ghostpool_statement::AccountProofWitness;
use serde::de::DeserializeOwned;

use super::{BackendCapabilities, ChainBackendKind, HarnessBackend};
use crate::{
    AccountStateRecord, ChainEventRecord, HarnessError, HarnessResult, LifecycleRecords,
    RecordedBlockEventRecord, ReplayInputRecord, SharedWitnessProvider,
};

#[derive(Debug, Clone)]
struct RecordedAccountState {
    block_number: u64,
    state: AccountState,
}

#[derive(Debug, Clone)]
struct RecordedAccountWitness {
    chain_id: u64,
    anchor: ChainAnchor,
    witness: AccountProofWitness,
    report: ghostpool_client::WitnessProviderReport,
}

/// Backend for deterministic replay from recorded chain/witness artifacts.
pub struct RecordedBackend {
    label: String,
    domain: DomainBinding,
    events: Vec<ChainEvent>,
    account_states: HashMap<(Address, B256), RecordedAccountState>,
    exact_witnesses: bool,
    witness_provider: SharedWitnessProvider,
}

impl RecordedBackend {
    /// Create an empty recorded backend.
    pub fn empty(domain: DomainBinding) -> Self {
        Self {
            label: "recorded".into(),
            domain,
            events: Vec::new(),
            account_states: HashMap::new(),
            exact_witnesses: false,
            witness_provider: SharedWitnessProvider::new(Arc::new(MissingRecordedWitnessProvider)),
        }
    }

    /// Create a recorded backend from previously emitted chain-event records.
    ///
    /// This supports only lossless records carrying full block-event payloads.
    /// Malformed summary-only nullifier records still fail closed.
    pub fn from_event_records(
        domain: DomainBinding,
        records: Vec<ChainEventRecord>,
    ) -> HarnessResult<Self> {
        let mut events = Vec::with_capacity(records.len());
        for record in records {
            events.push(recorded_event_from_record(&record, &domain)?);
        }
        Ok(Self {
            label: "recorded".into(),
            domain,
            events,
            account_states: HashMap::new(),
            exact_witnesses: false,
            witness_provider: SharedWitnessProvider::new(Arc::new(MissingRecordedWitnessProvider)),
        })
    }

    /// Create a recorded backend from lifecycle records emitted by an artifact bundle.
    ///
    /// This replays canonical chain events plus restricted account-state
    /// transition records. Restricted replay-input records, when present, are
    /// promoted into an exact account-proof witness provider for client-path
    /// preparation replay.
    pub fn from_lifecycle_records(
        domain: DomainBinding,
        records: LifecycleRecords,
    ) -> HarnessResult<Self> {
        let account_states =
            recorded_account_states_from_records(&records.events, &records.account_state)?;
        let witnesses = recorded_witnesses_from_inputs(&records.replay_inputs)?;
        let mut backend = Self::from_event_records(domain, records.events)?;
        backend.account_states = account_states;
        if !witnesses.is_empty() {
            backend.exact_witnesses = true;
            backend.witness_provider =
                SharedWitnessProvider::new(Arc::new(RecordedWitnessProvider { witnesses }));
        }
        Ok(backend)
    }

    /// Create a recorded backend that only serves exact replay-input witnesses.
    ///
    /// This constructor is used by client-path replay when source chain events
    /// may contain lossy confirmed-nullifier summaries that are not yet safe to
    /// replay as canonical events.
    pub fn from_replay_inputs(
        domain: DomainBinding,
        records: Vec<ReplayInputRecord>,
    ) -> HarnessResult<Self> {
        let witnesses = recorded_witnesses_from_inputs(&records)?;
        let exact_witnesses = !witnesses.is_empty();
        let witness_provider: SharedWitnessProvider = if exact_witnesses {
            SharedWitnessProvider::new(Arc::new(RecordedWitnessProvider { witnesses }))
        } else {
            SharedWitnessProvider::new(Arc::new(MissingRecordedWitnessProvider))
        };
        Ok(Self {
            label: "recorded".into(),
            domain,
            events: Vec::new(),
            account_states: HashMap::new(),
            exact_witnesses,
            witness_provider,
        })
    }

    /// Load exact replay-input witnesses from a harness artifact bundle directory.
    pub fn from_replay_bundle_dir(
        domain: DomainBinding,
        bundle_dir: impl AsRef<Path>,
    ) -> HarnessResult<Self> {
        let replay_inputs = read_jsonl_records(
            bundle_dir
                .as_ref()
                .join("evidence")
                .join("replay_inputs.jsonl"),
            "recorded replay input",
        )?;
        Self::from_replay_inputs(domain, replay_inputs)
    }

    /// Whether exact account-proof witness records are available for replay.
    pub fn exact_witnesses(&self) -> bool {
        self.exact_witnesses
    }

    /// Convert one lossless chain-event artifact record into an executable chain event.
    pub fn chain_event_from_record(
        domain: &DomainBinding,
        record: &ChainEventRecord,
    ) -> HarnessResult<ChainEvent> {
        recorded_event_from_record(record, domain)
    }

    /// Load recorded chain events from an `evidence/events.jsonl` file.
    pub fn from_events_file(domain: DomainBinding, path: impl AsRef<Path>) -> HarnessResult<Self> {
        let records = read_jsonl_records(path, "recorded event")?;
        Self::from_event_records(domain, records)
    }

    /// Load recorded replay inputs from a harness artifact bundle directory.
    pub fn from_bundle_dir(
        domain: DomainBinding,
        bundle_dir: impl AsRef<Path>,
    ) -> HarnessResult<Self> {
        let evidence_dir = bundle_dir.as_ref().join("evidence");
        let events = read_jsonl_records(evidence_dir.join("events.jsonl"), "recorded event")?;
        let account_state_path = evidence_dir.join("account_state.jsonl");
        let account_state = if account_state_path.is_file() {
            read_jsonl_records(account_state_path, "recorded account state")?
        } else {
            Vec::new()
        };
        Self::from_lifecycle_records(
            domain,
            LifecycleRecords {
                events,
                account_state,
                ..LifecycleRecords::default()
            },
        )
    }
}

#[async_trait]
impl HarnessBackend for RecordedBackend {
    fn kind(&self) -> ChainBackendKind {
        ChainBackendKind::Recorded
    }

    fn label(&self) -> &str {
        &self.label
    }

    fn confirmation_label(&self) -> &str {
        "recorded"
    }

    fn domain(&self) -> DomainBinding {
        self.domain.clone()
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            chain_events: !self.events.is_empty(),
            exact_block_witnesses: self.exact_witnesses,
            live_submission_transport: false,
            local_projection_appender: false,
            confirmed_nullifier_events: self.events.iter().any(chain_event_has_confirmed_artifacts),
        }
    }

    fn chain_event_source(&self) -> HarnessResult<Box<dyn ChainEventSource>> {
        if self.events.is_empty() {
            return Err(HarnessError::Unsupported(
                "recorded backend has no replay chain events".into(),
            ));
        }
        Ok(Box::new(RecordedFiniteEventSource {
            events: self.events.clone().into(),
        }))
    }

    fn witness_provider(&self) -> SharedWitnessProvider {
        self.witness_provider.clone()
    }

    async fn account_state_at_anchor(
        &self,
        address: Address,
        anchor: ghostpool_primitives::ChainAnchor,
    ) -> HarnessResult<AccountState> {
        let recorded = self
            .account_states
            .get(&(address, anchor.block_hash))
            .ok_or_else(|| {
                HarnessError::Unsupported(format!(
                    "recorded backend has no account-state artifact for {address} at block {} ({})",
                    anchor.block_number, anchor.block_hash
                ))
            })?;
        if recorded.block_number != anchor.block_number {
            return Err(HarnessError::InvalidConfig(format!(
                "recorded account-state artifact for {address} hash {} has block number {}, requested {}",
                anchor.block_hash, recorded.block_number, anchor.block_number
            )));
        }
        Ok(recorded.state)
    }
}

fn recorded_event_from_record(
    record: &ChainEventRecord,
    domain: &DomainBinding,
) -> HarnessResult<ChainEvent> {
    match record.event_kind.as_str() {
        "new-block" => {
            if record.reorg_split_block.is_some()
                || !record.reorg_removed.is_empty()
                || !record.reorg_added.is_empty()
            {
                return Err(HarnessError::InvalidConfig(
                    "recorded new-block event cannot carry reorg payloads".into(),
                ));
            }
            validate_confirmed_summary(
                "recorded new-block event",
                record.confirmed_nullifier_count,
                &record.confirmed_nullifiers,
                &record.confirmed_artifacts,
                domain,
            )?;
            Ok(ChainEvent::NewBlock(NewBlockEvent::new(
                BlockInfo::new(
                    record.block_number,
                    record.block_hash,
                    record.state_root,
                    record.parent_hash,
                    record.timestamp,
                    record.base_fee_per_gas,
                ),
                record.confirmed_artifacts.clone(),
            )))
        }
        "reorg" => {
            let split_block = record.reorg_split_block.ok_or_else(|| {
                HarnessError::InvalidConfig("recorded reorg event missing reorg_split_block".into())
            })?;
            validate_confirmed_summary(
                "recorded reorg event",
                record.confirmed_nullifier_count,
                &record.confirmed_nullifiers,
                &record.confirmed_artifacts,
                domain,
            )?;
            let removed = record
                .reorg_removed
                .iter()
                .enumerate()
                .map(|(index, block)| {
                    recorded_block_event_from_record(
                        &format!("recorded reorg removed block {index}"),
                        block,
                        domain,
                    )
                })
                .collect::<HarnessResult<Vec<_>>>()?;
            let added = record
                .reorg_added
                .iter()
                .enumerate()
                .map(|(index, block)| {
                    recorded_block_event_from_record(
                        &format!("recorded reorg added block {index}"),
                        block,
                        domain,
                    )
                })
                .collect::<HarnessResult<Vec<_>>>()?;
            let added_artifacts = added
                .iter()
                .flat_map(|event| event.confirmed_nullifier_artifacts.iter().cloned())
                .collect::<Vec<_>>();
            if added_artifacts != record.confirmed_artifacts {
                return Err(HarnessError::InvalidConfig(
                    "recorded reorg top-level confirmed artifacts do not match added block artifacts"
                        .into(),
                ));
            }
            Ok(ChainEvent::Reorg(ReorgEvent {
                split_block,
                removed,
                added,
            }))
        }
        other => Err(HarnessError::InvalidConfig(format!(
            "recorded replay only supports new-block and reorg events, got {other}",
        ))),
    }
}

fn recorded_block_event_from_record(
    context: &str,
    record: &RecordedBlockEventRecord,
    domain: &DomainBinding,
) -> HarnessResult<NewBlockEvent> {
    validate_confirmed_summary(
        context,
        record.confirmed_nullifier_count,
        &record.confirmed_nullifiers,
        &record.confirmed_artifacts,
        domain,
    )?;
    Ok(NewBlockEvent::new(
        BlockInfo::new(
            record.block_number,
            record.block_hash,
            record.state_root,
            record.parent_hash,
            record.timestamp,
            record.base_fee_per_gas,
        ),
        record.confirmed_artifacts.clone(),
    ))
}

fn validate_confirmed_summary(
    context: &str,
    confirmed_nullifier_count: usize,
    confirmed_nullifiers: &[ghostpool_primitives::NullifierIndex],
    confirmed_artifacts: &[ghostpool_primitives::ConfirmedNullifierArtifact],
    domain: &DomainBinding,
) -> HarnessResult<()> {
    if confirmed_nullifier_count != confirmed_artifacts.len() {
        return Err(HarnessError::InvalidConfig(format!(
            "{context} confirmed_nullifier_count {} does not match full artifact count {}",
            confirmed_nullifier_count,
            confirmed_artifacts.len()
        )));
    }
    let artifact_nullifiers = confirmed_artifacts
        .iter()
        .map(|artifact| artifact.nullifier_index)
        .collect::<Vec<_>>();
    if confirmed_nullifiers != artifact_nullifiers {
        return Err(HarnessError::InvalidConfig(format!(
            "{context} confirmed_nullifiers do not match full artifact nullifiers"
        )));
    }
    for artifact in confirmed_artifacts {
        artifact.validate_shape().map_err(|error| {
            HarnessError::InvalidConfig(format!(
                "{context} carries invalid confirmed-nullifier artifact: {error}"
            ))
        })?;
        if artifact.protocol_version != domain.version
            || artifact.chain_id != domain.chain_id
            || artifact.admission_domain_id != domain.admission_domain_id
        {
            return Err(HarnessError::InvalidConfig(format!(
                "{context} carries confirmed-nullifier artifact outside the recorded backend domain"
            )));
        }
    }
    Ok(())
}

fn chain_event_has_confirmed_artifacts(event: &ChainEvent) -> bool {
    match event {
        ChainEvent::NewBlock(event) => !event.confirmed_nullifier_artifacts.is_empty(),
        ChainEvent::Reorg(event) => event
            .removed
            .iter()
            .chain(event.added.iter())
            .any(|event| !event.confirmed_nullifier_artifacts.is_empty()),
    }
}

fn recorded_account_states_from_records(
    events: &[ChainEventRecord],
    account_records: &[AccountStateRecord],
) -> HarnessResult<HashMap<(Address, B256), RecordedAccountState>> {
    let blocks = recorded_block_hashes(events)?;
    let mut states = HashMap::new();
    for record in account_records {
        let Some((block_hash, parent_hash)) = blocks.get(&record.block_number).copied() else {
            return Err(HarnessError::InvalidConfig(format!(
                "recorded account state for block {} has no matching recorded new-block event",
                record.block_number
            )));
        };
        insert_recorded_account_state(
            &mut states,
            record.address,
            block_hash,
            record.block_number,
            AccountState::new(record.next_balance, record.next_nonce),
        )?;
        if record.block_number > 0 && parent_hash != B256::ZERO {
            insert_recorded_account_state(
                &mut states,
                record.address,
                parent_hash,
                record.block_number - 1,
                AccountState::new(record.previous_balance, record.previous_nonce),
            )?;
        }
    }
    Ok(states)
}

fn recorded_witnesses_from_inputs(
    records: &[ReplayInputRecord],
) -> HarnessResult<HashMap<(Address, B256), RecordedAccountWitness>> {
    let mut witnesses: HashMap<(Address, B256), RecordedAccountWitness> = HashMap::new();
    for record in records {
        let key = (record.sender, record.anchor.block_hash);
        let witness = RecordedAccountWitness {
            chain_id: record.witness_report.chain_id,
            anchor: record.anchor,
            witness: record.account_proof.clone(),
            report: record.witness_report.clone(),
        };
        if let Some(existing) = witnesses.get(&key) {
            if existing.chain_id != witness.chain_id
                || existing.anchor != witness.anchor
                || existing.witness != witness.witness
                || existing.report != witness.report
            {
                return Err(HarnessError::InvalidConfig(format!(
                    "conflicting recorded account-proof witnesses for {} at {}",
                    record.sender, record.anchor.block_hash
                )));
            }
            continue;
        }
        witnesses.insert(key, witness);
    }
    Ok(witnesses)
}

fn recorded_block_hashes(events: &[ChainEventRecord]) -> HarnessResult<HashMap<u64, (B256, B256)>> {
    let mut blocks = HashMap::new();
    for event in events {
        if event.event_kind != "new-block" {
            continue;
        }
        let previous = blocks.insert(event.block_number, (event.block_hash, event.parent_hash));
        if let Some((previous_hash, _)) = previous {
            return Err(HarnessError::InvalidConfig(format!(
                "duplicate recorded new-block event for block {}: {} and {}",
                event.block_number, previous_hash, event.block_hash
            )));
        }
    }
    Ok(blocks)
}

fn insert_recorded_account_state(
    states: &mut HashMap<(Address, B256), RecordedAccountState>,
    address: Address,
    block_hash: B256,
    block_number: u64,
    state: AccountState,
) -> HarnessResult<()> {
    let key = (address, block_hash);
    if let Some(existing) = states.get(&key) {
        if existing.block_number != block_number || existing.state != state {
            return Err(HarnessError::InvalidConfig(format!(
                "conflicting recorded account-state artifacts for {address} at block hash {block_hash}"
            )));
        }
        return Ok(());
    }
    states.insert(
        key,
        RecordedAccountState {
            block_number,
            state,
        },
    );
    Ok(())
}

fn read_jsonl_records<T: DeserializeOwned>(
    path: impl AsRef<Path>,
    label: &str,
) -> HarnessResult<Vec<T>> {
    let file = File::open(path)?;
    let mut records = Vec::new();
    for (line_number, line) in BufReader::new(file).lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let record = serde_json::from_str::<T>(&line).map_err(|error| {
            HarnessError::InvalidConfig(format!(
                "invalid {label} JSONL line {}: {error}",
                line_number + 1
            ))
        })?;
        records.push(record);
    }
    Ok(records)
}

struct RecordedFiniteEventSource {
    events: VecDeque<ChainEvent>,
}

#[async_trait]
impl ChainEventSource for RecordedFiniteEventSource {
    async fn next_event(&mut self) -> ghostpool_chain::Result<Option<ChainEvent>> {
        Ok(self.events.pop_front())
    }
}

struct MissingRecordedWitnessProvider;

#[async_trait]
impl PrivateWitnessProvider for MissingRecordedWitnessProvider {
    async fn account_proof(
        &self,
        _request: &AccountProofRequest,
    ) -> ghostpool_client::ClientResult<AccountProofResponse> {
        Err(ghostpool_client::ClientError::UnsupportedOperation(
            "recorded witness lookup is not implemented",
        ))
    }
}

struct RecordedWitnessProvider {
    witnesses: HashMap<(Address, B256), RecordedAccountWitness>,
}

#[async_trait]
impl PrivateWitnessProvider for RecordedWitnessProvider {
    async fn account_proof(
        &self,
        request: &AccountProofRequest,
    ) -> ghostpool_client::ClientResult<AccountProofResponse> {
        request.validate_exact_block()?;
        let recorded = self
            .witnesses
            .get(&(request.address, request.anchor.block_hash))
            .ok_or_else(|| {
                ghostpool_client::ClientError::ExactBlockWitness(format!(
                    "recorded witness bundle has no account proof for {} at {}",
                    request.address, request.anchor.block_hash
                ))
            })?;
        if recorded.chain_id != request.chain_id {
            return Err(ghostpool_client::ClientError::ExactBlockWitness(format!(
                "recorded witness chain_id {} does not match request {}",
                recorded.chain_id, request.chain_id
            )));
        }
        if recorded.anchor != request.anchor {
            return Err(ghostpool_client::ClientError::ExactBlockWitness(format!(
                "recorded witness anchor {:?} does not match request {:?}",
                recorded.anchor, request.anchor
            )));
        }
        Ok(AccountProofResponse {
            witness: recorded.witness.clone(),
            report: recorded.report.clone(),
        })
    }
}
