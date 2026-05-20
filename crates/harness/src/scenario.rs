//! Scenario and workload execution.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, U256, keccak256};
use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_chain::{
    AccountState, BlockId, BlockInfo, ChainEvent, NewBlockEvent, ReorgEvent,
    ethereum::{
        LocalSyntheticAccountTransition, LocalSyntheticBlockProjection,
        LocalSyntheticIncludedCandidate, LocalSyntheticProjectionMode,
    },
};
use ghostpool_client::{
    AccountProofRequest, ClientConfig, GhostPoolClient, PreparationReport,
    PrepareEncryptedTransactionRequest, PreparedEncryptedTransaction, PrivateWitnessProvider,
    Secp256k1EciesEncryptionAdapter,
};
use ghostpool_commitments::{
    CiphertextCommitmentInput, CommitmentSuite, TxCommitInput, resolve_commitment_suite,
};
use ghostpool_crypto::SigningScalar;
use ghostpool_mempool::{
    EncryptedInclusionCandidate, Result as PoolResult, SubmitResult, TransactionOrigin,
};
use ghostpool_opening::{
    DecryptionTranscript, OpeningAdapter, OpeningContext, OpeningError, OpeningState,
};
use ghostpool_primitives::{
    ChainAnchor, CiphertextCommitment, CommitmentSuiteId, ConfirmedNullifierArtifact,
    DomainBinding, LeafProof, NullifierH2cSuiteId, NullifierIndex, PayloadCommitment,
    PlaintextDleqCertificateArtifact, PlaintextDleqCertificateInput, PublicMeta, TxCommit,
    TxEnvelope, TxEnvelopeBuilder,
};
use ghostpool_proof_types::ProofBackendManifest;
use ghostpool_prover::LeafProver;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    AccountStateRecord, BlockLifecycleRecord, ChainBackendKind, ClockDriver, ClockMode,
    ErrorRecord, FilteringRecord, HarnessError, HarnessResult, HarnessRuntime,
    HarnessUserTxRequest, InclusionRecord, LifecycleRecorder, OpeningLifecycleRecord,
    PoolMetricsRecord, ProjectionLinkRecord, ReplayEnvelopeExpectation, ReplayInputRecord,
    ScheduledEvent, SchedulerDecisionRecord, SharedWitnessProvider, StepMeasurement,
    TxLifecycleRecord, TxSourceContext, TxSourceOutput, WitnessLifecycleRecord, WorkloadEventKind,
};

/// Supported workload families.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadKind {
    /// Time-based stream.
    StreamDuration,
    /// Replay a recorded block/tx range.
    ReplayRange,
    /// Mix invalid or missing openings.
    InvalidOpeningMix,
    /// Replacement and same-slot conflict mix.
    ReplacementMix,
}

impl WorkloadKind {
    /// Stable CLI/document label.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::StreamDuration => "stream-duration",
            Self::ReplayRange => "replay-range",
            Self::InvalidOpeningMix => "invalid-opening-mix",
            Self::ReplacementMix => "replacement-mix",
        }
    }
}

/// Concrete workload configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Workload {
    /// Workload kind.
    pub kind: WorkloadKind,
    /// Target transaction count where relevant.
    pub tx_count: usize,
    /// Optional explicit label, used by event-generated paper workloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_label: Option<String>,
    /// Optional generated event schedule consumed by event-aware scenarios.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<ScheduledEvent>,
}

impl Workload {
    /// Construct a workload.
    pub fn new(kind: WorkloadKind, tx_count: usize) -> Self {
        Self {
            kind,
            tx_count,
            custom_label: None,
            events: Vec::new(),
        }
    }

    /// Attach an explicit label.
    pub fn with_label(mut self, label: impl Into<String>) -> Self {
        self.custom_label = Some(label.into());
        self
    }

    /// Attach an event schedule.
    pub fn with_events(mut self, events: Vec<ScheduledEvent>) -> Self {
        self.events = events;
        self
    }

    /// Stable workload label.
    pub fn label(&self) -> String {
        self.custom_label
            .clone()
            .unwrap_or_else(|| format!("{}:{}", self.kind.as_str(), self.tx_count))
    }

    /// Return event-scheduled user indices for a block slot, if this workload has events.
    pub fn tx_arrival_user_indices_for_slot(
        &self,
        slot: u64,
        block_time_ms: u64,
    ) -> Option<Vec<usize>> {
        if self.events.is_empty() {
            return None;
        }
        let start = slot.saturating_mul(block_time_ms);
        let end = slot.saturating_add(1).saturating_mul(block_time_ms);
        Some(
            self.events
                .iter()
                .filter(|event| {
                    event.kind == WorkloadEventKind::TxArrival
                        && event.at_ms >= start
                        && event.at_ms < end
                })
                .filter_map(|event| event.user_index)
                .collect(),
        )
    }
}

fn workload_has_local_stage_events(events: &[ScheduledEvent]) -> bool {
    events.iter().any(|event| {
        matches!(
            event.kind,
            WorkloadEventKind::ProofReady
                | WorkloadEventKind::VerifyReady
                | WorkloadEventKind::ChainEventReady
                | WorkloadEventKind::ReplayInput
        )
    })
}

fn workload_events_by_slot(
    events: &[ScheduledEvent],
    block_time_ms: u64,
) -> HashMap<u64, Vec<ScheduledEvent>> {
    let mut by_slot: HashMap<u64, Vec<ScheduledEvent>> = HashMap::new();
    for event in ClockDriver::new(ClockMode::Virtual, events.to_vec()).drain_virtual() {
        if let Some(slot) = local_workload_event_slot(&event, block_time_ms) {
            by_slot.entry(slot).or_default().push(event);
        }
    }
    by_slot
}

fn local_workload_event_slot(event: &ScheduledEvent, block_time_ms: u64) -> Option<u64> {
    if matches!(
        event.kind,
        WorkloadEventKind::BlockSlot | WorkloadEventKind::ChainEventReady
    ) {
        return event
            .block_number
            .map(|block_number| block_number.saturating_sub(1));
    }
    (block_time_ms > 0).then_some(event.at_ms / block_time_ms)
}

/// Scenario execution report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScenarioReport {
    /// Scenario identifier.
    pub scenario: String,
    /// Workload label.
    pub workload: String,
    /// Scenario status.
    pub status: String,
    /// Timed steps.
    pub steps: Vec<StepMeasurement>,
}

/// Scenario state machine boundary.
#[async_trait]
pub trait Scenario: Send {
    /// Scenario identifier.
    fn id(&self) -> &'static str;

    /// Run the scenario.
    async fn run(
        &mut self,
        runtime: &mut HarnessRuntime,
        workload: Workload,
    ) -> HarnessResult<ScenarioReport>;
}

/// Virtual stream clock mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalStreamClockMode {
    /// Advance logical blocks without wall-clock sleeping.
    Virtual,
    /// Pace synthetic blocks using wall-clock sleeps.
    Realtime,
}

impl LocalStreamClockMode {
    /// Stable clock label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Virtual => "virtual",
            Self::Realtime => "realtime",
        }
    }
}

/// Local synthetic base-fee schedule policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalBaseFeePolicy {
    /// Carry the parent base fee into each projected block.
    Constant,
    /// Deterministic bounded schedule for local filtering tests.
    Schedule,
}

impl LocalBaseFeePolicy {
    /// Stable policy label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Constant => "constant",
            Self::Schedule => "schedule",
        }
    }
}

/// Local builder inclusion policy over encrypted candidates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LocalBuilderPolicy {
    /// Deterministic candidate sequence order.
    Fifo,
    /// Public max-fee, then priority-fee, descending.
    FeeDesc,
    /// Include no candidates.
    None,
}

impl LocalBuilderPolicy {
    /// Stable policy label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Fifo => "fifo",
            Self::FeeDesc => "fee-desc",
            Self::None => "none",
        }
    }

    /// Select encrypted candidates using only public candidate fields.
    pub fn select(
        self,
        candidates: &[EncryptedInclusionCandidate],
        capacity: usize,
    ) -> Vec<EncryptedInclusionCandidate> {
        if capacity == 0 || matches!(self, Self::None) {
            return Vec::new();
        }
        let mut selected = candidates.to_vec();
        match self {
            Self::Fifo => selected.sort_by(candidate_fifo_cmp),
            Self::FeeDesc => selected.sort_by(|a, b| {
                b.public_meta
                    .max_fee_per_gas
                    .cmp(&a.public_meta.max_fee_per_gas)
                    .then_with(|| {
                        b.public_meta
                            .max_priority_fee_per_gas
                            .cmp(&a.public_meta.max_priority_fee_per_gas)
                    })
                    .then_with(|| candidate_fifo_cmp(a, b))
            }),
            Self::None => {}
        }
        selected.truncate(capacity);
        selected
    }
}

fn candidate_fifo_cmp(
    a: &EncryptedInclusionCandidate,
    b: &EncryptedInclusionCandidate,
) -> std::cmp::Ordering {
    a.candidate_sequence
        .cmp(&b.candidate_sequence)
        .then_with(|| a.nullifier.as_ref().cmp(b.nullifier.as_ref()))
}

/// Local synthetic stream configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalStreamConfig {
    /// Number of synthetic block slots to produce after the initial event.
    pub blocks: u64,
    /// Maximum newly scheduled user transactions per block.
    pub txs_per_block: usize,
    /// Maximum encrypted candidates included in one synthetic block.
    pub builder_capacity: usize,
    /// Per-user pending cap.
    pub max_in_flight_per_user: usize,
    /// Builder policy.
    pub inclusion_policy: LocalBuilderPolicy,
    /// Clock mode.
    pub clock: LocalStreamClockMode,
    /// Logical block-time increment in milliseconds.
    pub block_time_ms: u64,
    /// Base-fee schedule policy.
    pub base_fee_policy: LocalBaseFeePolicy,
    /// Determinism seed consumed by local scheduling/encryption choices.
    pub seed: u64,
}

impl Default for LocalStreamConfig {
    fn default() -> Self {
        Self {
            blocks: 1,
            txs_per_block: 1,
            builder_capacity: 1,
            max_in_flight_per_user: 1,
            inclusion_policy: LocalBuilderPolicy::Fifo,
            clock: LocalStreamClockMode::Virtual,
            block_time_ms: 12_000,
            base_fee_policy: LocalBaseFeePolicy::Constant,
            seed: 0,
        }
    }
}

impl LocalStreamConfig {
    /// Validate stream configuration.
    pub fn validate(&self) -> HarnessResult<()> {
        if self.blocks == 0 {
            return Err(HarnessError::InvalidConfig(
                "local stream requires blocks > 0".into(),
            ));
        }
        if self.max_in_flight_per_user == 0 {
            return Err(HarnessError::InvalidConfig(
                "local stream requires max_in_flight_per_user > 0".into(),
            ));
        }
        if self.block_time_ms == 0 {
            return Err(HarnessError::InvalidConfig(
                "local stream requires block_time_ms > 0".into(),
            ));
        }
        Ok(())
    }

    /// Block timestamp increment used by second-granularity synthetic blocks.
    pub fn block_timestamp_increment_secs(&self) -> HarnessResult<u64> {
        self.block_time_ms
            .checked_add(999)
            .map(|millis| millis / 1_000)
            .ok_or_else(|| {
                HarnessError::InvalidConfig("local stream block_time_ms overflow".into())
            })
    }

    fn next_base_fee(&self, parent_base_fee: U256, slot: u64) -> U256 {
        match self.base_fee_policy {
            LocalBaseFeePolicy::Constant => parent_base_fee,
            LocalBaseFeePolicy::Schedule => {
                if slot.is_multiple_of(2) {
                    parent_base_fee.saturating_add(U256::from(1))
                } else {
                    parent_base_fee.saturating_sub(U256::from(1))
                }
            }
        }
    }
}

/// Local synthetic encrypted-candidate stream scenario.
#[derive(Debug, Clone)]
pub struct LocalStreamScenario {
    /// Stream configuration.
    pub config: LocalStreamConfig,
    scheduler_cursor: usize,
}

impl LocalStreamScenario {
    /// Create a local stream scenario.
    pub fn new(config: LocalStreamConfig) -> Self {
        Self {
            config,
            scheduler_cursor: 0,
        }
    }

    fn schedule_user_indices(&mut self, users: &[crate::HarnessUser]) -> Vec<usize> {
        self.schedule_user_indices_with_limit(users, self.config.txs_per_block)
    }

    fn schedule_user_indices_with_limit(
        &mut self,
        users: &[crate::HarnessUser],
        tx_limit: usize,
    ) -> Vec<usize> {
        if users.is_empty() || tx_limit == 0 {
            return Vec::new();
        }
        let mut selected = Vec::new();
        let mut examined = 0usize;
        while examined < users.len() && selected.len() < tx_limit {
            let index = (self.scheduler_cursor + examined) % users.len();
            if users[index].has_pending_capacity(self.config.max_in_flight_per_user) {
                selected.push(index);
            }
            examined += 1;
        }
        self.scheduler_cursor = (self.scheduler_cursor + examined) % users.len();
        selected
    }

    fn schedule_requested_user_indices(
        &mut self,
        users: &[crate::HarnessUser],
        requested: &[usize],
    ) -> Vec<usize> {
        if users.is_empty() || requested.is_empty() {
            return Vec::new();
        }
        requested
            .iter()
            .copied()
            .filter(|index| {
                users.get(*index).is_some_and(|user| {
                    user.has_pending_capacity(self.config.max_in_flight_per_user)
                })
            })
            .collect()
    }
}

/// Adversarial local synthetic workload configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdversarialConfig {
    /// Logical block time used for artifact labels.
    pub block_time_ms: u64,
    /// Determinism seed consumed by local encryption choices.
    pub seed: u64,
    /// Independent adversarial control rounds to execute in one burst window.
    pub rounds: usize,
    /// Include multi-actor fee and stale-anchor negative controls.
    pub extended_negative_mix: bool,
}

impl Default for AdversarialConfig {
    fn default() -> Self {
        Self {
            block_time_ms: 12_000,
            seed: 0,
            rounds: 1,
            extended_negative_mix: false,
        }
    }
}

impl AdversarialConfig {
    /// Validate adversarial configuration.
    pub fn validate(&self) -> HarnessResult<()> {
        if self.block_time_ms == 0 {
            return Err(HarnessError::InvalidConfig(
                "adversarial scenario requires block_time_ms > 0".into(),
            ));
        }
        if self.rounds == 0 {
            return Err(HarnessError::InvalidConfig(
                "adversarial scenario requires rounds > 0".into(),
            ));
        }
        self.required_user_count()?;
        if self.extended_negative_mix && self.block_time_ms < 1_000 {
            return Err(HarnessError::InvalidConfig(
                "extended adversarial scenario requires block_time_ms >= 1000".into(),
            ));
        }
        Ok(())
    }

    fn block_time_secs(&self) -> u64 {
        self.block_time_ms.div_ceil(1_000)
    }

    fn controls_per_round(&self) -> usize {
        if self.extended_negative_mix { 7 } else { 2 }
    }

    fn users_per_round(&self) -> usize {
        if self.extended_negative_mix { 3 } else { 1 }
    }

    fn required_user_count(&self) -> HarnessResult<usize> {
        self.rounds
            .checked_mul(self.users_per_round())
            .ok_or_else(|| {
                HarnessError::InvalidConfig("adversarial round user count overflow".into())
            })
    }

    fn user_base_index(&self, round: usize) -> HarnessResult<usize> {
        round.checked_mul(self.users_per_round()).ok_or_else(|| {
            HarnessError::InvalidConfig("adversarial round user index overflow".into())
        })
    }

    fn round_seed(&self, round: usize) -> HarnessResult<u64> {
        let round = u64::try_from(round)
            .map_err(|_| HarnessError::InvalidConfig("adversarial round index overflow".into()))?;
        Ok(self.seed ^ round.wrapping_mul(0x9E37_79B9_7F4A_7C15))
    }
}

/// Local adversarial negative-path scenario.
#[derive(Debug, Clone)]
pub struct AdversarialScenario {
    /// Scenario configuration.
    pub config: AdversarialConfig,
}

impl AdversarialScenario {
    /// Create an adversarial scenario.
    pub fn new(config: AdversarialConfig) -> Self {
        Self { config }
    }
}

/// Retention/reorg local synthetic workload configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionConfig {
    /// Logical block time used for injected canonical blocks.
    pub block_time_ms: u64,
    /// Determinism seed consumed by local encryption choices.
    pub seed: u64,
    /// Confirmed-nullifier artifacts per injected canonical block.
    pub confirmed_batch_size: usize,
    /// Number of synthetic canonical blocks removed and replaced by the reorg.
    pub reorg_depth_blocks: u64,
    /// Source kind used for the control nullifier confirmation.
    #[serde(default)]
    pub confirmation_kind: RetentionConfirmationKind,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            block_time_ms: 12_000,
            seed: 0,
            confirmed_batch_size: 1,
            reorg_depth_blocks: 1,
            confirmation_kind: RetentionConfirmationKind::EncryptedEnvelope,
        }
    }
}

impl RetentionConfig {
    /// Validate retention configuration.
    pub fn validate(&self) -> HarnessResult<()> {
        if self.block_time_ms == 0 {
            return Err(HarnessError::InvalidConfig(
                "retention scenario requires block_time_ms > 0".into(),
            ));
        }
        if self.confirmed_batch_size == 0 {
            return Err(HarnessError::InvalidConfig(
                "retention scenario requires confirmed_batch_size > 0".into(),
            ));
        }
        if self.reorg_depth_blocks == 0 {
            return Err(HarnessError::InvalidConfig(
                "retention scenario requires reorg_depth_blocks > 0".into(),
            ));
        }
        Ok(())
    }

    fn block_time_secs(&self) -> u64 {
        self.block_time_ms.div_ceil(1_000)
    }
}

/// Confirmation source kind for the retention/reorg control artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum RetentionConfirmationKind {
    /// Confirm the control nullifier with an encrypted-envelope artifact.
    #[default]
    EncryptedEnvelope,
    /// Confirm the control nullifier with a plaintext-DLEQ artifact.
    PlaintextDleq,
}

impl RetentionConfirmationKind {
    /// Stable command/artifact label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EncryptedEnvelope => "encrypted-envelope",
            Self::PlaintextDleq => "plaintext-dleq",
        }
    }
}

/// Local confirmed-nullifier retention and reorg scenario.
#[derive(Debug, Clone)]
pub struct RetentionScenario {
    /// Scenario configuration.
    pub config: RetentionConfig,
}

impl RetentionScenario {
    /// Create a retention/reorg scenario.
    pub fn new(config: RetentionConfig) -> Self {
        Self { config }
    }
}

/// Read-only Reth/live canonical observation configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RethLiveConfig {
    /// Number of canonical Reth events to observe.
    pub block_count: u64,
}

impl Default for RethLiveConfig {
    fn default() -> Self {
        Self { block_count: 1 }
    }
}

impl RethLiveConfig {
    /// Validate Reth/live scenario configuration.
    pub fn validate(&self) -> HarnessResult<()> {
        if self.block_count == 0 {
            return Err(HarnessError::InvalidConfig(
                "reth-live scenario requires block_count > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Read-only Reth/live canonical block observation scenario.
#[derive(Debug, Clone)]
pub struct RethLiveScenario {
    /// Scenario configuration.
    pub config: RethLiveConfig,
}

impl RethLiveScenario {
    /// Create a Reth/live scenario.
    pub fn new(config: RethLiveConfig) -> Self {
        Self { config }
    }
}

#[async_trait]
impl Scenario for RethLiveScenario {
    fn id(&self) -> &'static str {
        "reth-live"
    }

    async fn run(
        &mut self,
        runtime: &mut HarnessRuntime,
        workload: Workload,
    ) -> HarnessResult<ScenarioReport> {
        self.config.validate()?;
        if runtime.backend.kind() != ChainBackendKind::Reth {
            return Err(HarnessError::InvalidConfig(
                "reth-live scenario requires the reth backend".into(),
            ));
        }

        let mut steps = Vec::with_capacity(self.config.block_count as usize);
        for _ in 0..self.config.block_count {
            let started = Instant::now();
            let event = runtime.observe_next_event().await?;
            let ChainEvent::NewBlock(block) = event else {
                return Err(HarnessError::ScenarioAssertion(
                    "reth-live finite event source emitted a reorg; canonical header observation expects new-block events"
                        .into(),
                ));
            };
            steps.push(StepMeasurement::ok(
                format!("observe-reth-block-{}", block.block.number),
                format!("observe Reth canonical block {}", block.block.number),
                started.elapsed(),
            ));
            if block.confirmed_nullifier_artifacts.is_empty() {
                continue;
            }
            return Err(HarnessError::ScenarioAssertion(format!(
                "reth-live block {} carried confirmed nullifier artifacts, but no audited Reth extractor is wired in this scenario",
                block.block.number
            )));
        }

        Ok(ScenarioReport {
            scenario: self.id().into(),
            workload: workload.label(),
            status: "completed".into(),
            steps,
        })
    }
}

#[async_trait]
impl Scenario for RetentionScenario {
    fn id(&self) -> &'static str {
        "retention"
    }

    async fn run(
        &mut self,
        runtime: &mut HarnessRuntime,
        workload: Workload,
    ) -> HarnessResult<ScenarioReport> {
        if runtime.users.is_empty() {
            return Err(HarnessError::InvalidConfig(
                "retention scenario requires at least one harness user".into(),
            ));
        }
        self.config.validate()?;

        let workload_label = workload.label();
        let mut steps = Vec::new();
        let domain = runtime.domain();
        let manifest = runtime.prover.manifest().clone();
        let client_config = ClientConfig::new(
            domain.clone(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );

        let started = Instant::now();
        let initial_event = runtime.observe_next_event().await?;
        let ChainEvent::NewBlock(initial_block) = initial_event else {
            return Err(HarnessError::ScenarioAssertion(
                "retention scenario requires an initial block".into(),
            ));
        };
        steps.push(StepMeasurement::ok(
            "observe-initial-block",
            "observe initial canonical block",
            started.elapsed(),
        ));

        let anchor = initial_block.block.anchor();
        let anchor_state = runtime
            .backend
            .account_state_at_anchor(runtime.users[0].address, anchor)
            .await?;
        let Some(prepared) = prepare_adversarial_user_tx(
            runtime,
            &client_config,
            AdversarialPrepareRequest::new(
                anchor,
                anchor_state,
                0,
                format!("{workload_label}:retention-control"),
                self.config.seed,
                true,
            ),
        )
        .await?
        else {
            return Err(HarnessError::ScenarioAssertion(
                "retention source exhausted before control tx".into(),
            ));
        };
        record_adversarial_tx(runtime, &prepared, "prepared", "ok");
        runtime.recorder.record_witness(WitnessLifecycleRecord {
            user_label: prepared.user_label.clone(),
            nullifier: prepared.prepared.envelope.nullifier(),
            privacy_class: "restricted-diagnostic".into(),
            witness_report: prepared.prepared.witness_report.clone(),
            prover_report: prepared.prepared.prover_report.clone(),
        });

        let started = Instant::now();
        match runtime
            .pool
            .submit(TransactionOrigin::Local, prepared.prepared.envelope.clone())
            .await
        {
            Ok(SubmitResult::Verified) => {
                record_adversarial_tx(runtime, &prepared, "submitted", "ok");
            }
            Ok(other) => {
                return Err(HarnessError::ScenarioAssertion(format!(
                    "retention control tx had unexpected submit result {other:?}"
                )));
            }
            Err(err) => return Err(err.into()),
        }
        steps.push(StepMeasurement::ok(
            "submit-retention-control",
            "submit retention control tx",
            started.elapsed(),
        ));

        let old_block = injected_child_block(&initial_block.block, 0x51, &self.config)?;
        let candidates_before_confirmation = runtime.encrypted_inclusion_candidates()?;
        if candidates_before_confirmation.len() != 1 {
            return Err(HarnessError::ScenarioAssertion(format!(
                "retention control expected exactly one encrypted candidate before confirmation, got {}",
                candidates_before_confirmation.len()
            )));
        }
        runtime.recorder.record_inclusion_candidate_surface(
            old_block.number,
            &candidates_before_confirmation,
            &candidates_before_confirmation,
            None,
        );
        let pool_size_before_confirmation = runtime.pool.stats().verified_count;
        let old_artifact = retention_control_artifact(
            &domain,
            &manifest.commitment_suite_id,
            &manifest.nullifier_h2c_suite_id,
            prepared.prepared.envelope.nullifier(),
            prepared.prepared.envelope.tx_commit(),
            runtime.users[0].address,
            self.config.confirmation_kind,
        )?;
        let old_artifacts = retention_confirmed_batch(
            &domain,
            &manifest.commitment_suite_id,
            &manifest.nullifier_h2c_suite_id,
            Some(old_artifact),
            self.config.confirmed_batch_size,
            1_000_000,
        );
        let old_event = NewBlockEvent {
            block: old_block.clone(),
            confirmed_nullifier_artifacts: old_artifacts,
        };
        let mut old_events = vec![old_event.clone()];
        let started = Instant::now();
        apply_injected_chain_event(
            runtime,
            ChainEvent::NewBlock(old_event.clone()),
            "local-synthetic-retention-injection",
        )?;
        let candidates_after_confirmation = runtime.encrypted_inclusion_candidates()?;
        if !candidates_after_confirmation.is_empty() {
            return Err(HarnessError::ScenarioAssertion(format!(
                "retention confirmation did not remove candidate from pool, remaining={}",
                candidates_after_confirmation.len()
            )));
        }
        steps.push(StepMeasurement::ok(
            "apply-confirmation-block",
            "apply confirmed-nullifier block",
            started.elapsed(),
        ));
        runtime.recorder.record_inclusion(InclusionRecord {
            privacy_class: "builder-visible-simulation".into(),
            block_number: old_block.number,
            block_hash: old_block.hash,
            nullifier: prepared.prepared.envelope.nullifier(),
            tx_commit: prepared.prepared.envelope.tx_commit(),
            ciphertext_commitment: prepared.prepared.envelope.ciphertext_commitment(),
            inclusion_policy: "retention-confirmation-injection".into(),
            confirmation_artifact_hash: old_event.confirmed_nullifier_artifacts[0].artifact_hash(),
        });
        runtime.recorder.record_filtering(FilteringRecord {
            privacy_class: "stream-metrics".into(),
            source: "local-synthetic-retention-injection".into(),
            confirmation_block_number: old_block.number,
            confirmation_block_hash: old_block.hash,
            confirmed_artifacts: old_event.confirmed_nullifier_artifacts.clone(),
            candidate_count_before: candidates_before_confirmation.len(),
            candidate_count_after: candidates_after_confirmation.len(),
            pool_size_before: pool_size_before_confirmation,
            pool_size_after: runtime.pool.stats().verified_count,
        });
        runtime.recorder.record_pool_metrics(PoolMetricsRecord {
            privacy_class: "stream-metrics".into(),
            block_number: old_block.number,
            verified_count: runtime.pool.stats().verified_count,
            candidate_count: candidates_after_confirmation.len(),
            opened_valid_count: 0,
            confirmed_applied_count: old_event.confirmed_nullifier_artifacts.len(),
            rejected_count: 0,
            expired_count: 0,
            replacement_count: 0,
            verifier_queue: runtime.verifier_queue_snapshot(),
        });
        record_verifier_queue_measurements(runtime, old_block.number);

        let started = Instant::now();
        match runtime
            .pool
            .submit(TransactionOrigin::Local, prepared.prepared.envelope.clone())
            .await
        {
            Ok(result) => {
                return Err(HarnessError::ScenarioAssertion(format!(
                    "confirmed nullifier was not rejected before reorg: {result:?}"
                )));
            }
            Err(err) => {
                record_adversarial_tx(runtime, &prepared, "submitted", "confirmed-rejected");
                runtime.recorder.record_error(ErrorRecord::new(
                    old_block.number,
                    0,
                    "submit",
                    "expected-failure",
                    Some(prepared.user_label.clone()),
                    err.to_string(),
                ));
            }
        }
        steps.push(StepMeasurement::ok(
            "reject-confirmed-nullifier",
            "reject retained confirmed nullifier",
            started.elapsed(),
        ));

        let started = Instant::now();
        let mut old_head = old_block.clone();
        for depth_index in 1..self.config.reorg_depth_blocks {
            let next_old_block = injected_child_block(
                &old_head,
                0x51u8.wrapping_add(depth_index as u8),
                &self.config,
            )?;
            let confirmed_nullifier_artifacts = retention_confirmed_batch(
                &domain,
                &manifest.commitment_suite_id,
                &manifest.nullifier_h2c_suite_id,
                None,
                self.config.confirmed_batch_size,
                2_000_000u64.saturating_add(
                    depth_index.saturating_mul(self.config.confirmed_batch_size as u64),
                ),
            );
            let event = NewBlockEvent {
                block: next_old_block.clone(),
                confirmed_nullifier_artifacts,
            };
            apply_injected_chain_event(
                runtime,
                ChainEvent::NewBlock(event.clone()),
                "local-synthetic-retention-depth",
            )?;
            runtime.recorder.record_pool_metrics(PoolMetricsRecord {
                privacy_class: "stream-metrics".into(),
                block_number: next_old_block.number,
                verified_count: runtime.pool.stats().verified_count,
                candidate_count: runtime.encrypted_inclusion_candidates()?.len(),
                opened_valid_count: 0,
                confirmed_applied_count: event.confirmed_nullifier_artifacts.len(),
                rejected_count: 0,
                expired_count: 0,
                replacement_count: 0,
                verifier_queue: runtime.verifier_queue_snapshot(),
            });
            record_verifier_queue_measurements(runtime, next_old_block.number);
            old_head = next_old_block;
            old_events.push(event);
        }
        steps.push(StepMeasurement::ok(
            "apply-retention-depth-blocks",
            "apply additional confirmed-nullifier retention depth blocks",
            started.elapsed(),
        ));

        let new_block = BlockInfo::new(
            old_block.number,
            B256::repeat_byte(0x52),
            B256::repeat_byte(0xD2),
            initial_block.block.hash,
            old_block.timestamp,
            old_block.base_fee_per_gas,
        );
        let mut new_events = Vec::new();
        let mut new_head = new_block;
        for depth_index in 0..self.config.reorg_depth_blocks {
            if depth_index > 0 {
                new_head = injected_child_block(
                    &new_head,
                    0x72u8.wrapping_add(depth_index as u8),
                    &self.config,
                )?;
            }
            let confirmed_nullifier_artifacts = retention_confirmed_batch(
                &domain,
                &manifest.commitment_suite_id,
                &manifest.nullifier_h2c_suite_id,
                None,
                self.config.confirmed_batch_size,
                10_000_000u64.saturating_add(
                    depth_index.saturating_mul(self.config.confirmed_batch_size as u64),
                ),
            );
            new_events.push(NewBlockEvent {
                block: new_head.clone(),
                confirmed_nullifier_artifacts,
            });
        }
        let reorg_event = ReorgEvent {
            split_block: initial_block.block.number,
            removed: old_events,
            added: new_events,
        };
        let started = Instant::now();
        apply_injected_chain_event(
            runtime,
            ChainEvent::Reorg(reorg_event),
            "local-synthetic-retention-reorg",
        )?;
        steps.push(StepMeasurement::ok(
            "apply-retention-reorg",
            "roll back old confirmation and apply replacement block",
            started.elapsed(),
        ));

        let started = Instant::now();
        match runtime
            .pool
            .submit(TransactionOrigin::Local, prepared.prepared.envelope.clone())
            .await
        {
            Ok(SubmitResult::Verified) => {
                record_adversarial_tx(runtime, &prepared, "submitted", "post-reorg-readmit-ok");
            }
            Ok(result) => {
                return Err(HarnessError::ScenarioAssertion(format!(
                    "post-reorg readmission had unexpected result {result:?}"
                )));
            }
            Err(err) => return Err(err.into()),
        }
        steps.push(StepMeasurement::ok(
            "readmit-after-reorg",
            "readmit nullifier after reorg rollback",
            started.elapsed(),
        ));

        let candidates = runtime.encrypted_inclusion_candidates()?;
        runtime
            .recorder
            .record_inclusion_candidates(new_head.number + 1, &candidates);
        runtime.recorder.record_block(BlockLifecycleRecord {
            privacy_class: "stream-metrics".into(),
            block_number: new_head.number,
            block_hash: new_head.hash,
            parent_hash: new_head.parent_hash,
            state_root: new_head.state_root,
            timestamp: new_head.timestamp,
            base_fee_per_gas: new_head.base_fee_per_gas,
            scheduled_count: 1,
            prepared_count: 1,
            submitted_count: 1,
            opened_count: 0,
            candidate_count: candidates.len(),
            included_count: 0,
            confirmed_count: self.config.confirmed_batch_size,
            pool_size_after: runtime.pool.stats().verified_count,
            projection_mode: "retention-reorg-no-projection".into(),
        });
        runtime.recorder.record_pool_metrics(PoolMetricsRecord {
            privacy_class: "stream-metrics".into(),
            block_number: new_head.number,
            verified_count: runtime.pool.stats().verified_count,
            candidate_count: candidates.len(),
            opened_valid_count: 0,
            confirmed_applied_count: self.config.confirmed_batch_size,
            rejected_count: 1,
            expired_count: 0,
            replacement_count: 0,
            verifier_queue: runtime.verifier_queue_snapshot(),
        });
        record_verifier_queue_measurements(runtime, new_head.number);

        Ok(ScenarioReport {
            scenario: self.id().into(),
            workload: workload_label,
            status: "completed".into(),
            steps,
        })
    }
}

#[async_trait]
impl Scenario for AdversarialScenario {
    fn id(&self) -> &'static str {
        "adversarial"
    }

    async fn run(
        &mut self,
        runtime: &mut HarnessRuntime,
        workload: Workload,
    ) -> HarnessResult<ScenarioReport> {
        if runtime.users.is_empty() {
            return Err(HarnessError::InvalidConfig(
                "adversarial scenario requires at least one harness user".into(),
            ));
        }
        self.config.validate()?;
        let required_users = self.config.required_user_count()?;
        if runtime.users.len() < required_users {
            return Err(HarnessError::InvalidConfig(format!(
                "adversarial scenario with rounds={} and extended_negative_mix={} requires at least {} generated users, got {}",
                self.config.rounds,
                self.config.extended_negative_mix,
                required_users,
                runtime.users.len()
            )));
        }

        let workload_label = workload.label();
        let mut steps = Vec::new();
        let domain = runtime.domain();
        let manifest = runtime.prover.manifest().clone();
        let client_config = ClientConfig::new(
            domain.clone(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );

        let started = Instant::now();
        let initial_event = runtime.observe_next_event().await?;
        let ChainEvent::NewBlock(initial_block) = initial_event else {
            return Err(HarnessError::ScenarioAssertion(
                "adversarial scenario requires an initial block".into(),
            ));
        };
        steps.push(StepMeasurement::ok(
            "observe-initial-block",
            "observe initial canonical block",
            started.elapsed(),
        ));

        let anchor = initial_block.block.anchor();
        let target_block_number = initial_block.block.number.checked_add(1).ok_or_else(|| {
            HarnessError::ScenarioAssertion("adversarial block number overflow".into())
        })?;
        let mut prepared_count = 0usize;
        let mut submitted_count = 0usize;
        let mut rejected_count = 0usize;
        let mut scheduled_count = 0usize;
        let mut stale_anchor_negatives = Vec::new();

        for round in 0..self.config.rounds {
            let outcome = execute_adversarial_round(
                runtime,
                &client_config,
                &manifest,
                &workload_label,
                &self.config,
                anchor,
                target_block_number,
                round,
            )
            .await?;
            scheduled_count += outcome.scheduled_count;
            prepared_count += outcome.prepared_count;
            submitted_count += outcome.submitted_count;
            rejected_count += outcome.rejected_count;
            steps.extend(outcome.steps);
            if let Some(stale) = outcome.stale_anchor_negative {
                stale_anchor_negatives.push(stale);
            }
        }

        let started = Instant::now();
        let candidates = runtime.encrypted_inclusion_candidates()?;
        runtime
            .recorder
            .record_inclusion_candidates(target_block_number, &candidates);
        let diagnostics = runtime.opened_payload_diagnostics()?;
        runtime
            .recorder
            .record_opened_payload_diagnostics("adversarial-after-invalid-opening", &diagnostics);
        if !diagnostics.is_empty() {
            return Err(HarnessError::ScenarioAssertion(
                "invalid opening polluted opened-payload diagnostics".into(),
            ));
        }
        steps.push(StepMeasurement::ok(
            "candidate-pollution-check",
            "check invalid workload does not expose decrypted payload diagnostics",
            started.elapsed(),
        ));

        let stale_head = if stale_anchor_negatives.is_empty() {
            None
        } else {
            let started = Instant::now();
            let head = advance_adversarial_chain_past_anchor_window(
                runtime,
                &initial_block.block,
                &self.config,
            )?;
            steps.push(StepMeasurement::ok(
                "advance-past-anchor-window",
                "advance local chain past adversarial anchor freshness window",
                started.elapsed(),
            ));

            for stale in stale_anchor_negatives {
                let started = Instant::now();
                match runtime
                    .pool
                    .submit(TransactionOrigin::Local, stale.tx.prepared.envelope.clone())
                    .await
                {
                    Ok(result) => {
                        return Err(HarnessError::ScenarioAssertion(format!(
                            "stale-anchor adversarial tx was not rejected: {result:?}"
                        )));
                    }
                    Err(err) => {
                        record_adversarial_tx(runtime, &stale.tx, "submitted", "expected-failure");
                        runtime.recorder.record_error(ErrorRecord::new(
                            head.number,
                            stale.slot,
                            "submit",
                            "expected-failure",
                            Some(stale.tx.user_label.clone()),
                            err.to_string(),
                        ));
                        rejected_count += 1;
                    }
                }
                steps.push(StepMeasurement::ok(
                    format!("round-{}-reject-stale-anchor", stale.round),
                    "reject transaction whose leaf anchor left the freshness window",
                    started.elapsed(),
                ));
            }
            Some(head)
        };

        let filtering_block = if stale_head.is_some() {
            let timestamp = initial_block
                .block
                .timestamp
                .checked_add(self.config.block_time_secs())
                .ok_or_else(|| {
                    HarnessError::ScenarioAssertion(
                        "adversarial filtering block timestamp overflow".into(),
                    )
                })?;
            BlockInfo::new(
                target_block_number,
                adversarial_block_hash(b"ghostpool-harness/adversarial-block", target_block_number),
                adversarial_block_hash(b"ghostpool-harness/adversarial-state", target_block_number),
                initial_block.block.hash,
                timestamp,
                initial_block.block.base_fee_per_gas,
            )
        } else {
            initial_block.block.clone()
        };

        let pool_size_after = runtime.pool.stats().verified_count;
        runtime.recorder.record_block(BlockLifecycleRecord {
            privacy_class: "stream-metrics".into(),
            block_number: filtering_block.number,
            block_hash: filtering_block.hash,
            parent_hash: filtering_block.parent_hash,
            state_root: filtering_block.state_root,
            timestamp: filtering_block.timestamp,
            base_fee_per_gas: filtering_block.base_fee_per_gas,
            scheduled_count,
            prepared_count,
            submitted_count,
            opened_count: 0,
            candidate_count: candidates.len(),
            included_count: 0,
            confirmed_count: 0,
            pool_size_after,
            projection_mode: "adversarial-no-projection".into(),
        });
        runtime.recorder.record_pool_metrics(PoolMetricsRecord {
            privacy_class: "stream-metrics".into(),
            block_number: filtering_block.number,
            verified_count: pool_size_after,
            candidate_count: candidates.len(),
            opened_valid_count: 0,
            confirmed_applied_count: 0,
            rejected_count,
            expired_count: 0,
            replacement_count: 0,
            verifier_queue: runtime.verifier_queue_snapshot(),
        });
        record_verifier_queue_measurements(runtime, target_block_number);
        if let Some(head) = stale_head {
            runtime.recorder.record_pool_metrics(PoolMetricsRecord {
                privacy_class: "stream-metrics".into(),
                block_number: head.number,
                verified_count: pool_size_after,
                candidate_count: runtime.encrypted_inclusion_candidates()?.len(),
                opened_valid_count: 0,
                confirmed_applied_count: 0,
                rejected_count,
                expired_count: 0,
                replacement_count: 0,
                verifier_queue: runtime.verifier_queue_snapshot(),
            });
            record_verifier_queue_measurements(runtime, head.number);
        }
        runtime.recorder.record_filtering(FilteringRecord {
            privacy_class: "stream-metrics".into(),
            source: "adversarial-negative-workload".into(),
            confirmation_block_number: filtering_block.number,
            confirmation_block_hash: filtering_block.hash,
            confirmed_artifacts: Vec::new(),
            candidate_count_before: candidates.len(),
            candidate_count_after: candidates.len(),
            pool_size_before: pool_size_after,
            pool_size_after,
        });

        Ok(ScenarioReport {
            scenario: self.id().into(),
            workload: workload_label,
            status: "completed".into(),
            steps,
        })
    }
}

struct AdversarialRoundOutcome {
    scheduled_count: usize,
    prepared_count: usize,
    submitted_count: usize,
    rejected_count: usize,
    stale_anchor_negative: Option<AdversarialStaleControl>,
    steps: Vec<StepMeasurement>,
}

struct AdversarialStaleControl {
    round: usize,
    slot: u64,
    tx: AdversarialPreparedTx,
}

#[derive(Debug)]
struct AdversarialPreparedTx {
    user_label: String,
    tx: TxSourceOutput,
    signed_tx_len: usize,
    prepared: PreparedEncryptedTransaction,
}

#[allow(clippy::too_many_arguments)]
async fn execute_adversarial_round(
    runtime: &mut HarnessRuntime,
    client_config: &ClientConfig,
    manifest: &ProofBackendManifest,
    workload_label: &str,
    config: &AdversarialConfig,
    anchor: ChainAnchor,
    target_block_number: u64,
    round: usize,
) -> HarnessResult<AdversarialRoundOutcome> {
    let slot = u64::try_from(round)
        .map_err(|_| HarnessError::InvalidConfig("adversarial round index overflow".into()))?;
    let user_base = config.user_base_index(round)?;
    let round_seed = config.round_seed(round)?;
    let round_label = format!("{workload_label}:round-{round}");
    let mut steps = Vec::new();
    let mut prepared_count = 0usize;
    let mut submitted_count = 0usize;
    let mut rejected_count = 0usize;

    let anchor_state = runtime
        .backend
        .account_state_at_anchor(runtime.users[user_base].address, anchor)
        .await?;

    let started = Instant::now();
    let Some(valid) = prepare_adversarial_user_tx(
        runtime,
        client_config,
        AdversarialPrepareRequest::new(
            anchor,
            anchor_state,
            user_base,
            format!("{round_label}:invalid-opening-control"),
            round_seed,
            true,
        ),
    )
    .await?
    else {
        return Err(HarnessError::ScenarioAssertion(format!(
            "adversarial source exhausted before round {round} valid control tx"
        )));
    };
    steps.push(StepMeasurement::ok(
        format!("round-{round}-prepare-valid-control"),
        "prepare valid encrypted control tx",
        started.elapsed(),
    ));
    record_adversarial_tx(runtime, &valid, "prepared", "ok");
    prepared_count += 1;
    runtime.recorder.record_witness(WitnessLifecycleRecord {
        user_label: valid.user_label.clone(),
        nullifier: valid.prepared.envelope.nullifier(),
        privacy_class: "restricted-diagnostic".into(),
        witness_report: valid.prepared.witness_report.clone(),
        prover_report: valid.prepared.prover_report.clone(),
    });

    let started = Instant::now();
    match runtime
        .pool
        .submit(TransactionOrigin::Local, valid.prepared.envelope.clone())
        .await
    {
        Ok(SubmitResult::Verified) => {
            record_adversarial_tx(runtime, &valid, "submitted", "ok");
            submitted_count += 1;
        }
        Ok(other) => {
            return Err(HarnessError::ScenarioAssertion(format!(
                "round {round} valid adversarial control tx had unexpected submit result {other:?}"
            )));
        }
        Err(err) => {
            runtime.recorder.record_error(ErrorRecord::new(
                target_block_number,
                slot,
                "submit",
                "invariant-failure",
                Some(valid.user_label.clone()),
                err.to_string(),
            ));
            return Err(err.into());
        }
    }
    steps.push(StepMeasurement::ok(
        format!("round-{round}-submit-valid-control"),
        "submit valid encrypted control tx",
        started.elapsed(),
    ));

    let started = Instant::now();
    let transcript = DecryptionTranscript::new(1, vec![0x02, 0x01, 101]);
    let state = runtime
        .apply_opening(
            &BadPayloadOpeningAdapter,
            valid.prepared.envelope.nullifier(),
            valid.prepared.envelope.tx_commit(),
            &transcript,
        )
        .await?;
    if !matches!(state, OpeningState::OpenedInvalidPayloadCommitment { .. }) {
        return Err(HarnessError::ScenarioAssertion(format!(
            "round {round} invalid opening produced unexpected state {state:?}"
        )));
    }
    runtime
        .recorder
        .record_opening(OpeningLifecycleRecord::from_state(
            valid.user_label.clone(),
            valid.prepared.envelope.nullifier(),
            valid.prepared.envelope.tx_commit(),
            transcript.scheme_id,
            transcript.hash(),
            &state,
        ));
    runtime.recorder.record_error(ErrorRecord::new(
        target_block_number,
        slot,
        "opening",
        "expected-failure",
        Some(valid.user_label.clone()),
        "opened-invalid-payload-commitment",
    ));
    rejected_count += 1;
    steps.push(StepMeasurement::ok(
        format!("round-{round}-apply-invalid-opening"),
        "apply invalid payload opening",
        started.elapsed(),
    ));

    let started = Instant::now();
    let Some(duplicate) = prepare_adversarial_user_tx(
        runtime,
        client_config,
        AdversarialPrepareRequest::new(
            anchor,
            anchor_state,
            user_base,
            format!("{round_label}:duplicate-nullifier"),
            round_seed ^ 0xA5A5,
            true,
        ),
    )
    .await?
    else {
        return Err(HarnessError::ScenarioAssertion(format!(
            "adversarial source exhausted before round {round} duplicate tx"
        )));
    };
    record_adversarial_tx(runtime, &duplicate, "prepared", "negative-control");
    prepared_count += 1;
    runtime.recorder.record_witness(WitnessLifecycleRecord {
        user_label: duplicate.user_label.clone(),
        nullifier: duplicate.prepared.envelope.nullifier(),
        privacy_class: "restricted-diagnostic".into(),
        witness_report: duplicate.prepared.witness_report.clone(),
        prover_report: duplicate.prepared.prover_report.clone(),
    });
    steps.push(StepMeasurement::ok(
        format!("round-{round}-prepare-duplicate-nullifier"),
        "prepare duplicate-nullifier negative control",
        started.elapsed(),
    ));

    let started = Instant::now();
    match runtime
        .pool
        .submit(
            TransactionOrigin::Local,
            duplicate.prepared.envelope.clone(),
        )
        .await
    {
        Ok(result) => {
            return Err(HarnessError::ScenarioAssertion(format!(
                "round {round} duplicate adversarial tx was not rejected: {result:?}"
            )));
        }
        Err(err) => {
            record_adversarial_tx(runtime, &duplicate, "submitted", "expected-failure");
            runtime.recorder.record_error(ErrorRecord::new(
                target_block_number,
                slot,
                "submit",
                "expected-failure",
                Some(duplicate.user_label.clone()),
                err.to_string(),
            ));
            rejected_count += 1;
        }
    }
    steps.push(StepMeasurement::ok(
        format!("round-{round}-reject-duplicate-nullifier"),
        "reject duplicate nullifier submission",
        started.elapsed(),
    ));

    let mut stale_anchor_negative = None;
    if config.extended_negative_mix {
        let started = Instant::now();
        let malformed_ciphertext = adversarial_prepared_with_envelope(
            &valid,
            envelope_with_malformed_ciphertext(&valid.prepared.envelope)?,
        );
        record_adversarial_tx(
            runtime,
            &malformed_ciphertext,
            "prepared",
            "negative-control",
        );
        prepared_count += 1;
        match runtime
            .pool
            .submit(
                TransactionOrigin::Local,
                malformed_ciphertext.prepared.envelope.clone(),
            )
            .await
        {
            Ok(result) => {
                return Err(HarnessError::ScenarioAssertion(format!(
                    "round {round} malformed-ciphertext adversarial tx was not rejected: {result:?}"
                )));
            }
            Err(err) => {
                record_adversarial_tx(
                    runtime,
                    &malformed_ciphertext,
                    "submitted",
                    "expected-failure",
                );
                runtime.recorder.record_error(ErrorRecord::new(
                    target_block_number,
                    slot,
                    "submit",
                    "expected-failure",
                    Some(malformed_ciphertext.user_label.clone()),
                    err.to_string(),
                ));
                rejected_count += 1;
            }
        }
        steps.push(StepMeasurement::ok(
            format!("round-{round}-reject-malformed-ciphertext"),
            "reject malformed ciphertext commitment",
            started.elapsed(),
        ));

        let underpriced_index = user_base + 1;
        let underpriced_address = runtime.users[underpriced_index].address;
        let underpriced_anchor_state = runtime
            .backend
            .account_state_at_anchor(underpriced_address, anchor)
            .await?;
        let underpriced_user_label = runtime.users[underpriced_index].label.clone();
        let started = Instant::now();
        match prepare_adversarial_user_tx(
            runtime,
            client_config,
            AdversarialPrepareRequest::new(
                anchor,
                underpriced_anchor_state,
                underpriced_index,
                format!("{round_label}:underpriced-fee-cap"),
                round_seed ^ 0x5151,
                true,
            ),
        )
        .await
        {
            Ok(Some(underpriced)) => {
                record_adversarial_tx(runtime, &underpriced, "prepared", "negative-control");
                prepared_count += 1;

                match runtime
                    .pool
                    .submit(
                        TransactionOrigin::Local,
                        underpriced.prepared.envelope.clone(),
                    )
                    .await
                {
                    Ok(result) => {
                        return Err(HarnessError::ScenarioAssertion(format!(
                            "round {round} underpriced adversarial tx was not rejected: {result:?}"
                        )));
                    }
                    Err(err) => {
                        record_adversarial_tx(
                            runtime,
                            &underpriced,
                            "submitted",
                            "expected-failure",
                        );
                        runtime.recorder.record_error(ErrorRecord::new(
                            target_block_number,
                            slot,
                            "submit",
                            "expected-failure",
                            Some(underpriced.user_label.clone()),
                            err.to_string(),
                        ));
                        rejected_count += 1;
                    }
                }
            }
            Ok(None) => {
                return Err(HarnessError::ScenarioAssertion(format!(
                    "adversarial source exhausted before round {round} underpriced tx"
                )));
            }
            Err(err) => {
                runtime.recorder.record_error(ErrorRecord::new(
                    target_block_number,
                    slot,
                    "prepare",
                    "expected-failure",
                    Some(underpriced_user_label),
                    err.to_string(),
                ));
                rejected_count += 1;
            }
        }
        steps.push(StepMeasurement::ok(
            format!("round-{round}-reject-underpriced-fee-cap"),
            "reject underpriced public fee cap",
            started.elapsed(),
        ));

        let forged_index = user_base + 2;
        let forged_underpriced_address = runtime.users[forged_index].address;
        let forged_underpriced_anchor_state = runtime
            .backend
            .account_state_at_anchor(forged_underpriced_address, anchor)
            .await?;
        let started = Instant::now();
        let Some(forged_underpriced_control) = prepare_adversarial_user_tx(
            runtime,
            client_config,
            AdversarialPrepareRequest::new(
                anchor,
                forged_underpriced_anchor_state,
                forged_index,
                format!("{round_label}:forged-underpriced-fee-cap"),
                round_seed ^ 0x6161,
                false,
            ),
        )
        .await?
        else {
            return Err(HarnessError::ScenarioAssertion(format!(
                "adversarial source exhausted before round {round} forged underpriced tx"
            )));
        };
        let forged_underpriced = adversarial_prepared_with_envelope(
            &forged_underpriced_control,
            envelope_with_underpriced_public_meta(
                &forged_underpriced_control.prepared.envelope,
                manifest,
            )?,
        );
        record_adversarial_tx(runtime, &forged_underpriced, "prepared", "negative-control");
        prepared_count += 1;
        match runtime
            .pool
            .submit(
                TransactionOrigin::Local,
                forged_underpriced.prepared.envelope.clone(),
            )
            .await
        {
            Ok(result) => {
                return Err(HarnessError::ScenarioAssertion(format!(
                    "round {round} forged-underpriced adversarial tx was not rejected: {result:?}"
                )));
            }
            Err(err) => {
                record_adversarial_tx(
                    runtime,
                    &forged_underpriced,
                    "submitted",
                    "expected-failure",
                );
                runtime.recorder.record_error(ErrorRecord::new(
                    target_block_number,
                    slot,
                    "submit",
                    "expected-failure",
                    Some(forged_underpriced.user_label.clone()),
                    err.to_string(),
                ));
                rejected_count += 1;
            }
        }
        steps.push(StepMeasurement::ok(
            format!("round-{round}-reject-forged-underpriced-fee-cap"),
            "reject forged underpriced public fee cap at admission",
            started.elapsed(),
        ));

        let proof_anchor_state = runtime
            .backend
            .account_state_at_anchor(runtime.users[forged_index].address, anchor)
            .await?;
        let started = Instant::now();
        let Some(proof_control) = prepare_adversarial_user_tx(
            runtime,
            client_config,
            AdversarialPrepareRequest::new(
                anchor,
                proof_anchor_state,
                forged_index,
                format!("{round_label}:invalid-proof"),
                round_seed ^ 0x7171,
                false,
            ),
        )
        .await?
        else {
            return Err(HarnessError::ScenarioAssertion(format!(
                "adversarial source exhausted before round {round} invalid-proof tx"
            )));
        };
        let invalid_proof = adversarial_prepared_with_envelope(
            &proof_control,
            envelope_with_invalid_leaf_proof(&proof_control.prepared.envelope)?,
        );
        record_adversarial_tx(runtime, &invalid_proof, "prepared", "negative-control");
        prepared_count += 1;
        match runtime
            .pool
            .submit(
                TransactionOrigin::Local,
                invalid_proof.prepared.envelope.clone(),
            )
            .await
        {
            Ok(result) => {
                return Err(HarnessError::ScenarioAssertion(format!(
                    "round {round} invalid-proof adversarial tx was not rejected: {result:?}"
                )));
            }
            Err(err) => {
                record_adversarial_tx(runtime, &invalid_proof, "submitted", "expected-failure");
                runtime.recorder.record_error(ErrorRecord::new(
                    target_block_number,
                    slot,
                    "submit",
                    "expected-failure",
                    Some(invalid_proof.user_label.clone()),
                    err.to_string(),
                ));
                rejected_count += 1;
            }
        }
        steps.push(StepMeasurement::ok(
            format!("round-{round}-reject-invalid-proof"),
            "reject invalid leaf proof payload",
            started.elapsed(),
        ));

        let stale_anchor_state = runtime
            .backend
            .account_state_at_anchor(runtime.users[forged_index].address, anchor)
            .await?;
        let started = Instant::now();
        let Some(stale) = prepare_adversarial_user_tx(
            runtime,
            client_config,
            AdversarialPrepareRequest::new(
                anchor,
                stale_anchor_state,
                forged_index,
                format!("{round_label}:stale-anchor"),
                round_seed ^ 0x6262,
                true,
            ),
        )
        .await?
        else {
            return Err(HarnessError::ScenarioAssertion(format!(
                "adversarial source exhausted before round {round} stale-anchor tx"
            )));
        };
        record_adversarial_tx(runtime, &stale, "prepared", "negative-control");
        prepared_count += 1;
        steps.push(StepMeasurement::ok(
            format!("round-{round}-prepare-stale-anchor"),
            "prepare stale-anchor negative control",
            started.elapsed(),
        ));
        stale_anchor_negative = Some(AdversarialStaleControl {
            round,
            slot,
            tx: stale,
        });
    }

    Ok(AdversarialRoundOutcome {
        scheduled_count: config.controls_per_round(),
        prepared_count,
        submitted_count,
        rejected_count,
        stale_anchor_negative,
        steps,
    })
}

struct AdversarialPrepareRequest {
    anchor: ChainAnchor,
    anchor_account_state: ghostpool_chain::AccountState,
    user_index: usize,
    workload_id: String,
    seed: u64,
    record_replay: bool,
}

impl AdversarialPrepareRequest {
    fn new(
        anchor: ChainAnchor,
        anchor_account_state: ghostpool_chain::AccountState,
        user_index: usize,
        workload_id: String,
        seed: u64,
        record_replay: bool,
    ) -> Self {
        Self {
            anchor,
            anchor_account_state,
            user_index,
            workload_id,
            seed,
            record_replay,
        }
    }
}

async fn prepare_adversarial_user_tx(
    runtime: &mut HarnessRuntime,
    client_config: &ClientConfig,
    request: AdversarialPrepareRequest,
) -> HarnessResult<Option<AdversarialPreparedTx>> {
    let AdversarialPrepareRequest {
        anchor,
        anchor_account_state,
        user_index,
        workload_id,
        seed,
        record_replay,
    } = request;
    let domain = runtime.domain();
    let (user_label, signer_provider, output) = {
        let Some(user) = runtime.users.get_mut(user_index) else {
            return Err(HarnessError::InvalidConfig(format!(
                "adversarial user index {user_index} is out of range"
            )));
        };
        let output = user
            .tx_source
            .next_tx(TxSourceContext {
                chain_id: domain.chain_id,
                anchor,
                anchor_account_state,
                user_label: user.label.clone(),
                user_address: user.address,
                workload_id,
            })
            .await?;
        let Some(output) = output else {
            return Ok(None);
        };
        (user.label.clone(), user.signer_provider.clone(), output)
    };
    let recipient = SigningScalar::from_bytes([11u8; 32])?.public_key();
    let client = GhostPoolClient::new(
        client_config.clone(),
        runtime.backend.witness_provider(),
        signer_provider,
        runtime.prover.clone(),
        Secp256k1EciesEncryptionAdapter::new(
            recipient,
            Bytes::from_static(b"harness-adversarial-epoch-1"),
            FixedEncryptionRng::new(seed),
        ),
    );
    let signed_tx_len = output.signed_tx.len();
    let prepared = client
        .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
            signed_eip1559_tx: output.signed_tx.clone(),
            anchor,
            encryption_context: Bytes::new(),
        })
        .await?;
    if runtime.config.record_replay_inputs && record_replay {
        record_replay_input(ReplayInputCapture {
            chain_id: domain.chain_id,
            witness_provider: runtime.backend.witness_provider(),
            recorder: runtime.recorder.clone(),
            user_label: &user_label,
            tx: &output,
            anchor,
            envelope: &prepared.envelope,
            preparation: &prepared.preparation_report,
            encryption_epoch: "harness-adversarial-epoch-1",
            encryption_seed: seed,
        })
        .await?;
    }
    Ok(Some(AdversarialPreparedTx {
        user_label,
        tx: output,
        signed_tx_len,
        prepared,
    }))
}

struct ReplayInputCapture<'a> {
    chain_id: u64,
    witness_provider: SharedWitnessProvider,
    recorder: LifecycleRecorder,
    user_label: &'a str,
    tx: &'a TxSourceOutput,
    anchor: ChainAnchor,
    envelope: &'a TxEnvelope,
    preparation: &'a PreparationReport,
    encryption_epoch: &'a str,
    encryption_seed: u64,
}

async fn record_replay_input(capture: ReplayInputCapture<'_>) -> HarnessResult<()> {
    let ReplayInputCapture {
        chain_id,
        witness_provider,
        recorder,
        user_label,
        tx,
        anchor,
        envelope,
        preparation,
        encryption_epoch,
        encryption_seed,
    } = capture;
    let response = witness_provider
        .account_proof(&AccountProofRequest {
            chain_id,
            address: tx.sender,
            anchor,
        })
        .await?;
    recorder.record_replay_input(
        ReplayInputRecord::from_account_proof(
            user_label,
            &tx.label,
            tx.sender,
            tx.nonce,
            anchor,
            tx.signed_tx.as_ref(),
            response.witness,
            response.report,
            ReplayEnvelopeExpectation::from_envelope(
                envelope,
                preparation,
                encryption_epoch,
                encryption_seed,
            ),
        )
        .with_recorded_envelope(envelope.clone()),
    );
    Ok(())
}

fn record_adversarial_tx(
    runtime: &HarnessRuntime,
    prepared: &AdversarialPreparedTx,
    stage: &str,
    status: &str,
) {
    runtime.recorder.record_tx(TxLifecycleRecord::from_envelope(
        stage,
        status,
        prepared.user_label.clone(),
        prepared.tx.label.clone(),
        prepared.tx.sender,
        prepared.tx.nonce,
        prepared.signed_tx_len,
        &prepared.prepared.envelope,
        &prepared.prepared.preparation_report,
    ));
}

fn adversarial_prepared_with_envelope(
    source: &AdversarialPreparedTx,
    envelope: TxEnvelope,
) -> AdversarialPreparedTx {
    let mut prepared = source.prepared.clone();
    prepared.envelope = envelope;
    AdversarialPreparedTx {
        user_label: source.user_label.clone(),
        tx: source.tx.clone(),
        signed_tx_len: source.signed_tx_len,
        prepared,
    }
}

fn envelope_with_malformed_ciphertext(envelope: &TxEnvelope) -> HarnessResult<TxEnvelope> {
    let mut ciphertext = envelope.ciphertext().to_vec();
    if let Some(first) = ciphertext.first_mut() {
        *first ^= 0x01;
    } else {
        ciphertext.push(0x01);
    }
    rebuild_envelope(envelope, Some(Bytes::from(ciphertext)), None)
}

fn envelope_with_invalid_leaf_proof(envelope: &TxEnvelope) -> HarnessResult<TxEnvelope> {
    let mut proof = envelope.leaf_proof().data.to_vec();
    if let Some(first) = proof.first_mut() {
        *first ^= 0x01;
    } else {
        proof.push(0x01);
    }
    rebuild_envelope(envelope, None, Some(LeafProof::new(proof)))
}

fn envelope_with_underpriced_public_meta(
    envelope: &TxEnvelope,
    manifest: &ghostpool_proof_types::ProofBackendManifest,
) -> HarnessResult<TxEnvelope> {
    let base_fee = envelope.anchor_base_fee_per_gas();
    if base_fee == U256::ZERO {
        return Err(HarnessError::ScenarioAssertion(
            "cannot forge underpriced public metadata against zero base fee".into(),
        ));
    }
    let public_meta = PublicMeta::new(
        envelope.public_meta().gas_limit,
        base_fee.saturating_sub(U256::from(1)),
        U256::ZERO,
    );
    let commitment_suite =
        resolve_commitment_suite(&manifest.commitment_suite_id).map_err(|err| {
            HarnessError::ScenarioAssertion(format!(
                "failed to resolve commitment suite for forged underpriced envelope: {err}"
            ))
        })?;
    let public_meta_commitment = commitment_suite.public_meta_commitment(&public_meta);
    let anchor = envelope.anchor();
    let ciphertext_commitment = commitment_suite.ciphertext_commitment(CiphertextCommitmentInput {
        chain_id: envelope.chain_id(),
        protocol_version: envelope.protocol_version(),
        encryption_header: envelope.encryption_header(),
        anchor: &anchor,
        public_meta_commitment,
        nullifier: envelope.nullifier(),
        payload_commitment: envelope.payload_commitment(),
        ciphertext: envelope.ciphertext(),
    });
    let protocol_hash = manifest.protocol_hash().map_err(|err| {
        HarnessError::ScenarioAssertion(format!(
            "failed to compute protocol hash for forged underpriced envelope: {err}"
        ))
    })?;
    let tx_commit = commitment_suite.tx_commit(TxCommitInput {
        chain_id: envelope.chain_id(),
        protocol_version: envelope.protocol_version(),
        protocol_hash,
        payload_commitment: envelope.payload_commitment(),
        ciphertext_commitment,
        nullifier: envelope.nullifier(),
        public_meta_commitment,
        anchor: &anchor,
    });
    TxEnvelopeBuilder::new()
        .ciphertext(envelope.ciphertext().clone())
        .encryption_header(envelope.encryption_header().clone())
        .payload_commitment(envelope.payload_commitment())
        .ciphertext_commitment(ciphertext_commitment)
        .nullifier(envelope.nullifier())
        .leaf_proof(envelope.leaf_proof().clone())
        .public_meta(public_meta)
        .tx_commit(tx_commit)
        .anchor(anchor)
        .chain_id(envelope.chain_id())
        .protocol_version(envelope.protocol_version())
        .build()
        .map_err(|err| {
            HarnessError::ScenarioAssertion(format!(
                "failed to build forged underpriced envelope: {err}"
            ))
        })
}

fn rebuild_envelope(
    envelope: &TxEnvelope,
    ciphertext: Option<Bytes>,
    leaf_proof: Option<LeafProof>,
) -> HarnessResult<TxEnvelope> {
    TxEnvelopeBuilder::new()
        .ciphertext(ciphertext.unwrap_or_else(|| envelope.ciphertext().clone()))
        .encryption_header(envelope.encryption_header().clone())
        .payload_commitment(envelope.payload_commitment())
        .ciphertext_commitment(envelope.ciphertext_commitment())
        .nullifier(envelope.nullifier())
        .leaf_proof(leaf_proof.unwrap_or_else(|| envelope.leaf_proof().clone()))
        .public_meta(envelope.public_meta().clone())
        .tx_commit(envelope.tx_commit())
        .anchor(envelope.anchor())
        .chain_id(envelope.chain_id())
        .protocol_version(envelope.protocol_version())
        .build()
        .map_err(|err| {
            HarnessError::ScenarioAssertion(format!("failed to build adversarial envelope: {err}"))
        })
}

fn injected_child_block(
    parent: &BlockInfo,
    byte: u8,
    config: &RetentionConfig,
) -> HarnessResult<BlockInfo> {
    Ok(BlockInfo::new(
        parent.number.checked_add(1).ok_or_else(|| {
            HarnessError::ScenarioAssertion("retention block number overflow".into())
        })?,
        B256::repeat_byte(byte),
        B256::repeat_byte(byte ^ 0x80),
        parent.hash,
        parent
            .timestamp
            .checked_add(config.block_time_secs())
            .ok_or_else(|| {
                HarnessError::ScenarioAssertion("retention block timestamp overflow".into())
            })?,
        parent.base_fee_per_gas,
    ))
}

fn retention_confirmed_batch(
    domain: &DomainBinding,
    commitment_suite_id: &CommitmentSuiteId,
    nullifier_h2c_suite_id: &NullifierH2cSuiteId,
    first_artifact: Option<ConfirmedNullifierArtifact>,
    batch_size: usize,
    seed_start: u64,
) -> Vec<ConfirmedNullifierArtifact> {
    let mut artifacts = Vec::with_capacity(batch_size);
    if let Some(artifact) = first_artifact {
        artifacts.push(artifact);
    }
    let filler_count = batch_size.saturating_sub(artifacts.len());
    for offset in 0..filler_count {
        artifacts.push(ConfirmedNullifierArtifact::encrypted_envelope(
            domain,
            commitment_suite_id.clone(),
            nullifier_h2c_suite_id.clone(),
            synthetic_retention_nullifier(seed_start.saturating_add(offset as u64)),
            None,
            None,
        ));
    }
    artifacts
}

fn retention_control_artifact(
    domain: &DomainBinding,
    commitment_suite_id: &CommitmentSuiteId,
    nullifier_h2c_suite_id: &NullifierH2cSuiteId,
    nullifier: NullifierIndex,
    tx_commit: TxCommit,
    address: Address,
    confirmation_kind: RetentionConfirmationKind,
) -> HarnessResult<ConfirmedNullifierArtifact> {
    match confirmation_kind {
        RetentionConfirmationKind::EncryptedEnvelope => {
            Ok(ConfirmedNullifierArtifact::encrypted_envelope(
                domain,
                commitment_suite_id.clone(),
                nullifier_h2c_suite_id.clone(),
                nullifier,
                None,
                Some(tx_commit),
            ))
        }
        RetentionConfirmationKind::PlaintextDleq => {
            let tx_signing_hash = synthetic_plaintext_dleq_source_hash(nullifier, tx_commit);
            let certificate =
                PlaintextDleqCertificateArtifact::new(PlaintextDleqCertificateInput {
                    protocol_version: domain.version,
                    chain_id: domain.chain_id,
                    admission_domain_id: domain.admission_domain_id,
                    commitment_suite_id: commitment_suite_id.clone(),
                    nullifier_h2c_suite_id: nullifier_h2c_suite_id.clone(),
                    tx_type: 0x02,
                    tx_signing_hash,
                    address,
                    nonce: 0,
                    public_key_sec1: synthetic_compressed_sec1(0x02, 0x11),
                    gamma_sec1: synthetic_compressed_sec1(0x03, 0x22),
                    challenge: [0xC1; 32],
                    response: [0xC2; 32],
                })
                .map_err(|err| {
                    HarnessError::ScenarioAssertion(format!(
                        "failed to build synthetic plaintext DLEQ retention artifact: {err}"
                    ))
                })?;
            Ok(ConfirmedNullifierArtifact::plaintext_dleq(
                &certificate,
                nullifier,
                Some(tx_signing_hash),
            ))
        }
    }
}

fn synthetic_plaintext_dleq_source_hash(nullifier: NullifierIndex, tx_commit: TxCommit) -> B256 {
    let mut input = Vec::with_capacity(80);
    input.extend_from_slice(b"ghostpool-harness/plaintext-dleq-retention/v1");
    input.extend_from_slice(nullifier.as_ref());
    input.extend_from_slice(tx_commit.as_ref());
    keccak256(input)
}

fn synthetic_compressed_sec1(prefix: u8, fill: u8) -> Bytes {
    let mut value = vec![fill; 33];
    value[0] = prefix;
    Bytes::from(value)
}

fn synthetic_retention_nullifier(seed: u64) -> NullifierIndex {
    let mut bytes = [0u8; 32];
    bytes[..24].copy_from_slice(b"ghostpool-retention-fill");
    bytes[24..].copy_from_slice(&seed.to_be_bytes());
    NullifierIndex::from_raw(B256::from(bytes))
}

fn apply_injected_chain_event(
    runtime: &mut HarnessRuntime,
    event: ChainEvent,
    source: &str,
) -> HarnessResult<()> {
    runtime.pool.apply_chain_event(&event)?;
    runtime.chain_view.apply_event(&event)?;
    runtime.recorder.record_chain_event(&event, source);
    Ok(())
}

fn advance_adversarial_chain_past_anchor_window(
    runtime: &mut HarnessRuntime,
    parent: &BlockInfo,
    config: &AdversarialConfig,
) -> HarnessResult<BlockInfo> {
    let advance_count = runtime
        .config
        .pool_config
        .block_window
        .checked_add(1)
        .ok_or_else(|| {
            HarnessError::ScenarioAssertion("adversarial block window overflow".into())
        })?;
    let mut head = parent.clone();
    for _ in 0..advance_count {
        let number = head.number.checked_add(1).ok_or_else(|| {
            HarnessError::ScenarioAssertion("adversarial block number overflow".into())
        })?;
        let timestamp = head
            .timestamp
            .checked_add(config.block_time_secs())
            .ok_or_else(|| {
                HarnessError::ScenarioAssertion("adversarial block timestamp overflow".into())
            })?;
        let block = BlockInfo::new(
            number,
            adversarial_block_hash(b"ghostpool-harness/adversarial-block", number),
            adversarial_block_hash(b"ghostpool-harness/adversarial-state", number),
            head.hash,
            timestamp,
            head.base_fee_per_gas,
        );
        apply_injected_chain_event(
            runtime,
            ChainEvent::NewBlock(NewBlockEvent::empty(block.clone())),
            "local-synthetic-adversarial-stale-anchor",
        )?;
        head = block;
    }
    Ok(head)
}

fn adversarial_block_hash(label: &[u8], number: u64) -> B256 {
    let mut input = Vec::with_capacity(label.len() + 8);
    input.extend_from_slice(label);
    input.extend_from_slice(&number.to_be_bytes());
    keccak256(input)
}

#[derive(Debug, Clone, Copy)]
struct BadPayloadOpeningAdapter;

struct PendingLocalSubmit {
    user_index: usize,
    user_label: String,
    signed_tx: TxSourceOutput,
    signed_tx_len: usize,
    envelope: TxEnvelope,
    preparation_report: PreparationReport,
}

struct PendingEventSigned {
    user_index: usize,
    user_label: String,
    signer_provider: crate::SharedSignerWitnessProvider,
    signed_tx: TxSourceOutput,
    signed_tx_len: usize,
}

#[async_trait]
impl OpeningAdapter for BadPayloadOpeningAdapter {
    async fn decrypt(
        &self,
        _context: &OpeningContext,
        transcript: &DecryptionTranscript,
    ) -> Result<Bytes, OpeningError> {
        Ok(transcript.bytes.clone())
    }
}

#[async_trait]
impl Scenario for LocalStreamScenario {
    fn id(&self) -> &'static str {
        "local-stream"
    }

    async fn run(
        &mut self,
        runtime: &mut HarnessRuntime,
        workload: Workload,
    ) -> HarnessResult<ScenarioReport> {
        if runtime.users.is_empty() {
            return Err(HarnessError::InvalidConfig(
                "local-stream requires at least one harness user".into(),
            ));
        }
        self.config.validate()?;

        let mut steps = Vec::new();
        let retain_step_details = runtime.recorder.retains_full_records();
        let workload_label = workload.label();
        let domain = runtime.domain();
        let local_stage_events_consumed = workload_has_local_stage_events(&workload.events);
        runtime.recorder.record_workload_schedule(
            self.id(),
            &workload_label,
            self.config.block_time_ms,
            &workload.events,
            local_stage_events_consumed,
        );
        let workload_events_by_slot =
            workload_events_by_slot(&workload.events, self.config.block_time_ms);

        let started = Instant::now();
        let manifest = runtime.prover.manifest().clone();
        let client_config = ClientConfig::new(
            domain.clone(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );
        let recipient = SigningScalar::from_bytes([11u8; 32])?.public_key();
        let witness_provider = runtime.backend.witness_provider();
        let prover = runtime.prover.clone();
        let mut registry = PrivateProjectionRegistry::default();

        let initial_observations = runtime
            .config
            .anchor_policy
            .confirmations
            .checked_add(1)
            .ok_or_else(|| {
                HarnessError::InvalidConfig("anchor confirmation depth overflow".into())
            })?;
        for observation in 0..initial_observations {
            let initial_event = runtime.observe_next_event().await?;
            if !matches!(initial_event, ChainEvent::NewBlock(_)) {
                return Err(HarnessError::ScenarioAssertion(
                    "local stream requires initial new block events".into(),
                ));
            }
            let step_id = if initial_observations == 1 {
                "observe-initial-block".into()
            } else {
                format!("observe-initial-block-{observation}")
            };
            steps.push(StepMeasurement::ok(
                step_id,
                "observe initial canonical block",
                started.elapsed(),
            ));
        }

        for slot in 0..self.config.blocks {
            if self.config.clock == LocalStreamClockMode::Realtime {
                tokio::time::sleep(Duration::from_millis(self.config.block_time_ms)).await;
            }
            let mut expired_count = reconcile_ineligible_candidates(runtime, &mut registry)?;

            let anchor = runtime.select_anchor(runtime.config.anchor_policy)?;
            let target_block_number = runtime
                .chain_view
                .head()?
                .ok_or_else(|| HarnessError::ScenarioAssertion("chain view has no head".into()))?
                .number
                .checked_add(1)
                .ok_or_else(|| HarnessError::ScenarioAssertion("block number overflow".into()))?;
            let scheduled = if let Some(requested) =
                workload.tx_arrival_user_indices_for_slot(slot, self.config.block_time_ms)
            {
                self.schedule_requested_user_indices(&runtime.users, &requested)
            } else {
                self.schedule_user_indices(&runtime.users)
            };
            let scheduled_set = scheduled.iter().copied().collect::<HashSet<_>>();
            let mut anchor_states =
                HashMap::<usize, AccountState>::with_capacity(scheduled_set.len());
            for user_index in &scheduled_set {
                let address = runtime.users[*user_index].address;
                anchor_states.insert(
                    *user_index,
                    runtime
                        .backend
                        .account_state_at_anchor(address, anchor)
                        .await?,
                );
            }
            if runtime.recorder.retains_full_records() {
                for user_index in 0..runtime.users.len() {
                    let address = runtime.users[user_index].address;
                    let anchor_state = if let Some(anchor_state) = anchor_states.get(&user_index) {
                        *anchor_state
                    } else {
                        let state = runtime
                            .backend
                            .account_state_at_anchor(address, anchor)
                            .await?;
                        anchor_states.insert(user_index, state);
                        state
                    };
                    let user = &runtime.users[user_index];
                    let has_capacity =
                        user.has_pending_capacity(self.config.max_in_flight_per_user);
                    let anchor_nonce = anchor_state.nonce;
                    let decision = if scheduled_set.contains(&user_index) {
                        "selected"
                    } else {
                        "skipped"
                    };
                    let reason = if scheduled_set.contains(&user_index)
                        && user.should_skip_anchor_nonce(anchor_nonce)
                    {
                        "stale-anchor-nonce"
                    } else if scheduled_set.contains(&user_index)
                        && user.has_pending_reservation_nonce(anchor_nonce)
                    {
                        "pending-anchor-nonce"
                    } else if scheduled_set.contains(&user_index) {
                        "selected"
                    } else if !has_capacity {
                        "pending-limit"
                    } else {
                        "block-capacity"
                    };
                    runtime.recorder.record_scheduler(SchedulerDecisionRecord {
                        privacy_class: "restricted-diagnostic".into(),
                        block_number: target_block_number,
                        slot,
                        user_label: user.label.clone(),
                        address: user.address,
                        decision: decision.into(),
                        reason: reason.into(),
                        anchor_block_number: anchor.block_number,
                        anchor_block_hash: anchor.block_hash,
                        anchor_nonce,
                        pending_count: user.pending_reservations(),
                    });
                }
            }

            let mut prepared_count = 0usize;
            let mut submitted_count = 0usize;
            let mut replacement_count = 0usize;
            let slot_events = workload_events_by_slot
                .get(&slot)
                .cloned()
                .unwrap_or_default();
            let mut chain_ready_block_number = None;
            for event in slot_events
                .iter()
                .filter(|event| event.kind == WorkloadEventKind::ChainEventReady)
            {
                let Some(block_number) = event.block_number else {
                    return Err(HarnessError::InvalidConfig(format!(
                        "event-driven local-stream chain-event-ready event '{}' requires block_number",
                        event.label
                    )));
                };
                if block_number != slot.saturating_add(1) {
                    return Err(HarnessError::InvalidConfig(format!(
                        "event-driven local-stream chain-event-ready event '{}' maps slot {slot} to logical block {block_number}",
                        event.label
                    )));
                }
                if chain_ready_block_number.replace(block_number).is_some() {
                    return Err(HarnessError::InvalidConfig(format!(
                        "duplicate event-driven chain-event-ready event in slot {slot}"
                    )));
                }
            }
            let mut replay_input_user_by_tx = HashMap::new();
            for event in slot_events
                .iter()
                .filter(|event| event.kind == WorkloadEventKind::ReplayInput)
            {
                let tx_key = event.tx_index.ok_or_else(|| {
                    HarnessError::InvalidConfig(format!(
                        "event-driven local-stream replay-input event '{}' requires tx_index",
                        event.label
                    ))
                })?;
                let Some(user_index) = event.user_index else {
                    return Err(HarnessError::InvalidConfig(format!(
                        "event-driven local-stream replay-input event '{}' requires user_index",
                        event.label
                    )));
                };
                if replay_input_user_by_tx.insert(tx_key, user_index).is_some() {
                    return Err(HarnessError::InvalidConfig(format!(
                        "duplicate event-driven replay-input tx_index {tx_key} in slot {slot}"
                    )));
                }
            }
            let slot_uses_replay_inputs = !replay_input_user_by_tx.is_empty();
            let slot_uses_stage_events = slot_events.iter().any(|event| {
                matches!(
                    event.kind,
                    WorkloadEventKind::ProofReady
                        | WorkloadEventKind::VerifyReady
                        | WorkloadEventKind::ReplayInput
                )
            });

            if slot_uses_stage_events {
                let event_tx_key = |event: &ScheduledEvent| -> HarnessResult<usize> {
                    event.tx_index.ok_or_else(|| {
                        HarnessError::InvalidConfig(format!(
                            "event-driven local-stream {} event '{}' requires tx_index",
                            event.kind.as_str(),
                            event.label
                        ))
                    })
                };
                let mut loaded_replay_inputs = HashSet::new();
                let mut staged_signed: HashMap<usize, PendingEventSigned> = HashMap::new();
                let mut staged_prepared: HashMap<usize, PendingLocalSubmit> = HashMap::new();
                for event in &slot_events {
                    match event.kind {
                        WorkloadEventKind::ReplayInput => {
                            let tx_key = event_tx_key(event)?;
                            let Some(replay_user_index) = replay_input_user_by_tx.get(&tx_key)
                            else {
                                return Err(HarnessError::ScenarioAssertion(format!(
                                    "replay-input event '{}' was not validated for slot {slot}",
                                    event.label
                                )));
                            };
                            loaded_replay_inputs.insert(tx_key);
                            if retain_step_details {
                                steps.push(StepMeasurement::ok(
                                    format!("event-replay-input-{slot}-{tx_key}"),
                                    format!(
                                        "load replay input record for user-{replay_user_index}"
                                    ),
                                    Duration::from_nanos(0),
                                ));
                            }
                        }
                        WorkloadEventKind::TxArrival => {
                            let tx_key = event_tx_key(event)?;
                            let Some(user_index) = event.user_index else {
                                return Err(HarnessError::InvalidConfig(format!(
                                    "event-driven local-stream tx-arrival event '{}' requires user_index",
                                    event.label
                                )));
                            };
                            if let Some(replay_user_index) = replay_input_user_by_tx.get(&tx_key)
                                && *replay_user_index != user_index
                            {
                                return Err(HarnessError::InvalidConfig(format!(
                                    "event-driven local-stream tx-arrival event '{}' user_index {user_index} does not match replay-input user_index {replay_user_index}",
                                    event.label
                                )));
                            }
                            if slot_uses_replay_inputs && !loaded_replay_inputs.remove(&tx_key) {
                                return Err(HarnessError::ScenarioAssertion(format!(
                                    "tx-arrival event '{}' has no prior replay-input in slot {slot}",
                                    event.label
                                )));
                            }
                            if !scheduled_set.contains(&user_index) {
                                continue;
                            }
                            if staged_signed.contains_key(&tx_key)
                                || staged_prepared.contains_key(&tx_key)
                            {
                                return Err(HarnessError::InvalidConfig(format!(
                                    "duplicate event-driven tx_index {tx_key} in slot {slot}"
                                )));
                            }
                            let (user_label, signer_provider, signed_tx) = {
                                let anchor_account_state =
                                    *anchor_states.get(&user_index).ok_or_else(|| {
                                        HarnessError::ScenarioAssertion(format!(
                                            "scheduled user {user_index} has no cached anchor state"
                                        ))
                                    })?;
                                let user = &mut runtime.users[user_index];
                                let signed_tx = match user
                                    .next_tx(
                                        domain.chain_id,
                                        anchor,
                                        anchor_account_state,
                                        format!("{workload_label}:slot-{slot}:event-{tx_key}"),
                                    )
                                    .await?
                                {
                                    HarnessUserTxRequest::Signed(output) => output,
                                    HarnessUserTxRequest::SourceExhausted
                                    | HarnessUserTxRequest::StaleAnchor { .. }
                                    | HarnessUserTxRequest::PendingAnchor { .. } => continue,
                                };
                                (user.label.clone(), user.signer_provider.clone(), signed_tx)
                            };
                            let signed_tx_len = signed_tx.signed_tx.len();
                            staged_signed.insert(
                                tx_key,
                                PendingEventSigned {
                                    user_index,
                                    user_label,
                                    signer_provider,
                                    signed_tx,
                                    signed_tx_len,
                                },
                            );
                        }
                        WorkloadEventKind::ProofReady => {
                            let tx_key = event_tx_key(event)?;
                            let pending = staged_signed.remove(&tx_key).ok_or_else(|| {
                                HarnessError::ScenarioAssertion(format!(
                                    "proof-ready event '{}' has no prior tx-arrival in slot {slot}",
                                    event.label
                                ))
                            })?;
                            let encryption_seed = self.config.seed
                                ^ slot
                                ^ (pending.user_index as u64)
                                ^ ((tx_key as u64) << 32);
                            let encryption_adapter = Secp256k1EciesEncryptionAdapter::new(
                                recipient,
                                Bytes::from_static(b"harness-local-epoch-1"),
                                FixedEncryptionRng::new(encryption_seed),
                            );
                            let client = GhostPoolClient::new(
                                client_config.clone(),
                                witness_provider.clone(),
                                pending.signer_provider,
                                prover.clone(),
                                encryption_adapter,
                            );

                            let started = Instant::now();
                            let prepared = match client
                                .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                                    signed_eip1559_tx: pending.signed_tx.signed_tx.clone(),
                                    anchor,
                                    encryption_context: Bytes::new(),
                                })
                                .await
                            {
                                Ok(prepared) => prepared,
                                Err(err) => {
                                    runtime.recorder.record_error(ErrorRecord::new(
                                        target_block_number,
                                        slot,
                                        "prepare",
                                        "invariant-failure",
                                        Some(pending.user_label.clone()),
                                        err.to_string(),
                                    ));
                                    return Err(err.into());
                                }
                            };
                            if runtime.config.record_replay_inputs
                                && let Err(err) = record_replay_input(ReplayInputCapture {
                                    chain_id: domain.chain_id,
                                    witness_provider: witness_provider.clone(),
                                    recorder: runtime.recorder.clone(),
                                    user_label: &pending.user_label,
                                    tx: &pending.signed_tx,
                                    anchor,
                                    envelope: &prepared.envelope,
                                    preparation: &prepared.preparation_report,
                                    encryption_epoch: "harness-local-epoch-1",
                                    encryption_seed,
                                })
                                .await
                            {
                                runtime.recorder.record_error(ErrorRecord::new(
                                    target_block_number,
                                    slot,
                                    "replay-input",
                                    "invariant-failure",
                                    Some(pending.user_label.clone()),
                                    err.to_string(),
                                ));
                                return Err(err);
                            }
                            prepared_count += 1;
                            if retain_step_details {
                                steps.push(StepMeasurement::ok(
                                    format!("event-proof-ready-{slot}-{tx_key}"),
                                    format!("prepare encrypted tx for {}", pending.user_label),
                                    started.elapsed(),
                                ));
                            }
                            let envelope = prepared.envelope.clone();
                            runtime.recorder.record_tx(TxLifecycleRecord::from_envelope(
                                "prepared",
                                "ok",
                                pending.user_label.clone(),
                                pending.signed_tx.label.clone(),
                                pending.signed_tx.sender,
                                pending.signed_tx.nonce,
                                pending.signed_tx_len,
                                &envelope,
                                &prepared.preparation_report,
                            ));
                            runtime.recorder.record_witness(WitnessLifecycleRecord {
                                user_label: pending.user_label.clone(),
                                nullifier: envelope.nullifier(),
                                privacy_class: "restricted-diagnostic".into(),
                                witness_report: prepared.witness_report.clone(),
                                prover_report: prepared.prover_report.clone(),
                            });
                            staged_prepared.insert(
                                tx_key,
                                PendingLocalSubmit {
                                    user_index: pending.user_index,
                                    user_label: pending.user_label,
                                    signed_tx: pending.signed_tx,
                                    signed_tx_len: pending.signed_tx_len,
                                    envelope,
                                    preparation_report: prepared.preparation_report,
                                },
                            );
                        }
                        WorkloadEventKind::VerifyReady => {
                            let tx_key = event_tx_key(event)?;
                            let pending = staged_prepared.remove(&tx_key).ok_or_else(|| {
                                HarnessError::ScenarioAssertion(format!(
                                    "verify-ready event '{}' has no prior proof-ready in slot {slot}",
                                    event.label
                                ))
                            })?;
                            let started = Instant::now();
                            let submit_result = match runtime
                                .pool
                                .submit(TransactionOrigin::Local, pending.envelope.clone())
                                .await
                            {
                                Ok(result) => result,
                                Err(err) => {
                                    runtime.recorder.record_error(ErrorRecord::new(
                                        target_block_number,
                                        slot,
                                        "submit",
                                        "invariant-failure",
                                        Some(pending.user_label.clone()),
                                        err.to_string(),
                                    ));
                                    return Err(err.into());
                                }
                            };
                            submitted_count += 1;
                            if retain_step_details {
                                steps.push(StepMeasurement::ok(
                                    format!("event-verify-ready-{slot}-{tx_key}"),
                                    format!("submit encrypted tx for {}", pending.user_label),
                                    started.elapsed(),
                                ));
                            }
                            runtime.recorder.record_tx(TxLifecycleRecord::from_envelope(
                                "submitted",
                                "ok",
                                pending.user_label.clone(),
                                pending.signed_tx.label.clone(),
                                pending.signed_tx.sender,
                                pending.signed_tx.nonce,
                                pending.signed_tx_len,
                                &pending.envelope,
                                &pending.preparation_report,
                            ));
                            if let SubmitResult::Replaced { old_nullifier } = submit_result {
                                replacement_count += 1;
                                registry.mark_replaced(old_nullifier);
                            }
                            registry.record_admitted(
                                &pending.envelope,
                                pending.user_label,
                                pending.signed_tx.sender,
                                anchor,
                                pending.signed_tx.nonce,
                            );
                            runtime.users[pending.user_index]
                                .record_pending_reservation(pending.signed_tx.nonce);
                        }
                        WorkloadEventKind::BlockSlot | WorkloadEventKind::ChainEventReady => {}
                    }
                }
                if !loaded_replay_inputs.is_empty() {
                    return Err(HarnessError::ScenarioAssertion(format!(
                        "event-driven slot {slot} ended with {} replay-input records awaiting tx-arrival",
                        loaded_replay_inputs.len()
                    )));
                }
                if !staged_signed.is_empty() || !staged_prepared.is_empty() {
                    return Err(HarnessError::ScenarioAssertion(format!(
                        "event-driven slot {slot} ended with {} tx-arrivals awaiting proof-ready and {} proof-ready txs awaiting verify-ready",
                        staged_signed.len(),
                        staged_prepared.len()
                    )));
                }
            } else {
                let mut pending_submissions = Vec::new();

                for user_index in scheduled {
                    let (user_label, signer_provider, signed_tx) = {
                        let anchor_account_state =
                            *anchor_states.get(&user_index).ok_or_else(|| {
                                HarnessError::ScenarioAssertion(format!(
                                    "scheduled user {user_index} has no cached anchor state"
                                ))
                            })?;
                        let user = &mut runtime.users[user_index];
                        let signed_tx = match user
                            .next_tx(
                                domain.chain_id,
                                anchor,
                                anchor_account_state,
                                format!("{workload_label}:slot-{slot}"),
                            )
                            .await?
                        {
                            HarnessUserTxRequest::Signed(output) => output,
                            HarnessUserTxRequest::SourceExhausted
                            | HarnessUserTxRequest::StaleAnchor { .. }
                            | HarnessUserTxRequest::PendingAnchor { .. } => continue,
                        };
                        (user.label.clone(), user.signer_provider.clone(), signed_tx)
                    };
                    let encryption_seed = self.config.seed ^ slot ^ (user_index as u64);
                    let encryption_adapter = Secp256k1EciesEncryptionAdapter::new(
                        recipient,
                        Bytes::from_static(b"harness-local-epoch-1"),
                        FixedEncryptionRng::new(encryption_seed),
                    );
                    let client = GhostPoolClient::new(
                        client_config.clone(),
                        witness_provider.clone(),
                        signer_provider,
                        prover.clone(),
                        encryption_adapter,
                    );
                    let signed_tx_len = signed_tx.signed_tx.len();

                    let started = Instant::now();
                    let prepared = match client
                        .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                            signed_eip1559_tx: signed_tx.signed_tx.clone(),
                            anchor,
                            encryption_context: Bytes::new(),
                        })
                        .await
                    {
                        Ok(prepared) => prepared,
                        Err(err) => {
                            runtime.recorder.record_error(ErrorRecord::new(
                                target_block_number,
                                slot,
                                "prepare",
                                "invariant-failure",
                                Some(user_label.clone()),
                                err.to_string(),
                            ));
                            return Err(err.into());
                        }
                    };
                    if runtime.config.record_replay_inputs
                        && let Err(err) = record_replay_input(ReplayInputCapture {
                            chain_id: domain.chain_id,
                            witness_provider: witness_provider.clone(),
                            recorder: runtime.recorder.clone(),
                            user_label: &user_label,
                            tx: &signed_tx,
                            anchor,
                            envelope: &prepared.envelope,
                            preparation: &prepared.preparation_report,
                            encryption_epoch: "harness-local-epoch-1",
                            encryption_seed,
                        })
                        .await
                    {
                        runtime.recorder.record_error(ErrorRecord::new(
                            target_block_number,
                            slot,
                            "replay-input",
                            "invariant-failure",
                            Some(user_label.clone()),
                            err.to_string(),
                        ));
                        return Err(err);
                    }
                    prepared_count += 1;
                    if retain_step_details {
                        steps.push(StepMeasurement::ok(
                            format!("prepare-{slot}-{user_index}"),
                            format!("prepare encrypted tx for {user_label}"),
                            started.elapsed(),
                        ));
                    }
                    let envelope = prepared.envelope.clone();
                    runtime.recorder.record_tx(TxLifecycleRecord::from_envelope(
                        "prepared",
                        "ok",
                        user_label.clone(),
                        signed_tx.label.clone(),
                        signed_tx.sender,
                        signed_tx.nonce,
                        signed_tx_len,
                        &envelope,
                        &prepared.preparation_report,
                    ));
                    runtime.recorder.record_witness(WitnessLifecycleRecord {
                        user_label: user_label.clone(),
                        nullifier: envelope.nullifier(),
                        privacy_class: "restricted-diagnostic".into(),
                        witness_report: prepared.witness_report.clone(),
                        prover_report: prepared.prover_report.clone(),
                    });
                    pending_submissions.push(PendingLocalSubmit {
                        user_index,
                        user_label,
                        signed_tx,
                        signed_tx_len,
                        envelope,
                        preparation_report: prepared.preparation_report,
                    });
                }

                let mut submit_tasks = tokio::task::JoinSet::new();
                for (index, pending) in pending_submissions.iter().enumerate() {
                    let pool = runtime.pool.clone();
                    let envelope = pending.envelope.clone();
                    submit_tasks.spawn(async move {
                        let started = Instant::now();
                        let result = pool.submit(TransactionOrigin::Local, envelope).await;
                        (index, started.elapsed(), result)
                    });
                }
                let mut submit_results: Vec<Option<(Duration, PoolResult<SubmitResult>)>> =
                    (0..pending_submissions.len()).map(|_| None).collect();
                while let Some(joined) = submit_tasks.join_next().await {
                    let (index, elapsed, result) = joined.map_err(|err| {
                        HarnessError::ScenarioAssertion(format!(
                            "concurrent submit task failed to join: {err}"
                        ))
                    })?;
                    if let Some(slot) = submit_results.get_mut(index) {
                        *slot = Some((elapsed, result));
                    } else {
                        return Err(HarnessError::ScenarioAssertion(format!(
                            "concurrent submit task returned out-of-range index {index}"
                        )));
                    }
                }
                let mut first_submit_error = None;
                for (index, pending) in pending_submissions.into_iter().enumerate() {
                    let (elapsed, result) = submit_results
                        .get_mut(index)
                        .and_then(Option::take)
                        .ok_or_else(|| {
                            HarnessError::ScenarioAssertion(format!(
                                "missing concurrent submit result for prepared tx {index}"
                            ))
                        })?;
                    let submit_result = match result {
                        Ok(result) => result,
                        Err(err) => {
                            runtime.recorder.record_error(ErrorRecord::new(
                                target_block_number,
                                slot,
                                "submit",
                                "invariant-failure",
                                Some(pending.user_label.clone()),
                                err.to_string(),
                            ));
                            if first_submit_error.is_none() {
                                first_submit_error = Some(err);
                            }
                            continue;
                        }
                    };
                    submitted_count += 1;
                    if retain_step_details {
                        steps.push(StepMeasurement::ok(
                            format!("submit-{slot}-{}", pending.user_index),
                            format!("submit encrypted tx for {}", pending.user_label),
                            elapsed,
                        ));
                    }
                    runtime.recorder.record_tx(TxLifecycleRecord::from_envelope(
                        "submitted",
                        "ok",
                        pending.user_label.clone(),
                        pending.signed_tx.label.clone(),
                        pending.signed_tx.sender,
                        pending.signed_tx.nonce,
                        pending.signed_tx_len,
                        &pending.envelope,
                        &pending.preparation_report,
                    ));
                    if let SubmitResult::Replaced { old_nullifier } = submit_result {
                        replacement_count += 1;
                        registry.mark_replaced(old_nullifier);
                    }
                    registry.record_admitted(
                        &pending.envelope,
                        pending.user_label,
                        pending.signed_tx.sender,
                        anchor,
                        pending.signed_tx.nonce,
                    );
                    runtime.users[pending.user_index]
                        .record_pending_reservation(pending.signed_tx.nonce);
                }
                if let Some(err) = first_submit_error {
                    return Err(err.into());
                }
            }

            let candidates_before = runtime.encrypted_inclusion_candidates()?;
            expired_count +=
                expose_and_release_unavailable(runtime, &mut registry, &candidates_before);
            let selected_candidates = self
                .config
                .inclusion_policy
                .select(&candidates_before, self.config.builder_capacity);
            let deferral_reason = if selected_candidates.len() < candidates_before.len() {
                Some(match self.config.inclusion_policy {
                    LocalBuilderPolicy::None => "builder-policy-none",
                    LocalBuilderPolicy::Fifo | LocalBuilderPolicy::FeeDesc => "builder-capacity",
                })
            } else {
                None
            };
            runtime.recorder.record_inclusion_candidate_surface(
                target_block_number,
                &candidates_before,
                &selected_candidates,
                deferral_reason,
            );
            let candidates_after_selection = runtime.encrypted_inclusion_candidates()?;
            ensure_selected_still_exposed(&selected_candidates, &candidates_after_selection)?;
            let selected = registry.materialize_selected(
                &selected_candidates,
                &domain,
                &manifest.commitment_suite_id,
                &manifest.nullifier_h2c_suite_id,
            )?;
            let included_candidates = selected
                .iter()
                .map(|selection| selection.included_candidate)
                .collect::<Vec<_>>();
            let account_transitions = selected
                .iter()
                .map(|selection| selection.account_transition.clone())
                .collect::<Vec<_>>();
            let confirmed_artifacts = selected
                .iter()
                .map(|selection| selection.confirmed_artifact.clone())
                .collect::<Vec<_>>();
            let pool_size_before = runtime.pool.stats().verified_count;
            let candidate_count_before = candidates_before.len();
            let parent = runtime
                .chain_view
                .head()?
                .ok_or_else(|| HarnessError::ScenarioAssertion("chain view has no head".into()))?;

            let started = Instant::now();
            let receipt = runtime
                .append_local_projection(
                    BlockId::Hash(parent.hash),
                    LocalSyntheticBlockProjection {
                        mode: LocalSyntheticProjectionMode::NonceOnly,
                        timestamp: parent
                            .timestamp
                            .checked_add(self.config.block_timestamp_increment_secs()?)
                            .ok_or_else(|| {
                                HarnessError::ScenarioAssertion(
                                    "local stream block timestamp overflow".into(),
                                )
                            })?,
                        base_fee_per_gas: self.config.next_base_fee(parent.base_fee_per_gas, slot),
                        included_candidates,
                        account_transitions,
                        confirmed_artifacts: confirmed_artifacts.clone(),
                    },
                )
                .await?;
            for selection in &selected {
                registry.mark_projected(selection.key);
            }
            steps.push(StepMeasurement::ok(
                format!("append-projected-block-{slot}"),
                "append local projected block",
                started.elapsed(),
            ));

            let started = Instant::now();
            let observed_confirmation = runtime.observe_next_event().await?;
            let chain_observation_elapsed = started.elapsed();
            let ChainEvent::NewBlock(observed_confirmation) = observed_confirmation else {
                return Err(HarnessError::ScenarioAssertion(
                    "local stream projection should yield a new block event".into(),
                ));
            };
            if observed_confirmation.block != receipt.block {
                return Err(HarnessError::ScenarioAssertion(
                    "observed confirmation block does not match projected block".into(),
                ));
            }
            if let Some(block_number) = chain_ready_block_number {
                steps.push(StepMeasurement::ok(
                    format!("event-chain-ready-{slot}-{block_number}"),
                    "observe local synthetic chain event",
                    chain_observation_elapsed,
                ));
            }
            for selection in &selected {
                registry.mark_confirmed_applied(selection.key);
                if let Some(user) = runtime.users.iter_mut().find(|user| {
                    user.label == selection.user_label && user.address == selection.sender
                }) {
                    user.record_confirmed_nonce(selection.anchor_nonce);
                    user.clear_pending_reservation(selection.anchor_nonce);
                }
                let parent_state = runtime
                    .backend
                    .account_state_at_anchor(selection.sender, parent.anchor())
                    .await?;
                let child_state = runtime
                    .backend
                    .account_state_at_anchor(selection.sender, observed_confirmation.block.anchor())
                    .await?;
                runtime.recorder.record_inclusion(InclusionRecord {
                    privacy_class: "builder-visible-simulation".into(),
                    block_number: observed_confirmation.block.number,
                    block_hash: observed_confirmation.block.hash,
                    nullifier: selection.included_candidate.nullifier,
                    tx_commit: selection.included_candidate.tx_commit,
                    ciphertext_commitment: selection.included_candidate.ciphertext_commitment,
                    inclusion_policy: self.config.inclusion_policy.as_str().into(),
                    confirmation_artifact_hash: selection.confirmed_artifact.artifact_hash(),
                });
                runtime
                    .recorder
                    .record_projection_link(ProjectionLinkRecord {
                        privacy_class: "restricted-diagnostic".into(),
                        block_number: observed_confirmation.block.number,
                        nullifier: selection.included_candidate.nullifier,
                        tx_commit: selection.included_candidate.tx_commit,
                        ciphertext_commitment: selection.included_candidate.ciphertext_commitment,
                        projection_record_id: selection.key.record_id(),
                        projection_status: "confirmed-applied".into(),
                    });
                runtime.recorder.record_account_state(AccountStateRecord {
                    privacy_class: "restricted-diagnostic".into(),
                    block_number: observed_confirmation.block.number,
                    address: selection.sender,
                    previous_nonce: parent_state.nonce,
                    next_nonce: child_state.nonce,
                    previous_balance: parent_state.balance,
                    next_balance: child_state.balance,
                    projection_mode: "nonce-only".into(),
                    reason: "included-candidate".into(),
                });
            }

            let candidates_after = runtime.encrypted_inclusion_candidates()?;
            let pool_size_after = runtime.pool.stats().verified_count;
            runtime.recorder.record_block(BlockLifecycleRecord {
                privacy_class: "stream-metrics".into(),
                block_number: observed_confirmation.block.number,
                block_hash: observed_confirmation.block.hash,
                parent_hash: observed_confirmation.block.parent_hash,
                state_root: observed_confirmation.block.state_root,
                timestamp: observed_confirmation.block.timestamp,
                base_fee_per_gas: observed_confirmation.block.base_fee_per_gas,
                scheduled_count: scheduled_set.len(),
                prepared_count,
                submitted_count,
                opened_count: 0,
                candidate_count: candidate_count_before,
                included_count: selected.len(),
                confirmed_count: confirmed_artifacts.len(),
                pool_size_after,
                projection_mode: "nonce-only".into(),
            });
            runtime.recorder.record_pool_metrics(PoolMetricsRecord {
                privacy_class: "stream-metrics".into(),
                block_number: observed_confirmation.block.number,
                verified_count: pool_size_after,
                candidate_count: candidate_count_before,
                opened_valid_count: 0,
                confirmed_applied_count: confirmed_artifacts.len(),
                rejected_count: 0,
                expired_count,
                replacement_count,
                verifier_queue: runtime.verifier_queue_snapshot(),
            });
            record_verifier_queue_measurements(runtime, observed_confirmation.block.number);
            runtime.recorder.record_filtering(FilteringRecord {
                privacy_class: "stream-metrics".into(),
                source: runtime.backend.confirmation_label().into(),
                confirmation_block_number: observed_confirmation.block.number,
                confirmation_block_hash: observed_confirmation.block.hash,
                confirmed_artifacts,
                candidate_count_before,
                candidate_count_after: candidates_after.len(),
                pool_size_before,
                pool_size_after,
            });
        }

        Ok(ScenarioReport {
            scenario: self.id().into(),
            workload: workload_label,
            status: "completed".into(),
            steps,
        })
    }
}

fn record_verifier_queue_measurements(runtime: &HarnessRuntime, block_number: u64) {
    runtime
        .recorder
        .record_verifier_queue(block_number, runtime.drain_verifier_queue_measurements());
}

fn reconcile_ineligible_candidates(
    runtime: &mut HarnessRuntime,
    registry: &mut PrivateProjectionRegistry,
) -> HarnessResult<usize> {
    let removed_stale = runtime.remove_stale_candidates()?;
    let candidates = runtime.encrypted_inclusion_candidates()?;
    Ok(removed_stale + expose_and_release_unavailable(runtime, registry, &candidates))
}

fn expose_and_release_unavailable(
    runtime: &mut HarnessRuntime,
    registry: &mut PrivateProjectionRegistry,
    candidates: &[EncryptedInclusionCandidate],
) -> usize {
    for candidate in candidates {
        registry.mark_candidate_exposed(candidate);
    }
    let mut released_count = 0usize;
    for released in registry.release_unexposed(candidates) {
        released_count += 1;
        if let Some(user) = runtime
            .users
            .iter_mut()
            .find(|user| user.label == released.user_label && user.address == released.sender)
        {
            user.clear_pending_reservation(released.anchor_nonce);
        }
    }
    released_count
}

fn ensure_selected_still_exposed(
    selected: &[EncryptedInclusionCandidate],
    current_surface: &[EncryptedInclusionCandidate],
) -> HarnessResult<()> {
    let current = current_surface
        .iter()
        .map(ProjectionKey::from_candidate)
        .collect::<HashSet<_>>();
    for candidate in selected {
        if !current.contains(&ProjectionKey::from_candidate(candidate)) {
            return Err(HarnessError::ScenarioAssertion(format!(
                "selected candidate {} is no longer exposed by the encrypted candidate surface",
                candidate.nullifier
            )));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ProjectionKey {
    nullifier: NullifierIndex,
    tx_commit: TxCommit,
    ciphertext_commitment: CiphertextCommitment,
    payload_commitment: PayloadCommitment,
}

impl ProjectionKey {
    fn from_envelope(envelope: &TxEnvelope) -> Self {
        Self {
            nullifier: envelope.nullifier(),
            tx_commit: envelope.tx_commit(),
            ciphertext_commitment: envelope.ciphertext_commitment(),
            payload_commitment: envelope.payload_commitment(),
        }
    }

    fn from_candidate(candidate: &EncryptedInclusionCandidate) -> Self {
        Self {
            nullifier: candidate.nullifier,
            tx_commit: candidate.tx_commit,
            ciphertext_commitment: candidate.ciphertext_commitment,
            payload_commitment: candidate.payload_commitment,
        }
    }

    fn record_id(self) -> B256 {
        let mut input = Vec::new();
        input.extend_from_slice(b"ghostpool-harness/projection-record/v1");
        input.extend_from_slice(self.nullifier.as_ref());
        input.extend_from_slice(self.tx_commit.as_ref());
        input.extend_from_slice(self.ciphertext_commitment.as_ref());
        input.extend_from_slice(self.payload_commitment.as_ref());
        keccak256(input)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProjectionRecordStatus {
    Admitted,
    CandidateExposed,
    Selected,
    Projected,
    ConfirmedApplied,
    Replaced,
    Ineligible,
}

#[derive(Debug, Clone)]
struct ProjectionRecord {
    user_label: String,
    sender: Address,
    anchor: ChainAnchor,
    anchor_nonce: u64,
    status: ProjectionRecordStatus,
}

#[derive(Debug, Clone)]
struct SelectedProjection {
    key: ProjectionKey,
    user_label: String,
    sender: Address,
    anchor_nonce: u64,
    included_candidate: LocalSyntheticIncludedCandidate,
    account_transition: LocalSyntheticAccountTransition,
    confirmed_artifact: ConfirmedNullifierArtifact,
}

#[derive(Debug, Clone)]
struct ReleasedProjectionReservation {
    user_label: String,
    sender: Address,
    anchor_nonce: u64,
}

#[derive(Debug, Default)]
struct PrivateProjectionRegistry {
    records: HashMap<ProjectionKey, ProjectionRecord>,
}

impl PrivateProjectionRegistry {
    fn record_admitted(
        &mut self,
        envelope: &TxEnvelope,
        user_label: String,
        sender: Address,
        anchor: ChainAnchor,
        anchor_nonce: u64,
    ) {
        self.records.insert(
            ProjectionKey::from_envelope(envelope),
            ProjectionRecord {
                user_label,
                sender,
                anchor,
                anchor_nonce,
                status: ProjectionRecordStatus::Admitted,
            },
        );
    }

    fn mark_candidate_exposed(&mut self, candidate: &EncryptedInclusionCandidate) {
        if let Some(record) = self
            .records
            .get_mut(&ProjectionKey::from_candidate(candidate))
            && matches!(
                record.status,
                ProjectionRecordStatus::Admitted | ProjectionRecordStatus::CandidateExposed
            )
        {
            record.status = ProjectionRecordStatus::CandidateExposed;
        }
    }

    fn release_unexposed(
        &mut self,
        candidates: &[EncryptedInclusionCandidate],
    ) -> Vec<ReleasedProjectionReservation> {
        let exposed = candidates
            .iter()
            .map(ProjectionKey::from_candidate)
            .collect::<HashSet<_>>();
        let mut released = Vec::new();
        for (key, record) in &mut self.records {
            if exposed.contains(key) {
                continue;
            }
            if matches!(
                record.status,
                ProjectionRecordStatus::Admitted | ProjectionRecordStatus::CandidateExposed
            ) {
                record.status = ProjectionRecordStatus::Ineligible;
                released.push(ReleasedProjectionReservation {
                    user_label: record.user_label.clone(),
                    sender: record.sender,
                    anchor_nonce: record.anchor_nonce,
                });
            }
        }
        released
    }

    fn materialize_selected(
        &mut self,
        candidates: &[EncryptedInclusionCandidate],
        domain: &ghostpool_primitives::DomainBinding,
        commitment_suite_id: &CommitmentSuiteId,
        nullifier_h2c_suite_id: &NullifierH2cSuiteId,
    ) -> HarnessResult<Vec<SelectedProjection>> {
        candidates
            .iter()
            .map(|candidate| {
                let key = ProjectionKey::from_candidate(candidate);
                let Some(record) = self.records.get_mut(&key) else {
                    return Err(HarnessError::ScenarioAssertion(format!(
                        "selected candidate {} has no private projection record",
                        candidate.nullifier
                    )));
                };
                if !matches!(record.status, ProjectionRecordStatus::CandidateExposed) {
                    return Err(HarnessError::ScenarioAssertion(format!(
                        "selected candidate {} has incompatible projection status {:?}",
                        candidate.nullifier, record.status
                    )));
                }
                if record.anchor != candidate.anchor {
                    return Err(HarnessError::ScenarioAssertion(format!(
                        "selected candidate {} anchor does not match private projection record",
                        candidate.nullifier
                    )));
                }
                record.status = ProjectionRecordStatus::Selected;
                let included_candidate = LocalSyntheticIncludedCandidate {
                    nullifier: candidate.nullifier,
                    tx_commit: candidate.tx_commit,
                    ciphertext_commitment: candidate.ciphertext_commitment,
                };
                let account_transition = LocalSyntheticAccountTransition::NonceAdvance {
                    candidate: included_candidate,
                    address: record.sender,
                    expected_nonce: record.anchor_nonce,
                    by: 1,
                };
                let confirmed_artifact = ConfirmedNullifierArtifact::encrypted_envelope(
                    domain,
                    commitment_suite_id.clone(),
                    nullifier_h2c_suite_id.clone(),
                    candidate.nullifier,
                    None,
                    Some(candidate.tx_commit),
                );
                Ok(SelectedProjection {
                    key,
                    user_label: record.user_label.clone(),
                    sender: record.sender,
                    anchor_nonce: record.anchor_nonce,
                    included_candidate,
                    account_transition,
                    confirmed_artifact,
                })
            })
            .collect()
    }

    fn mark_replaced(&mut self, old_nullifier: NullifierIndex) {
        for (key, record) in &mut self.records {
            if key.nullifier == old_nullifier
                && matches!(
                    record.status,
                    ProjectionRecordStatus::Admitted | ProjectionRecordStatus::CandidateExposed
                )
            {
                record.status = ProjectionRecordStatus::Replaced;
            }
        }
    }

    fn mark_projected(&mut self, key: ProjectionKey) {
        if let Some(record) = self.records.get_mut(&key) {
            record.status = ProjectionRecordStatus::Projected;
        }
    }

    fn mark_confirmed_applied(&mut self, key: ProjectionKey) {
        if let Some(record) = self.records.get_mut(&key) {
            record.status = ProjectionRecordStatus::ConfirmedApplied;
        }
    }
}

#[derive(Debug, Clone)]
pub struct FixedEncryptionRng {
    calls: usize,
    seed: u64,
}

impl FixedEncryptionRng {
    pub const fn new(seed: u64) -> Self {
        Self { calls: 0, seed }
    }

    fn byte(&self, base: u8, offset: u8) -> u8 {
        let seed_byte = self.seed.rotate_left(u32::from(offset)) as u8;
        let value = base ^ seed_byte;
        if value == 0 { base } else { value }
    }
}

impl RngCore for FixedEncryptionRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() & 0xFFFF_FFFF) as u32
    }

    fn next_u64(&mut self) -> u64 {
        0x0505050505050505 ^ self.seed
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let value = if self.calls == 0 {
            self.byte(9, 0)
        } else {
            self.byte(5, self.calls as u8)
        };
        dest.fill(value);
        self.calls += 1;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FixedEncryptionRng {}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_primitives::{B256, U256};
    use async_trait::async_trait;
    use ghostpool_client::{PreparedEncryptedTransaction, SignedEip1559TxBuilder};
    use ghostpool_opening::{
        DecryptionTranscript, LifecycleStamp, OpeningAdapter, OpeningContext, OpeningError,
        OpeningState,
    };
    use ghostpool_primitives::{DomainBinding, PublicMeta};
    use ghostpool_prover_backends::insecure::InsecureNativeProver;

    use super::*;
    use crate::{
        GeneratedEip1559TxConfig, HarnessBackend, HarnessLeafProver, HarnessRunConfig,
        HarnessRuntime, LifecycleRecorder, LocalEnv, OpeningLifecycleRecord,
    };

    #[derive(Debug, Clone, Copy)]
    struct BadPayloadOpeningAdapter;

    #[async_trait]
    impl OpeningAdapter for BadPayloadOpeningAdapter {
        async fn decrypt(
            &self,
            _context: &OpeningContext,
            transcript: &DecryptionTranscript,
        ) -> Result<Bytes, OpeningError> {
            Ok(transcript.bytes.clone())
        }
    }

    fn stream_config(
        blocks: u64,
        txs_per_block: usize,
        builder_capacity: usize,
        inclusion_policy: LocalBuilderPolicy,
    ) -> LocalStreamConfig {
        LocalStreamConfig {
            blocks,
            txs_per_block,
            builder_capacity,
            inclusion_policy,
            ..LocalStreamConfig::default()
        }
    }

    fn runtime(domain: &DomainBinding, user_count: usize, txs_per_user: usize) -> HarnessRuntime {
        runtime_with_config(
            domain,
            user_count,
            txs_per_user,
            HarnessRunConfig::default(),
        )
    }

    fn runtime_with_config(
        domain: &DomainBinding,
        user_count: usize,
        txs_per_user: usize,
        config: HarnessRunConfig,
    ) -> HarnessRuntime {
        runtime_with_config_and_history(domain, user_count, txs_per_user, config, 0)
    }

    fn runtime_with_config_and_history(
        domain: &DomainBinding,
        user_count: usize,
        txs_per_user: usize,
        config: HarnessRunConfig,
        history_depth: u64,
    ) -> HarnessRuntime {
        let env = LocalEnv::with_generated_users_txs_and_history(
            domain.clone(),
            user_count,
            txs_per_user,
            history_depth,
        )
        .unwrap();
        let backend: Arc<dyn HarnessBackend> = env.backend;
        let prover =
            HarnessLeafProver::InsecureNative(InsecureNativeProver::for_domain(domain).unwrap());
        HarnessRuntime::new(config, backend, prover, env.users, LifecycleRecorder::new()).unwrap()
    }

    fn runtime_with_tx_configs(
        domain: &DomainBinding,
        configs: Vec<GeneratedEip1559TxConfig>,
        txs_per_user: usize,
    ) -> HarnessRuntime {
        let env =
            LocalEnv::with_generated_user_tx_configs(domain.clone(), configs, txs_per_user, 0)
                .unwrap();
        let backend: Arc<dyn HarnessBackend> = env.backend;
        let prover =
            HarnessLeafProver::InsecureNative(InsecureNativeProver::for_domain(domain).unwrap());
        HarnessRuntime::new(
            HarnessRunConfig::default(),
            backend,
            prover,
            env.users,
            LifecycleRecorder::new(),
        )
        .unwrap()
    }

    async fn account_nonce(runtime: &HarnessRuntime, address: Address) -> u64 {
        let head = runtime.chain_view.head().unwrap().unwrap();
        runtime
            .backend
            .account_state_at_anchor(address, head.anchor())
            .await
            .unwrap()
            .nonce
    }

    fn generated_secret(byte: u8) -> SigningScalar {
        let mut secret = [0u8; 32];
        secret[31] = byte;
        SigningScalar::from_bytes(secret).unwrap()
    }

    async fn prepare_test_transaction(
        runtime: &HarnessRuntime,
        domain: &DomainBinding,
        anchor: ChainAnchor,
        secret: SigningScalar,
        max_fee_per_gas: u128,
        max_priority_fee_per_gas: u128,
        seed: u64,
    ) -> PreparedEncryptedTransaction {
        let manifest = runtime.prover.manifest().clone();
        let client_config = ClientConfig::new(
            domain.clone(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest,
        );
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let client = GhostPoolClient::new(
            client_config,
            runtime.backend.witness_provider(),
            runtime.users[0].signer_provider.clone(),
            runtime.prover.clone(),
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                Bytes::from_static(b"harness-local-epoch-1"),
                FixedEncryptionRng::new(seed),
            ),
        );
        let signed_tx = SignedEip1559TxBuilder::new(secret, 7, Address::repeat_byte(0x42))
            .max_fee_per_gas(max_fee_per_gas)
            .max_priority_fee_per_gas(max_priority_fee_per_gas)
            .sign(domain.chain_id)
            .unwrap();

        client
            .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                signed_eip1559_tx: signed_tx,
                anchor,
                encryption_context: Bytes::new(),
            })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn local_stream_one_user_advances_nonce_each_block() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 3);
        let address = runtime.users[0].address;
        let mut scenario =
            LocalStreamScenario::new(stream_config(3, 1, 1, LocalBuilderPolicy::Fifo));

        let report = scenario
            .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 3))
            .await
            .unwrap();

        assert_eq!(report.status, "completed");
        assert_eq!(account_nonce(&runtime, address).await, 10);
        assert_eq!(runtime.pool.stats().verified_count, 0);
        let records = runtime.recorder.snapshot();
        assert_eq!(records.events.len(), 4);
        assert_eq!(records.filtering.len(), 3);
        assert!(records.openings.is_empty());
    }

    #[tokio::test]
    async fn local_stream_multiple_users_advance_independently() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 2, 2);
        let addresses = runtime
            .users
            .iter()
            .map(|user| user.address)
            .collect::<Vec<_>>();
        let mut scenario =
            LocalStreamScenario::new(stream_config(2, 2, 2, LocalBuilderPolicy::Fifo));

        scenario
            .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 4))
            .await
            .unwrap();

        for address in addresses {
            assert_eq!(account_nonce(&runtime, address).await, 9);
        }
        assert_eq!(runtime.pool.stats().verified_count, 0);
    }

    #[tokio::test]
    async fn local_stream_schedule_policy_changes_block_base_fee() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 2);
        let mut config = stream_config(2, 1, 1, LocalBuilderPolicy::Fifo);
        config.base_fee_policy = LocalBaseFeePolicy::Schedule;
        let mut scenario = LocalStreamScenario::new(config);

        scenario
            .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 2))
            .await
            .unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(records.blocks.len(), 2);
        assert_eq!(records.blocks[0].base_fee_per_gas, U256::from(11));
        assert_eq!(records.blocks[1].base_fee_per_gas, U256::from(10));
    }

    #[tokio::test]
    async fn local_stream_consumes_event_scheduled_tx_arrivals_by_slot() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 2, 2);
        let mut config = stream_config(2, 2, 0, LocalBuilderPolicy::None);
        config.block_time_ms = 1_000;
        let mut scenario = LocalStreamScenario::new(config);
        let workload = Workload::new(WorkloadKind::StreamDuration, 2)
            .with_label("events:deterministic-interval:valid-fresh:txs=2:blocks=2")
            .with_events(vec![
                ScheduledEvent::new(0, WorkloadEventKind::ReplayInput, 0, "replay-input-0")
                    .with_user_index(0)
                    .with_tx_index(0),
                ScheduledEvent::new(0, WorkloadEventKind::TxArrival, 1, "tx-arrival-0")
                    .with_user_index(0)
                    .with_tx_index(0),
                ScheduledEvent::new(500, WorkloadEventKind::ProofReady, 2, "proof-ready-0")
                    .with_tx_index(0),
                ScheduledEvent::new(750, WorkloadEventKind::VerifyReady, 3, "verify-ready-0")
                    .with_tx_index(0),
                ScheduledEvent::new(1_000, WorkloadEventKind::BlockSlot, 4, "block-slot-0")
                    .with_block_number(1),
                ScheduledEvent::new(
                    1_000,
                    WorkloadEventKind::ChainEventReady,
                    5,
                    "chain-ready-0",
                )
                .with_block_number(1),
                ScheduledEvent::new(1_100, WorkloadEventKind::TxArrival, 6, "tx-arrival-1")
                    .with_user_index(1)
                    .with_tx_index(1),
                ScheduledEvent::new(2_000, WorkloadEventKind::BlockSlot, 7, "block-slot-1")
                    .with_block_number(2),
                ScheduledEvent::new(
                    2_000,
                    WorkloadEventKind::ChainEventReady,
                    8,
                    "chain-ready-1",
                )
                .with_block_number(2),
            ]);

        let report = scenario.run(&mut runtime, workload).await.unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(
            report.workload,
            "events:deterministic-interval:valid-fresh:txs=2:blocks=2"
        );
        assert_eq!(records.blocks.len(), 2);
        assert_eq!(records.workload_events.len(), 9);
        assert_eq!(records.workload_events[0].event_kind, "replay-input");
        assert!(records.workload_events[0].consumed);
        assert_eq!(
            records.workload_events[0].consumed_transition,
            "event-replay-input"
        );
        assert_eq!(records.workload_events[1].event_kind, "tx-arrival");
        assert_eq!(
            records.workload_events[1].consumed_transition,
            "slot-arrival-scheduler"
        );
        assert!(records.workload_events[1].consumed);
        assert_eq!(records.workload_events[2].event_kind, "proof-ready");
        assert!(records.workload_events[2].consumed);
        assert_eq!(
            records.workload_events[2].consumed_transition,
            "event-proof-preparation"
        );
        assert_eq!(records.workload_events[3].event_kind, "verify-ready");
        assert!(records.workload_events[3].consumed);
        assert_eq!(
            records.workload_events[3].consumed_transition,
            "event-verifier-admission"
        );
        assert_eq!(records.workload_events[4].event_kind, "block-slot");
        assert_eq!(records.workload_events[4].slot, Some(0));
        assert_eq!(records.workload_events[5].event_kind, "chain-event-ready");
        assert_eq!(records.workload_events[5].slot, Some(0));
        assert!(records.workload_events[5].consumed);
        assert_eq!(
            records.workload_events[5].consumed_transition,
            "event-chain-observation"
        );
        assert_eq!(records.workload_events[8].event_kind, "chain-event-ready");
        assert_eq!(records.workload_events[8].slot, Some(1));
        assert!(records.workload_events[8].consumed);
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.step_id == "event-replay-input-0-0")
        );
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.step_id == "event-proof-ready-0-0")
        );
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.step_id == "event-verify-ready-0-0")
        );
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.step_id == "event-chain-ready-0-1")
        );
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.step_id == "event-chain-ready-1-2")
        );
        assert_eq!(records.blocks[0].prepared_count, 1);
        assert_eq!(records.blocks[1].prepared_count, 1);
        assert_eq!(runtime.pool.stats().verified_count, 2);
    }

    #[tokio::test]
    async fn local_stream_seed_changes_encrypted_candidate_artifacts_deterministically() {
        async fn first_ciphertext_commitment(seed: u64) -> CiphertextCommitment {
            let domain = DomainBinding::local();
            let mut runtime = runtime(&domain, 1, 1);
            let mut config = stream_config(1, 1, 1, LocalBuilderPolicy::Fifo);
            config.seed = seed;
            let mut scenario = LocalStreamScenario::new(config);

            scenario
                .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 1))
                .await
                .unwrap();

            runtime.recorder.snapshot().inclusion_candidates[0].ciphertext_commitment
        }

        let seed_zero_a = first_ciphertext_commitment(0).await;
        let seed_zero_b = first_ciphertext_commitment(0).await;
        let seed_one = first_ciphertext_commitment(1).await;

        assert_eq!(seed_zero_a, seed_zero_b);
        assert_ne!(seed_zero_a, seed_one);
    }

    #[tokio::test]
    async fn future_nonce_prepare_failure_leaves_no_encrypted_candidate() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 1);
        let initial_event = runtime.observe_next_event().await.unwrap();
        let ChainEvent::NewBlock(initial_block) = initial_event else {
            panic!("local runtime should start with a block");
        };
        let anchor = initial_block.block.anchor();
        let secret = generated_secret(7);
        let signed_tx = SignedEip1559TxBuilder::new(secret, 8, Address::repeat_byte(0x42))
            .sign(domain.chain_id)
            .unwrap();
        let manifest = runtime.prover.manifest().clone();
        let client_config = ClientConfig::new(
            domain.clone(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let client = GhostPoolClient::new(
            client_config,
            runtime.backend.witness_provider(),
            runtime.users[0].signer_provider.clone(),
            runtime.prover.clone(),
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                Bytes::from_static(b"harness-local-epoch-1"),
                FixedEncryptionRng::new(0),
            ),
        );

        let result = client
            .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                signed_eip1559_tx: signed_tx,
                anchor,
                encryption_context: Bytes::new(),
            })
            .await;

        if let Err(err) = &result {
            runtime.recorder.record_error(ErrorRecord::new(
                anchor.block_number + 1,
                0,
                "prepare",
                "expected-failure",
                Some("user-0".into()),
                err.to_string(),
            ));
        }
        assert!(result.is_err());
        let records = runtime.recorder.snapshot();
        assert_eq!(records.errors.len(), 1);
        assert_eq!(records.errors[0].privacy_class, "restricted-diagnostic");
        assert_eq!(records.errors[0].phase, "prepare");
        assert_eq!(runtime.pool.stats().verified_count, 0);
        assert!(runtime.encrypted_inclusion_candidates().unwrap().is_empty());
    }

    #[tokio::test]
    async fn invalid_opening_is_restricted_diagnostic_not_builder_input() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 1);
        let initial_event = runtime.observe_next_event().await.unwrap();
        let ChainEvent::NewBlock(initial_block) = initial_event else {
            panic!("local runtime should start with a block");
        };
        let anchor = initial_block.block.anchor();
        let prepared =
            prepare_test_transaction(&runtime, &domain, anchor, generated_secret(7), 100, 2, 0)
                .await;
        let envelope = prepared.envelope.clone();
        let nullifier = envelope.nullifier();
        let tx_commit = envelope.tx_commit();
        runtime
            .pool
            .submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();

        let transcript = DecryptionTranscript::new(1, vec![0x02, 0x01, 101]);
        let state = runtime
            .apply_opening(&BadPayloadOpeningAdapter, nullifier, tx_commit, &transcript)
            .await
            .unwrap();
        assert!(matches!(
            state,
            OpeningState::OpenedInvalidPayloadCommitment { .. }
        ));
        runtime
            .recorder
            .record_opening(OpeningLifecycleRecord::from_state(
                "user-0",
                nullifier,
                tx_commit,
                transcript.scheme_id,
                transcript.hash(),
                &state,
            ));
        let candidates = runtime.encrypted_inclusion_candidates().unwrap();
        runtime
            .recorder
            .record_inclusion_candidates(anchor.block_number + 1, &candidates);
        let diagnostics = runtime.opened_payload_diagnostics().unwrap();
        runtime
            .recorder
            .record_opened_payload_diagnostics("before-confirmation", &diagnostics);

        let records = runtime.recorder.snapshot();
        assert!(diagnostics.is_empty());
        assert_eq!(records.openings.len(), 1);
        assert_eq!(
            records.openings[0].result,
            "opened-invalid-payload-commitment"
        );
        assert_eq!(records.opened_payload_diagnostics.len(), 0);
        assert_eq!(records.inclusion_candidates.len(), 1);
        assert_eq!(
            records.inclusion_candidates[0].privacy_class,
            "builder-visible-simulation"
        );
        assert_eq!(records.inclusion_candidates[0].nullifier, nullifier);
    }

    #[tokio::test]
    async fn adversarial_scenario_records_invalid_opening_and_duplicate_rejection() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 3);
        let mut scenario = AdversarialScenario::new(AdversarialConfig::default());

        let report = scenario
            .run(
                &mut runtime,
                Workload::new(WorkloadKind::InvalidOpeningMix, 2).with_label("adversarial-test"),
            )
            .await
            .unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(report.status, "completed");
        assert_eq!(records.openings.len(), 1);
        assert_eq!(
            records.openings[0].result,
            "opened-invalid-payload-commitment"
        );
        assert_eq!(records.opened_payload_diagnostics.len(), 0);
        assert!(
            records
                .errors
                .iter()
                .any(|record| { record.phase == "submit" && record.status == "expected-failure" })
        );
        assert!(
            records
                .errors
                .iter()
                .any(|record| { record.phase == "opening" && record.status == "expected-failure" })
        );
        assert_eq!(
            records
                .txs
                .iter()
                .filter(|record| record.stage == "prepared" && record.status == "ok")
                .count(),
            1
        );
        assert_eq!(
            records
                .txs
                .iter()
                .filter(|record| record.stage == "submitted" && record.status == "ok")
                .count(),
            1
        );
        assert_eq!(records.inclusion_candidates.len(), 1);
        assert_eq!(records.inclusions.len(), 0);
        assert_eq!(records.pool_metrics[0].rejected_count, 2);
    }

    #[tokio::test]
    async fn adversarial_scenario_records_extended_fee_and_stale_rejections() {
        let domain = DomainBinding::local();
        let mut configs = vec![GeneratedEip1559TxConfig::default(); 3];
        configs[1] = GeneratedEip1559TxConfig::default()
            .max_fee_per_gas(1)
            .max_priority_fee_per_gas(1)
            .label("generated-eip1559:underpriced");
        let mut runtime = runtime_with_tx_configs(&domain, configs, 3);
        let mut scenario = AdversarialScenario::new(AdversarialConfig {
            extended_negative_mix: true,
            ..AdversarialConfig::default()
        });

        let report = scenario
            .run(
                &mut runtime,
                Workload::new(WorkloadKind::InvalidOpeningMix, 4).with_label("adversarial-test"),
            )
            .await
            .unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(report.status, "completed");
        assert_eq!(
            records
                .txs
                .iter()
                .filter(|record| record.stage == "prepared")
                .count(),
            6
        );
        assert!(records.errors.iter().any(|record| {
            record.phase == "submit" && record.reason.contains("invalid ciphertext commitment")
        }));
        assert!(records.errors.iter().any(|record| {
            record.phase == "submit" && record.reason.contains("proof verification failed")
        }));
        assert!(records.errors.iter().any(|record| {
            record.phase == "prepare" && record.reason.contains("fee cap below base fee")
        }));
        assert!(records.errors.iter().any(|record| {
            record.phase == "submit"
                && record
                    .reason
                    .contains("public fee cap below anchor base fee")
        }));
        assert!(
            records
                .errors
                .iter()
                .any(|record| record.reason.contains("stale or non-canonical leaf anchor"))
        );
        assert!(
            records
                .events
                .iter()
                .any(|record| record.source == "local-synthetic-adversarial-stale-anchor")
        );
        let filtering = records.filtering.last().unwrap();
        assert!(records.events.iter().any(|record| {
            record.block_number == filtering.confirmation_block_number
                && record.block_hash == filtering.confirmation_block_hash
        }));
        assert_eq!(
            records
                .pool_metrics
                .last()
                .map(|record| record.rejected_count),
            Some(7)
        );
    }

    #[tokio::test]
    async fn adversarial_scenario_records_repeated_round_pressure() {
        let domain = DomainBinding::local();
        let mut configs = vec![GeneratedEip1559TxConfig::default(); 6];
        for index in [1usize, 4] {
            configs[index] = GeneratedEip1559TxConfig::default()
                .max_fee_per_gas(1)
                .max_priority_fee_per_gas(1)
                .label("generated-eip1559:underpriced");
        }
        let mut runtime = runtime_with_tx_configs(&domain, configs, 3);
        let mut scenario = AdversarialScenario::new(AdversarialConfig {
            rounds: 2,
            extended_negative_mix: true,
            ..AdversarialConfig::default()
        });

        let report = scenario
            .run(
                &mut runtime,
                Workload::new(WorkloadKind::InvalidOpeningMix, 14).with_label("adversarial-test"),
            )
            .await
            .unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(report.status, "completed");
        assert_eq!(
            records
                .txs
                .iter()
                .filter(|record| record.stage == "prepared")
                .count(),
            12
        );
        assert_eq!(
            records
                .txs
                .iter()
                .filter(|record| record.stage == "submitted" && record.status == "ok")
                .count(),
            2
        );
        assert_eq!(records.inclusion_candidates.len(), 2);
        assert_eq!(records.openings.len(), 2);
        assert_eq!(
            records
                .pool_metrics
                .last()
                .map(|record| record.rejected_count),
            Some(14)
        );
        assert!(
            records
                .errors
                .iter()
                .any(|record| record.slot == 1 && record.reason.contains("stale"))
        );
    }

    #[tokio::test]
    async fn retention_scenario_rolls_back_confirmed_nullifier_on_reorg() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 2);
        let mut scenario = RetentionScenario::new(RetentionConfig::default());

        let report = scenario
            .run(
                &mut runtime,
                Workload::new(WorkloadKind::ReplayRange, 1).with_label("retention-test"),
            )
            .await
            .unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(report.status, "completed");
        assert!(records.events.iter().any(|record| {
            record.event_kind == "new-block" && record.confirmed_nullifier_count == 1
        }));
        assert!(records.events.iter().any(|record| {
            record.event_kind == "reorg" && record.confirmed_nullifier_count == 1
        }));
        assert!(
            records
                .errors
                .iter()
                .any(|record| record.phase == "submit" && record.status == "expected-failure")
        );
        assert_eq!(
            records
                .txs
                .iter()
                .filter(|record| record.stage == "submitted" && record.status == "ok")
                .count(),
            1
        );
        assert_eq!(
            records
                .txs
                .iter()
                .filter(|record| {
                    record.stage == "submitted" && record.status == "post-reorg-readmit-ok"
                })
                .count(),
            1
        );
        assert_eq!(
            records
                .inclusion_candidates
                .iter()
                .filter(|record| record.candidate_status == "selected")
                .count(),
            1
        );
        assert_eq!(records.inclusions.len(), 1);
        assert_eq!(records.filtering.len(), 1);
        assert_eq!(records.filtering[0].confirmed_artifacts.len(), 1);
        assert_eq!(records.filtering[0].pool_size_before, 1);
        assert_eq!(records.filtering[0].pool_size_after, 0);
        assert!(
            records
                .pool_metrics
                .iter()
                .any(|record| record.rejected_count == 1)
        );
        assert!(
            records
                .pool_metrics
                .iter()
                .any(|record| record.confirmed_applied_count == 1)
        );
        assert_eq!(runtime.pool.stats().verified_count, 1);
        assert_eq!(runtime.encrypted_inclusion_candidates().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn retention_scenario_records_plaintext_dleq_mixed_namespace() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 2);
        let mut scenario = RetentionScenario::new(RetentionConfig {
            confirmation_kind: RetentionConfirmationKind::PlaintextDleq,
            ..RetentionConfig::default()
        });

        let report = scenario
            .run(
                &mut runtime,
                Workload::new(WorkloadKind::ReplayRange, 1)
                    .with_label("retention-mixed-namespace-test"),
            )
            .await
            .unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(report.status, "completed");
        let artifact = &records.filtering[0].confirmed_artifacts[0];
        assert_eq!(
            artifact.source_kind,
            ghostpool_primitives::ConfirmedNullifierSourceKind::PlaintextDleq
        );
        assert!(artifact.tx_commit.is_none());
        assert!(artifact.plaintext_certificate_hash.is_some());
        assert_eq!(
            artifact.nullifier_index, records.inclusions[0].nullifier,
            "plaintext DLEQ artifact must consume the encrypted candidate namespace"
        );
        assert_eq!(records.filtering[0].candidate_count_before, 1);
        assert_eq!(records.filtering[0].candidate_count_after, 0);
    }

    #[tokio::test]
    async fn retention_scenario_records_batch_and_depth_sweep() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 2);
        let mut scenario = RetentionScenario::new(RetentionConfig {
            confirmed_batch_size: 3,
            reorg_depth_blocks: 2,
            ..RetentionConfig::default()
        });

        let report = scenario
            .run(
                &mut runtime,
                Workload::new(WorkloadKind::ReplayRange, 3).with_label("retention-batch-test"),
            )
            .await
            .unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(report.status, "completed");
        assert!(
            records
                .events
                .iter()
                .any(|record| record.source == "local-synthetic-retention-depth"
                    && record.confirmed_nullifier_count == 3)
        );
        assert!(records.events.iter().any(|record| {
            record.event_kind == "reorg" && record.confirmed_nullifier_count == 6
        }));
        assert_eq!(records.filtering[0].confirmed_artifacts.len(), 3);
        assert!(
            records
                .pool_metrics
                .iter()
                .any(|record| record.confirmed_applied_count == 3)
        );
        assert_eq!(runtime.pool.stats().verified_count, 1);
        assert_eq!(runtime.encrypted_inclusion_candidates().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn replacement_winner_only_is_recorded_as_encrypted_candidate_artifact() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 1);
        let initial_event = runtime.observe_next_event().await.unwrap();
        let ChainEvent::NewBlock(initial_block) = initial_event else {
            panic!("local runtime should start with a block");
        };
        let anchor = initial_block.block.anchor();
        let secret = generated_secret(7);
        let first =
            prepare_test_transaction(&runtime, &domain, anchor, secret.clone(), 100, 2, 0).await;
        let first_commit = first.envelope.tx_commit();
        let second = prepare_test_transaction(&runtime, &domain, anchor, secret, 120, 3, 1).await;
        let second_commit = second.envelope.tx_commit();

        assert!(matches!(
            runtime
                .pool
                .submit(TransactionOrigin::Local, first.envelope)
                .await
                .unwrap(),
            SubmitResult::Verified
        ));
        assert!(matches!(
            runtime
                .pool
                .submit(TransactionOrigin::Local, second.envelope)
                .await
                .unwrap(),
            SubmitResult::Replaced { .. }
        ));
        let candidates = runtime.encrypted_inclusion_candidates().unwrap();
        runtime
            .recorder
            .record_inclusion_candidates(anchor.block_number + 1, &candidates);

        let records = runtime.recorder.snapshot();
        assert_eq!(records.inclusion_candidates.len(), 1);
        assert_eq!(records.inclusion_candidates[0].tx_commit, second_commit);
        assert_ne!(records.inclusion_candidates[0].tx_commit, first_commit);
        assert_eq!(records.inclusion_candidates[0].candidate_sequence, 1);
    }

    #[tokio::test]
    async fn local_stream_capacity_defers_non_included_candidates() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 2, 1);
        let addresses = runtime
            .users
            .iter()
            .map(|user| user.address)
            .collect::<Vec<_>>();
        let mut scenario =
            LocalStreamScenario::new(stream_config(1, 2, 1, LocalBuilderPolicy::Fifo));

        scenario
            .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 2))
            .await
            .unwrap();

        assert_eq!(runtime.pool.stats().verified_count, 1);
        assert_eq!(runtime.encrypted_inclusion_candidates().unwrap().len(), 1);
        let nonces = [
            account_nonce(&runtime, addresses[0]).await,
            account_nonce(&runtime, addresses[1]).await,
        ];
        assert_eq!(nonces.iter().filter(|nonce| **nonce == 8).count(), 1);
        assert_eq!(nonces.iter().filter(|nonce| **nonce == 7).count(), 1);
        let records = runtime.recorder.snapshot();
        let filtering = records.filtering.last().unwrap();
        assert_eq!(filtering.candidate_count_before, 2);
        assert_eq!(filtering.candidate_count_after, 1);
        assert_eq!(records.inclusion_candidates.len(), 2);
        assert_eq!(
            records
                .inclusion_candidates
                .iter()
                .filter(|record| record.candidate_status == "selected")
                .count(),
            1
        );
        assert!(records.inclusion_candidates.iter().any(|record| {
            record.candidate_status == "deferred"
                && record.filter_reason.as_deref() == Some("builder-capacity")
        }));
    }

    #[tokio::test]
    async fn local_stream_none_policy_emits_empty_blocks_without_projection() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 1);
        let address = runtime.users[0].address;
        let mut scenario =
            LocalStreamScenario::new(stream_config(2, 1, 1, LocalBuilderPolicy::None));

        scenario
            .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 1))
            .await
            .unwrap();

        let head = runtime.chain_view.head().unwrap().unwrap();
        assert_eq!(head.number, 102);
        assert_eq!(account_nonce(&runtime, address).await, 7);
        assert_eq!(runtime.pool.stats().verified_count, 1);
        assert_eq!(runtime.encrypted_inclusion_candidates().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn local_stream_zero_builder_capacity_emits_empty_blocks_under_fifo() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 1);
        let address = runtime.users[0].address;
        let mut scenario =
            LocalStreamScenario::new(stream_config(1, 1, 0, LocalBuilderPolicy::Fifo));

        scenario
            .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 1))
            .await
            .unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(records.blocks[0].candidate_count, 1);
        assert_eq!(records.blocks[0].included_count, 0);
        assert_eq!(records.inclusions.len(), 0);
        assert_eq!(account_nonce(&runtime, address).await, 7);
        assert_eq!(runtime.pool.stats().verified_count, 1);
        assert_eq!(runtime.encrypted_inclusion_candidates().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn local_stream_releases_pending_when_candidate_leaves_encrypted_surface() {
        let domain = DomainBinding::local();
        let mut run_config = HarnessRunConfig::default();
        run_config.pool_config.block_window = 1;
        let mut runtime = runtime_with_config(&domain, 1, 1, run_config);
        let address = runtime.users[0].address;
        let mut scenario =
            LocalStreamScenario::new(stream_config(3, 1, 0, LocalBuilderPolicy::None));

        scenario
            .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 1))
            .await
            .unwrap();

        assert_eq!(account_nonce(&runtime, address).await, 7);
        assert_eq!(runtime.users[0].pending_reservations(), 0);
        assert_eq!(runtime.encrypted_inclusion_candidates().unwrap().len(), 0);
        assert_eq!(runtime.pool.stats().verified_count, 0);
    }

    #[tokio::test]
    async fn local_stream_skips_stale_anchor_nonce_with_confirmations() {
        let domain = DomainBinding::local();
        let mut run_config = HarnessRunConfig::default();
        run_config.anchor_policy.confirmations = 1;
        let mut runtime = runtime_with_config_and_history(&domain, 1, 2, run_config, 1);
        let address = runtime.users[0].address;
        let mut scenario =
            LocalStreamScenario::new(stream_config(2, 1, 1, LocalBuilderPolicy::Fifo));

        scenario
            .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 2))
            .await
            .unwrap();

        assert_eq!(account_nonce(&runtime, address).await, 8);
        let records = runtime.recorder.snapshot();
        assert_eq!(records.blocks.len(), 2);
        assert_eq!(records.blocks[0].prepared_count, 1);
        assert_eq!(records.blocks[0].included_count, 1);
        assert_eq!(records.blocks[1].prepared_count, 0);
        assert_eq!(records.blocks[1].included_count, 0);
        assert!(records.scheduler.iter().any(|record| {
            record.slot == 1
                && record.decision == "selected"
                && record.reason == "stale-anchor-nonce"
                && record.anchor_nonce == 7
        }));
    }

    #[tokio::test]
    async fn local_stream_does_not_sign_duplicate_pending_anchor_nonce() {
        let domain = DomainBinding::local();
        let mut runtime = runtime(&domain, 1, 2);
        let mut scenario = LocalStreamScenario::new(LocalStreamConfig {
            blocks: 2,
            txs_per_block: 1,
            builder_capacity: 0,
            max_in_flight_per_user: 2,
            inclusion_policy: LocalBuilderPolicy::None,
            ..LocalStreamConfig::default()
        });

        scenario
            .run(&mut runtime, Workload::new(WorkloadKind::StreamDuration, 2))
            .await
            .unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(records.txs.len(), 2);
        assert!(records.scheduler.iter().any(|record| {
            record.slot == 1
                && record.decision == "selected"
                && record.reason == "pending-anchor-nonce"
                && record.anchor_nonce == 7
        }));
        assert_eq!(runtime.pool.stats().verified_count, 1);
        assert_eq!(runtime.users[0].pending_reservations(), 1);
    }

    #[test]
    fn local_stream_config_rejects_zero_block_time() {
        let config = LocalStreamConfig {
            block_time_ms: 0,
            ..LocalStreamConfig::default()
        };

        assert!(matches!(
            config.validate(),
            Err(HarnessError::InvalidConfig(message))
                if message == "local stream requires block_time_ms > 0"
        ));
    }

    fn candidate(sequence: u64, max_fee_per_gas: u64) -> EncryptedInclusionCandidate {
        let byte = (sequence as u8).saturating_add(1);
        EncryptedInclusionCandidate {
            nullifier: NullifierIndex::from_raw(B256::repeat_byte(byte)),
            tx_commit: TxCommit::from_raw(B256::repeat_byte(byte.wrapping_add(10))),
            payload_commitment: PayloadCommitment::from_raw(B256::repeat_byte(
                byte.wrapping_add(20),
            )),
            ciphertext_commitment: CiphertextCommitment::from_raw(B256::repeat_byte(
                byte.wrapping_add(30),
            )),
            public_meta: PublicMeta::new(
                21_000,
                U256::from(max_fee_per_gas),
                U256::from(max_fee_per_gas / 10),
            ),
            anchor: ChainAnchor::new(
                B256::repeat_byte(0xAA),
                100,
                B256::repeat_byte(0xBB),
                U256::from(10),
            ),
            admitted_at: LifecycleStamp::at_block(100),
            candidate_sequence: sequence,
        }
    }

    #[test]
    fn builder_policy_selects_without_projection_registry() {
        let candidates = vec![candidate(0, 100), candidate(1, 300), candidate(2, 200)];

        let selected = LocalBuilderPolicy::FeeDesc.select(&candidates, 2);

        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].public_meta.max_fee_per_gas, U256::from(300));
        assert_eq!(selected[1].public_meta.max_fee_per_gas, U256::from(200));
    }

    #[test]
    fn selected_candidate_recheck_fails_closed_when_surface_changes() {
        let selected = vec![candidate(0, 100)];
        let current_surface = vec![candidate(1, 100)];

        let err = ensure_selected_still_exposed(&selected, &current_surface).unwrap_err();

        assert!(
            matches!(err, HarnessError::ScenarioAssertion(message) if message.contains("no longer exposed"))
        );
    }
}
