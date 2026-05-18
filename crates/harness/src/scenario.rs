//! Scenario and workload execution.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, U256, keccak256};
use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_chain::{
    BlockId, ChainEvent,
    ethereum::{
        LocalSyntheticAccountTransition, LocalSyntheticBlockProjection,
        LocalSyntheticIncludedCandidate, LocalSyntheticProjectionMode,
    },
};
use ghostpool_client::{
    ClientConfig, GhostPoolClient, PrepareEncryptedTransactionRequest,
    Secp256k1EciesEncryptionAdapter,
};
use ghostpool_crypto::SigningScalar;
use ghostpool_mempool::{EncryptedInclusionCandidate, SubmitResult, TransactionOrigin};
use ghostpool_primitives::{
    ChainAnchor, CiphertextCommitment, CommitmentSuiteId, ConfirmedNullifierArtifact,
    NullifierH2cSuiteId, NullifierIndex, PayloadCommitment, TxCommit, TxEnvelope,
};
use ghostpool_prover::LeafProver;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    AccountStateRecord, BlockLifecycleRecord, ErrorRecord, FilteringRecord, HarnessError,
    HarnessResult, HarnessRuntime, HarnessUserTxRequest, InclusionRecord, PoolMetricsRecord,
    ProjectionLinkRecord, SchedulerDecisionRecord, StepMeasurement, TxLifecycleRecord,
    WitnessLifecycleRecord,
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
}

impl Workload {
    /// Stable workload label.
    pub fn label(&self) -> String {
        format!("{}:{}", self.kind.as_str(), self.tx_count)
    }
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
        if users.is_empty() || self.config.txs_per_block == 0 {
            return Vec::new();
        }
        let mut selected = Vec::new();
        let mut examined = 0usize;
        while examined < users.len() && selected.len() < self.config.txs_per_block {
            let index = (self.scheduler_cursor + examined) % users.len();
            if users[index].has_pending_capacity(self.config.max_in_flight_per_user) {
                selected.push(index);
            }
            examined += 1;
        }
        self.scheduler_cursor = (self.scheduler_cursor + examined) % users.len();
        selected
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
        let workload_label = workload.label();
        let domain = runtime.domain();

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
            let mut anchor_states = Vec::with_capacity(runtime.users.len());
            for user_index in 0..runtime.users.len() {
                let address = runtime.users[user_index].address;
                anchor_states.push(
                    runtime
                        .backend
                        .account_state_at_anchor(address, anchor)
                        .await?,
                );
            }
            let scheduled = self.schedule_user_indices(&runtime.users);
            let scheduled_set = scheduled.iter().copied().collect::<HashSet<_>>();
            for (user_index, user) in runtime.users.iter().enumerate() {
                let has_capacity = user.has_pending_capacity(self.config.max_in_flight_per_user);
                let anchor_nonce = anchor_states[user_index].nonce;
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

            let mut prepared_count = 0usize;
            let mut submitted_count = 0usize;
            let mut replacement_count = 0usize;

            for user_index in scheduled {
                let (user_label, signer_provider, signed_tx) = {
                    let anchor_account_state = anchor_states[user_index];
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
                let encryption_adapter = Secp256k1EciesEncryptionAdapter::new(
                    recipient,
                    Bytes::from_static(b"harness-local-epoch-1"),
                    FixedEncryptionRng::new(self.config.seed ^ slot ^ (user_index as u64)),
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
                        signed_eip1559_tx: signed_tx.signed_tx,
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
                prepared_count += 1;
                steps.push(StepMeasurement::ok(
                    format!("prepare-{slot}-{user_index}"),
                    format!("prepare encrypted tx for {user_label}"),
                    started.elapsed(),
                ));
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

                let started = Instant::now();
                let submit_result = match runtime
                    .pool
                    .submit(TransactionOrigin::Local, prepared.envelope)
                    .await
                {
                    Ok(result) => result,
                    Err(err) => {
                        runtime.recorder.record_error(ErrorRecord::new(
                            target_block_number,
                            slot,
                            "submit",
                            "invariant-failure",
                            Some(user_label.clone()),
                            err.to_string(),
                        ));
                        return Err(err.into());
                    }
                };
                submitted_count += 1;
                steps.push(StepMeasurement::ok(
                    format!("submit-{slot}-{user_index}"),
                    format!("submit encrypted tx for {user_label}"),
                    started.elapsed(),
                ));
                runtime.recorder.record_tx(TxLifecycleRecord::from_envelope(
                    "submitted",
                    "ok",
                    user_label.clone(),
                    signed_tx.label,
                    signed_tx.sender,
                    signed_tx.nonce,
                    signed_tx_len,
                    &envelope,
                    &prepared.preparation_report,
                ));
                if let SubmitResult::Replaced { old_nullifier } = submit_result {
                    replacement_count += 1;
                    registry.mark_replaced(old_nullifier);
                }
                registry.record_admitted(
                    &envelope,
                    user_label,
                    signed_tx.sender,
                    anchor,
                    signed_tx.nonce,
                );
                runtime.users[user_index].record_pending_reservation(signed_tx.nonce);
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

            let observed_confirmation = runtime.observe_next_event().await?;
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
            });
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
struct FixedEncryptionRng {
    calls: usize,
    seed: u64,
}

impl FixedEncryptionRng {
    const fn new(seed: u64) -> Self {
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
        HarnessBackend, HarnessLeafProver, HarnessRunConfig, HarnessRuntime, LifecycleRecorder,
        LocalEnv, OpeningLifecycleRecord,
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
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::StreamDuration,
                    tx_count: 3,
                },
            )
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
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::StreamDuration,
                    tx_count: 4,
                },
            )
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
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::StreamDuration,
                    tx_count: 2,
                },
            )
            .await
            .unwrap();

        let records = runtime.recorder.snapshot();
        assert_eq!(records.blocks.len(), 2);
        assert_eq!(records.blocks[0].base_fee_per_gas, U256::from(11));
        assert_eq!(records.blocks[1].base_fee_per_gas, U256::from(10));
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
                .run(
                    &mut runtime,
                    Workload {
                        kind: WorkloadKind::StreamDuration,
                        tx_count: 1,
                    },
                )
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
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::StreamDuration,
                    tx_count: 2,
                },
            )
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
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::StreamDuration,
                    tx_count: 1,
                },
            )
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
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::StreamDuration,
                    tx_count: 1,
                },
            )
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
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::StreamDuration,
                    tx_count: 1,
                },
            )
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
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::StreamDuration,
                    tx_count: 2,
                },
            )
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
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::StreamDuration,
                    tx_count: 2,
                },
            )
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
}
