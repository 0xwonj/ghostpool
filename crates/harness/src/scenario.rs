//! Scenario and workload execution.

use std::time::Instant;

use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_chain::ChainEvent;
use ghostpool_client::{
    ClientConfig, GhostPoolClient, PrepareEncryptedTransactionRequest,
    Secp256k1EciesEncryptionAdapter,
};
use ghostpool_crypto::SigningScalar;
use ghostpool_mempool::TransactionOrigin;
use ghostpool_opening::{DecryptionTranscript, Secp256k1EciesOpeningAdapter};
use ghostpool_primitives::ConfirmedNullifierArtifact;
use ghostpool_prover::LeafProver;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::{
    FilteringRecord, HarnessError, HarnessResult, HarnessRuntime, OpeningLifecycleRecord,
    StepMeasurement, TxLifecycleRecord, WitnessLifecycleRecord,
};

/// Supported workload families.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkloadKind {
    /// One user, one transaction.
    SingleTx,
    /// N transactions, normally across N users for one anchor.
    BatchN,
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
            Self::SingleTx => "single-tx",
            Self::BatchN => "batch-n",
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
    /// Single transaction workload.
    pub const fn single_tx() -> Self {
        Self {
            kind: WorkloadKind::SingleTx,
            tx_count: 1,
        }
    }

    /// Stable workload label.
    pub fn label(&self) -> String {
        match self.kind {
            WorkloadKind::SingleTx => self.kind.as_str().into(),
            _ => format!("{}:{}", self.kind.as_str(), self.tx_count),
        }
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

/// Encrypted transaction admission scenario.
#[derive(Debug, Default)]
pub struct EncryptedTxScenario;

#[async_trait]
impl Scenario for EncryptedTxScenario {
    fn id(&self) -> &'static str {
        "encrypted-tx"
    }

    async fn run(
        &mut self,
        runtime: &mut HarnessRuntime,
        workload: Workload,
    ) -> HarnessResult<ScenarioReport> {
        if runtime.users.is_empty() {
            return Err(HarnessError::InvalidConfig(
                "encrypted-tx requires at least one harness user".into(),
            ));
        }
        if workload.tx_count == 0 {
            return Err(HarnessError::InvalidConfig(
                "encrypted-tx workload requires tx_count > 0".into(),
            ));
        }
        if workload.tx_count > runtime.users.len() {
            return Err(HarnessError::InvalidConfig(format!(
                "encrypted-tx workload requests {} txs but only {} users are available for one-anchor execution",
                workload.tx_count,
                runtime.users.len()
            )));
        }

        let mut steps = Vec::new();
        let workload_label = workload.label();
        let domain = runtime.domain();

        let started = Instant::now();
        let initial_event = runtime.observe_next_event().await?;
        if !matches!(initial_event, ChainEvent::NewBlock(_)) {
            return Err(HarnessError::ScenarioAssertion(
                "encrypted-tx local lifecycle requires an initial new block event".into(),
            ));
        }
        steps.push(StepMeasurement::ok(
            "observe-initial-block",
            "observe initial canonical block",
            started.elapsed(),
        ));

        let started = Instant::now();
        let anchor = runtime.select_anchor(runtime.config.anchor_policy)?;
        steps.push(StepMeasurement::ok(
            "select-anchor",
            "select exact chain anchor from observed view",
            started.elapsed(),
        ));

        let manifest = runtime.prover.manifest().clone();
        let client_config = ClientConfig::new(
            domain.clone(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest.clone(),
        );
        let recipient_secret = SigningScalar::from_bytes([11u8; 32])?;
        let recipient = recipient_secret.public_key();
        let opening_adapter = Secp256k1EciesOpeningAdapter::new(recipient_secret);
        let witness_provider = runtime.backend.witness_provider();
        let prover = runtime.prover.clone();
        let mut submitted = Vec::with_capacity(workload.tx_count);

        for index in 0..workload.tx_count {
            let (user_label, signer_provider, signed_tx) = {
                let user = &mut runtime.users[index];
                let signed_tx = user
                    .next_tx(domain.chain_id, anchor, workload_label.clone())
                    .await?
                    .ok_or_else(|| {
                        HarnessError::ScenarioAssertion(format!(
                            "user {} transaction source exhausted before workload completion",
                            user.label
                        ))
                    })?;
                (user.label.clone(), user.signer_provider.clone(), signed_tx)
            };
            let encryption_adapter = Secp256k1EciesEncryptionAdapter::new(
                recipient,
                Bytes::from_static(b"harness-local-epoch-1"),
                FixedEncryptionRng::new(),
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
            let prepared = client
                .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                    signed_eip1559_tx: signed_tx.signed_tx,
                    anchor,
                    encryption_context: Bytes::new(),
                })
                .await?;
            steps.push(StepMeasurement::ok(
                format!("prepare-{index}"),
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
                witness_report: prepared.witness_report.clone(),
                prover_report: prepared.prover_report.clone(),
            });

            let started = Instant::now();
            runtime
                .pool
                .submit(TransactionOrigin::Local, prepared.envelope)
                .await?;
            steps.push(StepMeasurement::ok(
                format!("submit-{index}"),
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
            submitted.push((user_label, envelope));
        }

        for (index, (user_label, envelope)) in submitted.iter().enumerate() {
            let transcript = DecryptionTranscript::new(
                envelope.encryption_header().scheme_id,
                envelope
                    .encryption_header()
                    .public_encryption_transcript
                    .clone(),
            );
            let started = Instant::now();
            let state = runtime
                .apply_opening(
                    &opening_adapter,
                    envelope.nullifier(),
                    envelope.tx_commit(),
                    &transcript,
                )
                .await?;
            steps.push(StepMeasurement::ok(
                format!("open-{index}"),
                format!("apply ECIES opening for {user_label}"),
                started.elapsed(),
            ));
            runtime
                .recorder
                .record_opening(OpeningLifecycleRecord::from_state(
                    user_label.clone(),
                    envelope.nullifier(),
                    envelope.tx_commit(),
                    transcript.scheme_id,
                    transcript.hash(),
                    &state,
                ));
            if !state.is_opened_valid() {
                return Err(HarnessError::ScenarioAssertion(format!(
                    "opening for {user_label} did not produce a valid payload"
                )));
            }
        }

        let started = Instant::now();
        let ready_before = runtime.builder_ready_payloads()?;
        runtime
            .recorder
            .record_builder_payloads("before-confirmation", &ready_before);
        if ready_before.len() != workload.tx_count {
            return Err(HarnessError::ScenarioAssertion(format!(
                "expected {} builder-ready payloads before confirmation, got {}",
                workload.tx_count,
                ready_before.len()
            )));
        }
        steps.push(StepMeasurement::ok(
            "builder-ready-before-confirmation",
            "assert builder-ready payloads before confirmation",
            started.elapsed(),
        ));

        let confirmed_artifacts = submitted
            .iter()
            .map(|(_, envelope)| {
                ConfirmedNullifierArtifact::encrypted_envelope(
                    &domain,
                    manifest.commitment_suite_id.clone(),
                    manifest.nullifier_h2c_suite_id.clone(),
                    envelope.nullifier(),
                    None,
                    Some(envelope.tx_commit()),
                )
            })
            .collect::<Vec<_>>();
        let pool_size_before = runtime.pool.stats().verified_count;
        let builder_ready_before = ready_before.len();

        let started = Instant::now();
        let published_block = runtime
            .publish_local_confirmation(confirmed_artifacts.clone())
            .await?;
        steps.push(StepMeasurement::ok(
            "publish-confirmation-block",
            "publish local confirmation block",
            started.elapsed(),
        ));

        let started = Instant::now();
        let observed_confirmation = runtime.observe_next_event().await?;
        let ChainEvent::NewBlock(observed_confirmation) = observed_confirmation else {
            return Err(HarnessError::ScenarioAssertion(
                "confirmation publication should yield a new block event".into(),
            ));
        };
        if observed_confirmation.block != published_block {
            return Err(HarnessError::ScenarioAssertion(
                "observed confirmation block does not match published block".into(),
            ));
        }
        steps.push(StepMeasurement::ok(
            "observe-confirmation-block",
            "observe confirmation block and apply filtering",
            started.elapsed(),
        ));

        let started = Instant::now();
        let ready_after = runtime.builder_ready_payloads()?;
        if !ready_after.is_empty() {
            return Err(HarnessError::ScenarioAssertion(format!(
                "expected no builder-ready payloads after confirmation, got {}",
                ready_after.len()
            )));
        }
        let pool_size_after = runtime.pool.stats().verified_count;
        runtime.recorder.record_filtering(FilteringRecord {
            source: runtime.backend.confirmation_label().into(),
            confirmation_block_number: observed_confirmation.block.number,
            confirmation_block_hash: observed_confirmation.block.hash,
            confirmed_artifacts,
            builder_ready_before,
            builder_ready_after: ready_after.len(),
            pool_size_before,
            pool_size_after,
        });
        steps.push(StepMeasurement::ok(
            "builder-ready-after-confirmation",
            "assert confirmed nullifiers filter builder-ready payloads",
            started.elapsed(),
        ));

        Ok(ScenarioReport {
            scenario: self.id().into(),
            workload: workload_label,
            status: "completed".into(),
            steps,
        })
    }
}

#[derive(Debug, Clone)]
struct FixedEncryptionRng {
    calls: usize,
}

impl FixedEncryptionRng {
    const fn new() -> Self {
        Self { calls: 0 }
    }
}

impl RngCore for FixedEncryptionRng {
    fn next_u32(&mut self) -> u32 {
        0x05050505
    }

    fn next_u64(&mut self) -> u64 {
        0x0505050505050505
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let value = if self.calls == 0 { 9 } else { 5 };
        dest.fill(value);
        self.calls += 1;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FixedEncryptionRng {}
