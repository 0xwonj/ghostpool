//! Harness artifact bundle types and writers.

use std::{
    fs::{self, File},
    io::{BufWriter, Write},
    path::Path,
    process::Command,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{Address, B256, keccak256};
use ghostpool_chain::{BlockInfo, ChainEvent};
use ghostpool_client::{PreparationReport, WitnessProviderReport};
use ghostpool_mempool::BuilderReadyPayload;
use ghostpool_opening::OpeningState;
use ghostpool_primitives::{
    AdmissionDomainId, ChainAnchor, CiphertextCommitment, CommitmentSuiteId,
    ConfirmedNullifierArtifact, EncryptionBindingSuiteId, NullifierH2cSuiteId, NullifierIndex,
    PayloadCommitment, TxCommit, TxEnvelope,
};
use ghostpool_proof_types::{ProofBackendKind, ProofMode};
use ghostpool_prover::ProverReport;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::{
    BackendCapabilities, ChainBackendKind, HarnessResult, HarnessUserManifest, ScenarioReport,
};

/// One timed scenario step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepMeasurement {
    /// Stable step identifier.
    pub step_id: String,
    /// Human-readable label.
    pub label: String,
    /// Wall-clock nanoseconds.
    pub elapsed_ns: u128,
    /// Step status.
    pub status: String,
}

/// Records collected from the executed transaction lifecycle.
#[derive(Debug, Clone, Default)]
pub struct LifecycleRecorder {
    inner: Arc<RwLock<LifecycleRecords>>,
}

impl LifecycleRecorder {
    /// Create an empty lifecycle recorder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot all recorded lifecycle data.
    pub fn snapshot(&self) -> LifecycleRecords {
        self.inner.read().clone()
    }

    /// Record an observed chain event.
    pub fn record_chain_event(&self, event: &ChainEvent, source: &str) {
        let mut inner = self.inner.write();
        let sequence = inner.events.len() as u64;
        let observed_at_unix_ms = unix_ms();
        match event {
            ChainEvent::NewBlock(event) => {
                inner.events.push(ChainEventRecord::new_block(
                    source,
                    sequence,
                    observed_at_unix_ms,
                    &event.block,
                    &event.confirmed_nullifier_artifacts,
                ));
            }
            ChainEvent::Reorg(event) => {
                inner.events.push(ChainEventRecord {
                    event_kind: "reorg".into(),
                    source: source.into(),
                    cursor: format!("event-{sequence}"),
                    observed_at_unix_ms,
                    block_number: event
                        .added
                        .last()
                        .map(|event| event.block.number)
                        .unwrap_or(event.split_block),
                    block_hash: event
                        .added
                        .last()
                        .map(|event| event.block.hash)
                        .unwrap_or_default(),
                    parent_hash: event
                        .added
                        .last()
                        .map(|event| event.block.parent_hash)
                        .unwrap_or_default(),
                    state_root: event
                        .added
                        .last()
                        .map(|event| event.block.state_root)
                        .unwrap_or_default(),
                    confirmed_nullifier_count: event
                        .added
                        .iter()
                        .map(|event| event.confirmed_nullifier_artifacts.len())
                        .sum(),
                    confirmed_nullifiers: event
                        .added
                        .iter()
                        .flat_map(|event| {
                            event
                                .confirmed_nullifier_artifacts
                                .iter()
                                .map(|artifact| artifact.nullifier_index)
                        })
                        .collect(),
                });
            }
        }
    }

    /// Record a transaction lifecycle transition.
    pub fn record_tx(&self, record: TxLifecycleRecord) {
        self.inner.write().txs.push(record);
    }

    /// Record witness and prover evidence.
    pub fn record_witness(&self, record: WitnessLifecycleRecord) {
        self.inner.write().witnesses.push(record);
    }

    /// Record an opening attempt.
    pub fn record_opening(&self, record: OpeningLifecycleRecord) {
        self.inner.write().openings.push(record);
    }

    /// Record builder-ready outputs observed at a lifecycle phase.
    pub fn record_builder_payloads(&self, phase: &str, payloads: &[BuilderReadyPayload]) {
        let mut inner = self.inner.write();
        inner.outputs.extend(
            payloads
                .iter()
                .map(|payload| BuilderPayloadRecord::from_payload(phase, payload)),
        );
    }

    /// Record a confirmation/filtering assertion.
    pub fn record_filtering(&self, record: FilteringRecord) {
        self.inner.write().filtering.push(record);
    }
}

/// Snapshot of lifecycle records written into JSONL files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LifecycleRecords {
    /// Chain events.
    pub events: Vec<ChainEventRecord>,
    /// Transaction preparation/submission/filtering records.
    pub txs: Vec<TxLifecycleRecord>,
    /// Witness/prover records.
    pub witnesses: Vec<WitnessLifecycleRecord>,
    /// Opening records.
    pub openings: Vec<OpeningLifecycleRecord>,
    /// Builder-ready output records.
    pub outputs: Vec<BuilderPayloadRecord>,
    /// Confirmation/filtering records.
    pub filtering: Vec<FilteringRecord>,
}

/// JSONL record for one observed chain event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainEventRecord {
    /// Event kind.
    pub event_kind: String,
    /// Event source label.
    pub source: String,
    /// Runtime cursor.
    pub cursor: String,
    /// Observation timestamp in milliseconds since Unix epoch.
    pub observed_at_unix_ms: u128,
    /// Canonical block number associated with the event.
    pub block_number: u64,
    /// Canonical block hash associated with the event.
    pub block_hash: B256,
    /// Parent block hash.
    pub parent_hash: B256,
    /// State root.
    pub state_root: B256,
    /// Confirmed nullifier artifact count.
    pub confirmed_nullifier_count: usize,
    /// Confirmed nullifiers in event order.
    pub confirmed_nullifiers: Vec<NullifierIndex>,
}

impl ChainEventRecord {
    fn new_block(
        source: &str,
        sequence: u64,
        observed_at_unix_ms: u128,
        block: &BlockInfo,
        artifacts: &[ConfirmedNullifierArtifact],
    ) -> Self {
        Self {
            event_kind: "new-block".into(),
            source: source.into(),
            cursor: format!("event-{sequence}"),
            observed_at_unix_ms,
            block_number: block.number,
            block_hash: block.hash,
            parent_hash: block.parent_hash,
            state_root: block.state_root,
            confirmed_nullifier_count: artifacts.len(),
            confirmed_nullifiers: artifacts
                .iter()
                .map(|artifact| artifact.nullifier_index)
                .collect(),
        }
    }
}

/// JSONL record for one transaction lifecycle transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxLifecycleRecord {
    /// Lifecycle stage.
    pub stage: String,
    /// Stage status.
    pub status: String,
    /// User label.
    pub user_label: String,
    /// Transaction source label.
    pub tx_source: String,
    /// Sender address.
    pub sender: Address,
    /// Sender nonce.
    pub nonce: u64,
    /// Nullifier.
    pub nullifier: NullifierIndex,
    /// Transaction commitment.
    pub tx_commit: TxCommit,
    /// Anchor used by the envelope.
    pub anchor: ChainAnchor,
    /// Payload commitment.
    pub payload_commitment: PayloadCommitment,
    /// Ciphertext commitment.
    pub ciphertext_commitment: CiphertextCommitment,
    /// Signed transaction byte length.
    pub signed_tx_len: usize,
    /// Ciphertext byte length.
    pub ciphertext_len: usize,
    /// Ciphertext diagnostic hash.
    pub ciphertext_hash: B256,
    /// Encryption evidence label.
    pub encryption_label: String,
    /// Randomness evidence label.
    pub encryption_randomness: String,
}

impl TxLifecycleRecord {
    /// Build a transaction record from an admitted envelope.
    #[allow(clippy::too_many_arguments)]
    pub fn from_envelope(
        stage: impl Into<String>,
        status: impl Into<String>,
        user_label: impl Into<String>,
        tx_source: impl Into<String>,
        sender: Address,
        nonce: u64,
        signed_tx_len: usize,
        envelope: &TxEnvelope,
        preparation: &PreparationReport,
    ) -> Self {
        Self {
            stage: stage.into(),
            status: status.into(),
            user_label: user_label.into(),
            tx_source: tx_source.into(),
            sender,
            nonce,
            nullifier: envelope.nullifier(),
            tx_commit: envelope.tx_commit(),
            anchor: envelope.anchor(),
            payload_commitment: envelope.payload_commitment(),
            ciphertext_commitment: envelope.ciphertext_commitment(),
            signed_tx_len,
            ciphertext_len: envelope.ciphertext().len(),
            ciphertext_hash: keccak256(envelope.ciphertext()),
            encryption_label: preparation.encryption_label.clone(),
            encryption_randomness: "deterministic-local-fixed-rng".into(),
        }
    }
}

/// JSONL record tying exact witness and prover reports to one prepared tx.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessLifecycleRecord {
    /// User label.
    pub user_label: String,
    /// Nullifier.
    pub nullifier: NullifierIndex,
    /// Exact-block witness report.
    pub witness_report: WitnessProviderReport,
    /// Prover report.
    pub prover_report: ProverReport,
}

/// JSONL record for one opening attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpeningLifecycleRecord {
    /// User label.
    pub user_label: String,
    /// Nullifier.
    pub nullifier: NullifierIndex,
    /// Transaction commitment.
    pub tx_commit: TxCommit,
    /// Opening scheme identifier.
    pub scheme_id: u16,
    /// Hash of the opening transcript.
    pub transcript_hash: B256,
    /// Coarse result label.
    pub result: String,
    /// Decrypted payload length when valid.
    pub payload_len: Option<usize>,
}

impl OpeningLifecycleRecord {
    /// Build an opening record from the resulting pool state.
    pub fn from_state(
        user_label: impl Into<String>,
        nullifier: NullifierIndex,
        tx_commit: TxCommit,
        scheme_id: u16,
        transcript_hash: B256,
        state: &OpeningState,
    ) -> Self {
        let (result, payload_len) = match state {
            OpeningState::OpenedValid { payload, .. } => {
                ("opened-valid", Some(payload.payload.len()))
            }
            OpeningState::OpenedInvalidPayloadCommitment { .. } => {
                ("opened-invalid-payload-commitment", None)
            }
            OpeningState::OpenedInvalidCiphertext { .. } => ("opened-invalid-ciphertext", None),
            OpeningState::AdmittedPreDecryption => ("admitted-pre-decryption", None),
            OpeningState::ExpiredUnopened { .. } => ("expired-unopened", None),
        };
        Self {
            user_label: user_label.into(),
            nullifier,
            tx_commit,
            scheme_id,
            transcript_hash,
            result: result.into(),
            payload_len,
        }
    }
}

/// JSONL record for one builder-ready output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderPayloadRecord {
    /// Lifecycle phase.
    pub phase: String,
    /// Nullifier.
    pub nullifier: NullifierIndex,
    /// Transaction commitment.
    pub tx_commit: TxCommit,
    /// Payload length.
    pub payload_len: usize,
    /// Diagnostic payload hash.
    pub payload_hash: B256,
    /// Admission anchor.
    pub anchor: ChainAnchor,
    /// Admission block number.
    pub admitted_block_number: u64,
    /// Opening block number.
    pub opened_block_number: u64,
}

impl BuilderPayloadRecord {
    fn from_payload(phase: &str, payload: &BuilderReadyPayload) -> Self {
        Self {
            phase: phase.into(),
            nullifier: payload.nullifier,
            tx_commit: payload.tx_commit,
            payload_len: payload.payload.len(),
            payload_hash: keccak256(&payload.payload),
            anchor: payload.anchor,
            admitted_block_number: payload.admitted_at.block_number,
            opened_block_number: payload.opened_at.block_number,
        }
    }
}

/// JSONL record for confirmation-driven filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilteringRecord {
    /// Filtering source label.
    pub source: String,
    /// Confirmation block number.
    pub confirmation_block_number: u64,
    /// Confirmation block hash.
    pub confirmation_block_hash: B256,
    /// Confirmed artifacts applied.
    pub confirmed_artifacts: Vec<ConfirmedNullifierArtifact>,
    /// Builder-ready count before confirmation.
    pub builder_ready_before: usize,
    /// Builder-ready count after confirmation.
    pub builder_ready_after: usize,
    /// Pool size before confirmation.
    pub pool_size_before: usize,
    /// Pool size after confirmation.
    pub pool_size_after: usize,
}

impl StepMeasurement {
    /// Create an ok step from a duration.
    pub fn ok(step_id: impl Into<String>, label: impl Into<String>, elapsed: Duration) -> Self {
        Self {
            step_id: step_id.into(),
            label: label.into(),
            elapsed_ns: elapsed.as_nanos(),
            status: "ok".into(),
        }
    }
}

/// Paper/evidence claim boundary recorded in the bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimBoundary {
    /// Claim name.
    pub claim: String,
    /// Evidence label.
    pub evidence_label: String,
    /// Limitation or caveat.
    pub limitation: String,
}

/// Best-effort host metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostMetadata {
    /// Rust compiler version.
    pub rustc: String,
    /// Operating system/kernel string.
    pub os: String,
    /// CPU model string, if available.
    pub cpu_model: String,
}

/// Descriptor for one planned or executed harness run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessRunDescriptor {
    /// Scenario identifier.
    pub scenario: String,
    /// Workload label.
    pub workload: String,
    /// Chain backend label.
    pub chain_backend: String,
    /// Chain backend kind.
    pub chain_backend_kind: ChainBackendKind,
    /// Backend capabilities.
    pub backend_capabilities: BackendCapabilities,
    /// Event source label.
    pub event_source: String,
    /// Transaction source label.
    pub tx_source: String,
    /// Prover label.
    pub prover: String,
    /// Opening source label.
    pub opening_source: String,
    /// Confirmation source label.
    pub confirmation_source: String,
    /// EVM chain ID.
    pub chain_id: u64,
    /// GhostPool protocol version.
    pub protocol_version: u8,
    /// Admission domain ID.
    pub admission_domain_id: AdmissionDomainId,
    /// Proof backend manifest hash.
    pub proof_manifest_hash: B256,
    /// Proof backend kind.
    pub proof_backend_kind: ProofBackendKind,
    /// Proof mode.
    pub proof_mode: ProofMode,
    /// Commitment suite ID.
    pub commitment_suite_id: CommitmentSuiteId,
    /// Nullifier H2C suite ID.
    pub nullifier_h2c_suite_id: NullifierH2cSuiteId,
    /// Encryption binding suite ID.
    pub encryption_binding_suite_id: EncryptionBindingSuiteId,
    /// Users participating in the run.
    pub users: Vec<HarnessUserManifest>,
}

/// Harness artifact manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessManifest {
    /// Artifact schema version.
    pub schema_version: u32,
    /// Generation timestamp in milliseconds since Unix epoch.
    pub generated_at_unix_ms: u128,
    /// Code revision from `git rev-parse HEAD`, if available.
    pub code_revision: String,
    /// Whether the worktree had uncommitted changes.
    pub dirty_worktree: bool,
    /// Command line that generated the bundle.
    pub command_line: Vec<String>,
    /// Crate/package that generated the bundle.
    pub package: String,
    /// Target binary.
    pub target: String,
    /// Run descriptor.
    pub run: HarnessRunDescriptor,
    /// Feature flags selected for this harness run.
    pub feature_flags: Vec<String>,
    /// Host metadata.
    pub host: HostMetadata,
    /// Claim boundaries for paper use.
    pub claims: Vec<ClaimBoundary>,
}

impl HarnessManifest {
    /// Build a manifest from a run descriptor.
    pub fn from_descriptor(
        command_line: Vec<String>,
        run: HarnessRunDescriptor,
        records: &LifecycleRecords,
    ) -> Self {
        Self {
            schema_version: 1,
            generated_at_unix_ms: unix_ms(),
            code_revision: git_output(&["rev-parse", "HEAD"]).unwrap_or_else(|| "unknown".into()),
            dirty_worktree: git_output(&["status", "--porcelain"])
                .map(|out| !out.trim().is_empty())
                .unwrap_or(true),
            command_line,
            package: env!("CARGO_PKG_NAME").into(),
            target: "ghostpool-harness".into(),
            claims: observed_claims(&run, records),
            run,
            feature_flags: feature_flags(),
            host: HostMetadata {
                rustc: command_output("rustc", &["-V"]).unwrap_or_else(|| "unknown".into()),
                os: command_output("uname", &["-a"]).unwrap_or_else(|| std::env::consts::OS.into()),
                cpu_model: cpu_model().unwrap_or_else(|| "unknown".into()),
            },
        }
    }
}

/// Summary emitted with one bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessSummary {
    /// Number of scenario runs.
    pub runs: usize,
    /// Number of successful runs.
    pub successful_runs: usize,
    /// Reports.
    pub reports: Vec<ScenarioReport>,
}

/// Complete artifact bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessArtifactBundle {
    /// Manifest.
    pub manifest: HarnessManifest,
    /// Summary.
    pub summary: HarnessSummary,
}

/// Write a harness artifact bundle.
pub fn write_artifact_bundle(
    out_dir: impl AsRef<Path>,
    manifest: &HarnessManifest,
    summary: &HarnessSummary,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    let out_dir = out_dir.as_ref();
    fs::create_dir_all(out_dir)?;
    write_json(out_dir.join("manifest.json"), manifest)?;
    write_json(out_dir.join("summary.json"), summary)?;
    write_json(out_dir.join("claims.json"), &manifest.claims)?;
    write_jsonl(out_dir.join("users.jsonl"), &manifest.run.users)?;
    let mut file = BufWriter::new(File::create(out_dir.join("steps.jsonl"))?);
    for report in &summary.reports {
        for step in &report.steps {
            serde_json::to_writer(&mut file, step)?;
            file.write_all(b"\n")?;
        }
    }
    write_jsonl(out_dir.join("events.jsonl"), &records.events)?;
    write_jsonl(out_dir.join("txs.jsonl"), &records.txs)?;
    write_jsonl(out_dir.join("witnesses.jsonl"), &records.witnesses)?;
    write_jsonl(out_dir.join("openings.jsonl"), &records.openings)?;
    write_jsonl(out_dir.join("filtering.jsonl"), &records.filtering)?;
    fs::create_dir_all(out_dir.join("outputs"))?;
    write_jsonl(
        out_dir.join("outputs").join("builder_payloads.jsonl"),
        &records.outputs,
    )?;
    Ok(())
}

fn observed_claims(run: &HarnessRunDescriptor, records: &LifecycleRecords) -> Vec<ClaimBoundary> {
    let prepared = records
        .txs
        .iter()
        .any(|record| record.stage == "prepared" && record.status == "ok");
    let submitted = records
        .txs
        .iter()
        .any(|record| record.stage == "submitted" && record.status == "ok");
    let opened = records
        .openings
        .iter()
        .any(|record| record.result == "opened-valid");
    let builder_ready = records
        .outputs
        .iter()
        .any(|record| record.phase == "before-confirmation");
    let filtered = records
        .filtering
        .iter()
        .any(|record| record.builder_ready_before > 0 && record.builder_ready_after == 0);

    vec![
        ClaimBoundary {
            claim: "Client-path encrypted transaction admission".into(),
            evidence_label: if prepared && submitted {
                format!("observed:{}:{}", run.scenario, run.chain_backend)
            } else {
                format!("not-claimed:{}:{}", run.scenario, run.chain_backend)
            },
            limitation:
                "claim is limited to recorded lifecycle stages in txs.jsonl and witnesses.jsonl"
                    .into(),
        },
        ClaimBoundary {
            claim: "ECIES opening to builder-ready payload".into(),
            evidence_label: if opened && builder_ready {
                "observed-local-ecies-opening".into()
            } else {
                "not-claimed".into()
            },
            limitation:
                "local harness uses deterministic ECIES randomness for reproducible evidence, not production randomness evidence"
                    .into(),
        },
        ClaimBoundary {
            claim: "Confirmed-nullifier filtering".into(),
            evidence_label: if filtered {
                run.confirmation_source.clone()
            } else {
                "not-claimed".into()
            },
            limitation:
                "local runs use synthetic confirmed-nullifier artifacts; real chain extraction must use a backend-specific extractor"
                    .into(),
        },
        ClaimBoundary {
            claim: "Proof evidence".into(),
            evidence_label: run.prover.clone(),
            limitation:
                "insecure-native and SP1 compressed modes are not admission-grade custom-circuit ZK evidence"
                    .into(),
        },
    ]
}

fn write_json(path: impl AsRef<Path>, value: &impl Serialize) -> HarnessResult<()> {
    let file = File::create(path)?;
    serde_json::to_writer_pretty(file, value)?;
    Ok(())
}

fn write_jsonl<T: Serialize>(path: impl AsRef<Path>, values: &[T]) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    for value in values {
        serde_json::to_writer(&mut file, value)?;
        file.write_all(b"\n")?;
    }
    Ok(())
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn git_output(args: &[&str]) -> Option<String> {
    command_output("git", args)
}

fn command_output(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn cpu_model() -> Option<String> {
    let cpuinfo = fs::read_to_string("/proc/cpuinfo").ok()?;
    cpuinfo
        .lines()
        .find_map(|line| line.strip_prefix("model name"))
        .and_then(|line| {
            line.split_once(':')
                .map(|(_, value)| value.trim().to_owned())
        })
}

fn feature_flags() -> Vec<String> {
    let mut flags = Vec::new();
    if cfg!(feature = "json-rpc") {
        flags.push("json-rpc".into());
    }
    if cfg!(feature = "sp1") {
        flags.push("sp1".into());
    }
    flags
}
