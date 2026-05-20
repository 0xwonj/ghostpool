//! Harness artifact bundle types and writers.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs::{self, File},
    io::{BufWriter, Write},
    path::Path,
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use alloy_primitives::{Address, B256, U256, hex, keccak256};
use ghostpool_chain::{ChainEvent, NewBlockEvent};
use ghostpool_client::{PreparationReport, WitnessProviderKind, WitnessProviderReport};
use ghostpool_mempool::{EncryptedInclusionCandidate, OpenedPayloadDiagnostic};
use ghostpool_opening::OpeningState;
use ghostpool_primitives::{
    AdmissionDomainId, ChainAnchor, CiphertextCommitment, CommitmentSuiteId,
    ConfirmedNullifierArtifact, ConfirmedNullifierSourceKind, EncryptionBindingSuiteId,
    NullifierH2cSuiteId, NullifierIndex, PayloadCommitment, TxCommit, TxEnvelope,
};
use ghostpool_proof_types::{ProofBackendKind, ProofMode};
use ghostpool_prover::ProverReport;
use ghostpool_statement::AccountProofWitness;
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::{
    BackendCapabilities, ChainBackendKind, HarnessError, HarnessResult, HarnessUserManifest,
    ProofCorpusEntry, ScenarioReport, ScheduledEvent, VerifierQueueMeasurement,
    VerifierQueueSnapshot, WorkloadEventKind, parse_proof_corpus_sampling_seed,
};

const FORBIDDEN_BUILDER_FIELDS: &[&str] = &[
    "sender",
    "address",
    "nonce",
    "value",
    "calldata",
    "signed_tx",
    "signed_transaction_bytes",
    "decrypted_payload",
    "plaintext_payload",
    "payload_hash",
    "payload_len",
    "ciphertext_hash",
    "projection_record",
    "private_projection",
    "projection_record_id",
    "user_label",
];

static TEST_CLEAN_PROVENANCE: AtomicBool = AtomicBool::new(false);

#[doc(hidden)]
pub fn set_test_clean_provenance(enabled: bool) {
    TEST_CLEAN_PROVENANCE.store(enabled, Ordering::SeqCst);
}

const TX_LIFECYCLE_STAGES: &[&str] = &["prepared", "submitted"];
const PREPARED_TX_LIFECYCLE_STATUSES: &[&str] = &["ok", "negative-control", "source-not-submitted"];
const SUBMITTED_TX_LIFECYCLE_STATUSES: &[&str] = &[
    "ok",
    "expected-failure",
    "confirmed-rejected",
    "post-reorg-readmit-ok",
];
#[cfg(test)]
const TX_LIFECYCLE_STATUSES: &[&str] = &[
    "ok",
    "expected-failure",
    "negative-control",
    "confirmed-rejected",
    "post-reorg-readmit-ok",
    "source-not-submitted",
];
const OPENING_RESULTS: &[&str] = &[
    "opened-valid",
    "opened-invalid-payload-commitment",
    "opened-invalid-ciphertext",
    "admitted-pre-decryption",
    "expired-unopened",
];
const ERROR_PHASES: &[&str] = &["prepare", "submit", "opening", "replay-input"];
const ERROR_STATUSES: &[&str] = &["expected-failure", "invariant-failure"];
const CANDIDATE_STATUSES: &[&str] = &["exposed", "selected", "deferred"];
const CANDIDATE_DEFERRAL_REASONS: &[&str] = &["builder-capacity", "builder-policy-none"];
const INCLUSION_POLICIES: &[&str] = &[
    "fifo",
    "fee-desc",
    "retention-confirmation-injection",
    "reth-live-submit",
];
const FILTERING_SOURCES: &[&str] = &[
    "local-synthetic",
    "recorded",
    "reth-canonical-header-observation",
    "reth-live-submit",
    "external-or-none",
    "local-synthetic-retention-injection",
    "adversarial-negative-workload",
];
const STREAM_INCLUSION_POLICIES: &[&str] = &[
    "fifo",
    "fee-desc",
    "none",
    "adversarial-negative-control",
    "retention-reorg",
];
const STREAM_CLOCK_MODES: &[&str] = &["virtual", "realtime"];
const STREAM_STATE_PROJECTIONS: &[&str] = &[
    "nonce-only",
    "retention-reorg-no-projection",
    "adversarial-no-projection",
];
const STREAM_OPENING_POLICIES: &[&str] = &["none", "invalid-payload-mix"];
const STREAM_BASE_FEE_POLICIES: &[&str] = &["constant", "schedule"];
const ARRIVAL_MODELS: &[&str] = &["deterministic-interval", "poisson", "bursty", "trace"];
const WORKLOAD_MIX_LABELS: &[&str] = &[
    "valid-fresh",
    "stale-anchor",
    "duplicate-nullifier",
    "invalid-proof",
    "replacement",
    "underpriced",
    "malformed-ciphertext",
    "confirmed-nullifier-resubmission",
    "valid-fresh-e2e-latency",
];
const SUMMARY_REPORT_STATUSES: &[&str] = &["completed"];
const STEP_STATUSES: &[&str] = &["ok"];
const METRIC_PRIVACY_CLASS: &str = "aggregate";
const METRIC_UNITS: &[&str] = &[
    "count", "s", "tx/s", "tx", "workers", "ratio", "ns", "bytes",
];
#[cfg(test)]
const CALIBRATION_MODES: &[&str] = &["fixture", "real"];
#[cfg(test)]
const CALIBRATION_BACKENDS: &[&str] = &["insecure-native", "sp1-compressed"];
const CALIBRATION_MODELS: &[&str] = &["logical-delay", "modeled-queue", "proof-corpus-replay"];
const VERIFIER_QUEUE_EVIDENCE_KINDS: &[&str] = &["measured-wall-clock", "modeled-queue"];
const PROOF_CORPUS_BINDINGS: &[&str] = &["manifest-hash+public-input-hash"];
const CHAIN_BACKEND_LABELS: &[&str] = &["local-synthetic", "recorded", "json-rpc", "reth"];
const PROOF_BACKEND_LABELS: &[&str] = &["insecure-native", "sp1-compressed"];
const OPENING_SOURCE_LABELS: &[&str] = &["none", "diagnostic-invalid-opening"];
const CONFIRMATION_SOURCE_LABELS: &[&str] = &[
    "local-synthetic",
    "recorded",
    "external-or-none",
    "reth-canonical-header-observation",
    "reth-live-submit",
    "local-synthetic-retention-reorg",
];
const RETH_LIVE_SUBMIT_STEP_IDS: &[&str] = &[
    "prepare-reth-live-exact-witness-tx",
    "submit-reth-live-envelope",
    "observe-reth-live-builder-inclusion",
    "observe-reth-live-confirmation",
];
#[cfg(test)]
const ARTIFACT_PRIVACY_CLASSES: &[&str] = &[
    "aggregate",
    "user-private",
    "validator-visible",
    "builder-visible",
    "restricted-simulator",
];
#[cfg(test)]
const VALIDATION_FILE_STATUSES: &[&str] = &["pass", "fail", "not-applicable"];
#[cfg(test)]
const VALIDATION_REPORT_STATUSES: &[&str] = &["pass", "fail"];
#[cfg(test)]
const VALIDATION_GATE_NAMES: &[&str] = &[
    "config",
    "schema",
    "boundary",
    "anchor",
    "count",
    "consistency",
    "calibration",
    "claim",
    "provenance",
    "reproducibility",
];
#[cfg(test)]
const CLIENT_PATH_COVERAGE_LABELS: &[&str] = &["real-client-prepare-path", "not-claimed"];
#[cfg(test)]
const BUILDER_SURFACE_LABELS: &[&str] =
    &["encrypted-candidate-public-metadata-only", "not-claimed"];
#[cfg(test)]
const CHAIN_EVIDENCE_LABELS: &[&str] = &[
    "local-synthetic",
    "recorded-replay",
    "json-rpc-exact-block",
    "reth-anchor",
    "reth-live-submit",
];
#[cfg(test)]
const LOCAL_SYNTHETIC_PROJECTION_LABELS: &[&str] = &[
    "not-applicable",
    "nonce-only",
    "retention-reorg-no-projection",
    "adversarial-no-projection",
];
#[cfg(test)]
const ZK_EVIDENCE_LABELS: &[&str] = &[
    "fixture-or-reference-only",
    "calibrated-verifier-logical-delay",
    "calibrated-verifier-modeled-queue",
    "calibrated-verifier-proof-corpus-replay",
    "calibrated-prover-from-real-artifact",
    "insecure-native",
    "sp1-compressed",
];
#[cfg(test)]
const PROOF_BACKEND_KINDS: &[&str] = &["Fixture", "Native", "Sp1", "Risc0"];
#[cfg(test)]
const PROOF_MODES: &[&str] = &[
    "Fixture",
    "NativeReference",
    "Sp1Core",
    "Sp1Compressed",
    "Sp1Groth16",
    "Sp1Plonk",
    "Risc0Composite",
    "Risc0Succinct",
    "Risc0Groth16",
    "Risc0DevFake",
];
#[cfg(test)]
const WITNESS_PROVIDER_KINDS: &[&str] = &["Mock", "LocalSynthetic", "JsonRpc", "Reth"];
const WORKLOAD_EVENT_KINDS: &[&str] = &[
    "tx-arrival",
    "proof-ready",
    "verify-ready",
    "block-slot",
    "chain-event-ready",
    "replay-input",
];
const WORKLOAD_CONSUMED_TRANSITIONS: &[&str] = &[
    "slot-arrival-scheduler",
    "block-loop-boundary",
    "event-proof-preparation",
    "event-verifier-admission",
    "event-chain-observation",
    "event-replay-input",
];
const WORKLOAD_UNCONSUMED_TRANSITIONS: &[&str] = &[
    "recorded-unconsumed-proof-ready",
    "recorded-unconsumed-verify-ready",
    "recorded-unconsumed-chain-event-ready",
    "recorded-unconsumed-replay-input",
];
const WORKLOAD_TRANSITIONS: &[&str] = &[
    "slot-arrival-scheduler",
    "block-loop-boundary",
    "event-proof-preparation",
    "event-verifier-admission",
    "event-chain-observation",
    "event-replay-input",
    "recorded-unconsumed-proof-ready",
    "recorded-unconsumed-verify-ready",
    "recorded-unconsumed-chain-event-ready",
    "recorded-unconsumed-replay-input",
];

const EXTERNAL_JSON_SCHEMA_VALIDATOR: &str = r#"
import csv
import json
import sys
from pathlib import Path

from jsonschema.validators import validator_for

schema_path = Path(sys.argv[1])
artifact_path = Path(sys.argv[2])
artifact_format = sys.argv[3]
expected_header = sys.argv[4]

with schema_path.open("r", encoding="utf-8") as handle:
    schema = json.load(handle)

validator_cls = validator_for(schema)
validator_cls.check_schema(schema)
validator = validator_cls(schema)

def fail(label, message):
    print(f"{label}: {message}", file=sys.stderr)
    raise SystemExit(1)

def validate_instance(instance, label):
    errors = sorted(validator.iter_errors(instance), key=lambda error: list(error.path))
    if errors:
        fail(label, errors[0].message)

if artifact_format == "json":
    with artifact_path.open("r", encoding="utf-8") as handle:
        validate_instance(json.load(handle), str(artifact_path))
elif artifact_format == "jsonl":
    with artifact_path.open("r", encoding="utf-8") as handle:
        for index, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                instance = json.loads(line)
            except json.JSONDecodeError as error:
                fail(f"line {index}", str(error))
            validate_instance(instance, f"line {index}")
elif artifact_format == "csv":
    text = artifact_path.read_text(encoding="utf-8")
    validate_instance(text, str(artifact_path))
    first_line = text.splitlines()[0] if text.splitlines() else ""
    if first_line != expected_header:
        fail(str(artifact_path), f"CSV header {first_line!r} does not match expected {expected_header!r}")
else:
    fail(str(artifact_path), f"unsupported artifact format {artifact_format}")
"#;

const EXTERNAL_JSON_VALUE_SCHEMA_TEXT_VALIDATOR: &str = r#"
import json
import sys

from jsonschema.validators import validator_for

instance_label = sys.argv[1]

payload = json.loads(sys.stdin.read())
schema = payload["schema"]
instance = payload["instance"]

validator_cls = validator_for(schema)
validator_cls.check_schema(schema)
validator = validator_cls(schema)

errors = sorted(validator.iter_errors(instance), key=lambda error: list(error.path))
if errors:
    error = errors[0]
    path = "$"
    for part in error.path:
        if isinstance(part, int):
            path += f"[{part}]"
        else:
            path += f".{part}"
    print(f"{instance_label}{path}: {error.message}", file=sys.stderr)
    raise SystemExit(1)
"#;

pub fn checked_in_artifact_schema_text(schema: &str) -> Option<&'static str> {
    checked_in_schema_text(schema)
}

pub fn validate_json_file_against_schema_text(
    schema_name: &str,
    schema_text: &str,
    artifact_path: &Path,
) -> Result<(), String> {
    let instance: serde_json::Value =
        serde_json::from_reader(File::open(artifact_path).map_err(|err| {
            format!(
                "external draft-2020-12 schema validator failed to open {}: {err}",
                artifact_path.display()
            )
        })?)
        .map_err(|err| {
            format!(
                "external draft-2020-12 schema validator failed to parse {}: {err}",
                artifact_path.display()
            )
        })?;
    validate_json_value_against_schema_text(
        schema_name,
        schema_text,
        &artifact_path.display().to_string(),
        &instance,
    )
}

pub fn validate_json_value_against_schema_text(
    schema_name: &str,
    schema_text: &str,
    instance_label: &str,
    instance: &serde_json::Value,
) -> Result<(), String> {
    let schema: serde_json::Value = serde_json::from_str(schema_text).map_err(|err| {
        format!("external draft-2020-12 schema validator failed to parse {schema_name}: {err}")
    })?;
    let payload = serde_json::json!({
        "schema": schema,
        "instance": instance,
    });
    let payload = serde_json::to_vec(&payload).map_err(|err| {
        format!("external draft-2020-12 schema validator failed to encode {schema_name}: {err}")
    })?;
    let python =
        std::env::var("GHOSTPOOL_HARNESS_JSONSCHEMA_PYTHON").unwrap_or_else(|_| "python3".into());
    let mut child = Command::new(&python)
        .arg("-c")
        .arg(EXTERNAL_JSON_VALUE_SCHEMA_TEXT_VALIDATOR)
        .arg(instance_label)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| {
            format!(
                "external draft-2020-12 schema validator failed to start via {python} for {schema_name}: {err}"
            )
        })?;
    child
        .stdin
        .as_mut()
        .ok_or_else(|| {
            format!("external draft-2020-12 schema validator stdin unavailable for {schema_name}")
        })?
        .write_all(&payload)
        .map_err(|err| {
            format!("external draft-2020-12 schema validator failed to read {schema_name}: {err}")
        })?;
    drop(child.stdin.take());

    let output = child.wait_with_output().map_err(|err| {
        format!("external draft-2020-12 schema validator failed for {schema_name}: {err}")
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "external draft-2020-12 schema validation failed for {} against {}: {}",
            instance_label, schema_name, detail
        ));
    }
    Ok(())
}

/// One timed scenario step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepMeasurement {
    /// Stable step identifier.
    pub step_id: String,
    /// Human-readable label.
    pub label: String,
    /// Optional operator-observed step start timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at_unix_ms: Option<u128>,
    /// Optional operator-observed step end timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at_unix_ms: Option<u128>,
    /// Wall-clock nanoseconds.
    pub elapsed_ns: u128,
    /// Step status.
    pub status: String,
}

/// Controls how much lifecycle detail the recorder retains in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifecycleRecorderOptions {
    /// Keep full-only restricted diagnostic rows in memory for full bundles.
    pub retain_full_records: bool,
}

impl Default for LifecycleRecorderOptions {
    fn default() -> Self {
        Self {
            retain_full_records: true,
        }
    }
}

/// Records collected from the executed transaction lifecycle.
#[derive(Debug, Clone)]
pub struct LifecycleRecorder {
    inner: Arc<RwLock<LifecycleRecords>>,
    options: LifecycleRecorderOptions,
}

impl Default for LifecycleRecorder {
    fn default() -> Self {
        Self::with_options(LifecycleRecorderOptions::default())
    }
}

impl LifecycleRecorder {
    /// Create an empty lifecycle recorder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a recorder for summary artifacts that keeps aggregates but drops
    /// restricted full-only lifecycle rows.
    pub fn summary_mode() -> Self {
        Self::with_options(LifecycleRecorderOptions {
            retain_full_records: false,
        })
    }

    /// Create an empty lifecycle recorder with explicit retention options.
    pub fn with_options(options: LifecycleRecorderOptions) -> Self {
        Self {
            inner: Arc::new(RwLock::new(LifecycleRecords::default())),
            options,
        }
    }

    /// Whether this recorder retains full-only restricted diagnostic rows.
    pub fn retains_full_records(&self) -> bool {
        self.options.retain_full_records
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
                    event,
                ));
            }
            ChainEvent::Reorg(event) => {
                let reorg_removed = event
                    .removed
                    .iter()
                    .map(RecordedBlockEventRecord::from_event)
                    .collect::<Vec<_>>();
                let reorg_added = event
                    .added
                    .iter()
                    .map(RecordedBlockEventRecord::from_event)
                    .collect::<Vec<_>>();
                let confirmed_artifacts = event
                    .added
                    .iter()
                    .flat_map(|event| event.confirmed_nullifier_artifacts.iter().cloned())
                    .collect::<Vec<_>>();
                let associated_block = event.added.last().or_else(|| event.removed.last());
                inner.events.push(ChainEventRecord {
                    event_kind: "reorg".into(),
                    source: source.into(),
                    cursor: format!("event-{sequence}"),
                    observed_at_unix_ms,
                    block_number: associated_block
                        .map(|event| event.block.number)
                        .unwrap_or(event.split_block),
                    block_hash: associated_block
                        .map(|event| event.block.hash)
                        .unwrap_or_default(),
                    parent_hash: associated_block
                        .map(|event| event.block.parent_hash)
                        .unwrap_or_default(),
                    state_root: associated_block
                        .map(|event| event.block.state_root)
                        .unwrap_or_default(),
                    timestamp: associated_block
                        .map(|event| event.block.timestamp)
                        .unwrap_or_default(),
                    base_fee_per_gas: associated_block
                        .map(|event| event.block.base_fee_per_gas)
                        .unwrap_or_default(),
                    confirmed_nullifier_count: confirmed_artifacts.len(),
                    confirmed_nullifiers: confirmed_artifacts
                        .iter()
                        .map(|artifact| artifact.nullifier_index)
                        .collect(),
                    confirmed_artifacts,
                    reorg_split_block: Some(event.split_block),
                    reorg_removed,
                    reorg_added,
                });
            }
        }
    }

    /// Record a previously emitted chain-event record without rewriting it.
    pub fn record_chain_event_record(&self, record: ChainEventRecord) {
        self.inner.write().events.push(record);
    }

    /// Record a transaction lifecycle transition.
    pub fn record_tx(&self, record: TxLifecycleRecord) {
        let mut inner = self.inner.write();
        inner.aggregates.record_tx(&record);
        if self.options.retain_full_records {
            inner.txs.push(record);
        }
    }

    /// Record witness and prover evidence.
    pub fn record_witness(&self, record: WitnessLifecycleRecord) {
        let mut inner = self.inner.write();
        inner.aggregates.record_witness(&record);
        if self.options.retain_full_records {
            inner.witnesses.push(record);
        }
    }

    /// Record exact private inputs needed to replay one prepared tx.
    pub fn record_replay_input(&self, record: ReplayInputRecord) {
        if self.options.retain_full_records {
            self.inner.write().replay_inputs.push(record);
        }
    }

    /// Record an opening attempt.
    pub fn record_opening(&self, record: OpeningLifecycleRecord) {
        self.inner.write().openings.push(record);
    }

    /// Record opened-payload diagnostics observed at a lifecycle phase.
    pub fn record_opened_payload_diagnostics(
        &self,
        phase: &str,
        payloads: &[OpenedPayloadDiagnostic],
    ) {
        let mut inner = self.inner.write();
        inner.opened_payload_diagnostics.extend(
            payloads
                .iter()
                .map(|payload| OpenedPayloadDiagnosticRecord::from_payload(phase, payload)),
        );
    }

    /// Record a restricted lifecycle error or expected negative-path result.
    pub fn record_error(&self, record: ErrorRecord) {
        self.inner.write().errors.push(record);
    }

    /// Record a confirmation/filtering assertion.
    pub fn record_filtering(&self, record: FilteringRecord) {
        self.inner.write().filtering.push(record);
    }

    /// Record one projected block slot.
    pub fn record_block(&self, record: BlockLifecycleRecord) {
        self.inner.write().blocks.push(record);
    }

    /// Record one scheduler decision.
    pub fn record_scheduler(&self, record: SchedulerDecisionRecord) {
        if self.options.retain_full_records {
            self.inner.write().scheduler.push(record);
        }
    }

    /// Record encrypted candidates exposed to builder policy.
    pub fn record_inclusion_candidates(
        &self,
        block_number: u64,
        candidates: &[EncryptedInclusionCandidate],
    ) {
        let mut inner = self.inner.write();
        inner
            .aggregates
            .record_inclusion_candidate_surface(candidates.len(), 0);
        inner.inclusion_candidates.extend(
            candidates
                .iter()
                .map(|candidate| InclusionCandidateRecord::from_candidate(block_number, candidate)),
        );
    }

    /// Record encrypted candidate exposure with builder selection status.
    pub fn record_inclusion_candidate_surface(
        &self,
        block_number: u64,
        candidates: &[EncryptedInclusionCandidate],
        selected: &[EncryptedInclusionCandidate],
        deferral_reason: Option<&str>,
    ) {
        let selected_nullifiers = selected
            .iter()
            .map(|candidate| candidate.nullifier)
            .collect::<HashSet<_>>();
        let mut inner = self.inner.write();
        inner
            .aggregates
            .record_inclusion_candidate_surface(candidates.len(), selected.len());
        if !self.options.retain_full_records {
            inner.inclusion_candidates.extend(
                candidates
                    .iter()
                    .filter(|candidate| selected_nullifiers.contains(&candidate.nullifier))
                    .map(|candidate| {
                        InclusionCandidateRecord::from_candidate_with_status(
                            block_number,
                            candidate,
                            "selected",
                            None,
                        )
                    }),
            );
            return;
        }
        inner
            .inclusion_candidates
            .extend(candidates.iter().map(|candidate| {
                if selected_nullifiers.contains(&candidate.nullifier) {
                    InclusionCandidateRecord::from_candidate_with_status(
                        block_number,
                        candidate,
                        "selected",
                        None,
                    )
                } else if let Some(reason) = deferral_reason {
                    InclusionCandidateRecord::from_candidate_with_status(
                        block_number,
                        candidate,
                        "deferred",
                        Some(reason),
                    )
                } else {
                    InclusionCandidateRecord::from_candidate(block_number, candidate)
                }
            }));
    }

    /// Record one builder inclusion.
    pub fn record_inclusion(&self, record: InclusionRecord) {
        self.inner.write().inclusions.push(record);
    }

    /// Record one restricted projection link.
    pub fn record_projection_link(&self, record: ProjectionLinkRecord) {
        self.inner.write().projection_links.push(record);
    }

    /// Record one restricted projected account-state change.
    pub fn record_account_state(&self, record: AccountStateRecord) {
        self.inner.write().account_state.push(record);
    }

    /// Record one pool metrics sample.
    pub fn record_pool_metrics(&self, record: PoolMetricsRecord) {
        self.inner.write().pool_metrics.push(record);
    }

    /// Record the generated workload schedule consumed or audited by a scenario.
    pub fn record_workload_schedule(
        &self,
        scenario: &str,
        workload: &str,
        block_time_ms: u64,
        events: &[ScheduledEvent],
        local_stage_events_consumed: bool,
    ) {
        if events.is_empty() {
            return;
        }
        self.inner
            .write()
            .workload_events
            .extend(events.iter().map(|event| {
                WorkloadEventRecord::from_scheduled(
                    scenario,
                    workload,
                    block_time_ms,
                    event,
                    local_stage_events_consumed,
                )
            }));
    }

    /// Record completed verifier queue measurements for one stream block.
    pub fn record_verifier_queue(
        &self,
        block_number: u64,
        measurements: Vec<VerifierQueueMeasurement>,
    ) {
        if measurements.is_empty() {
            return;
        }
        self.inner.write().verifier_queue.extend(
            measurements.into_iter().map(|measurement| {
                VerifierQueueRecord::from_measurement(block_number, measurement)
            }),
        );
    }
}

/// Aggregate lifecycle observations retained even when full rows are omitted.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LifecycleAggregates {
    /// Total tx lifecycle rows observed by the recorder.
    pub tx_records: usize,
    /// Prepared transaction rows with ok status.
    pub prepared_ok: usize,
    /// Submitted transaction rows with ok status.
    pub submitted_ok: usize,
    /// Prepared signed transaction byte samples.
    pub prepared_signed_tx_bytes: Vec<usize>,
    /// Prepared ciphertext byte samples.
    pub prepared_ciphertext_bytes: Vec<usize>,
    /// Total witness rows observed by the recorder.
    pub witness_records: usize,
    /// Prover proof byte samples.
    pub proof_bytes: Vec<usize>,
    /// Total candidate-surface rows observed by the recorder.
    #[serde(default)]
    pub candidate_records: usize,
    /// Candidate-surface rows selected by the builder policy.
    #[serde(default)]
    pub selected_candidates: usize,
}

impl LifecycleAggregates {
    fn record_tx(&mut self, record: &TxLifecycleRecord) {
        self.tx_records += 1;
        if record.stage == "prepared" && record.status == "ok" {
            self.prepared_ok += 1;
            self.prepared_signed_tx_bytes.push(record.signed_tx_len);
            self.prepared_ciphertext_bytes.push(record.ciphertext_len);
        } else if record.stage == "submitted" && record.status == "ok" {
            self.submitted_ok += 1;
        }
    }

    fn record_witness(&mut self, record: &WitnessLifecycleRecord) {
        self.witness_records += 1;
        self.proof_bytes.push(record.prover_report.proof_size_bytes);
    }

    fn record_inclusion_candidate_surface(
        &mut self,
        candidate_count: usize,
        selected_count: usize,
    ) {
        self.candidate_records += candidate_count;
        self.selected_candidates += selected_count;
    }
}

/// Snapshot of lifecycle records written into JSONL files.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LifecycleRecords {
    /// Aggregate lifecycle observations retained across artifact modes.
    pub aggregates: LifecycleAggregates,
    /// Chain events.
    pub events: Vec<ChainEventRecord>,
    /// Generated workload schedule events.
    pub workload_events: Vec<WorkloadEventRecord>,
    /// Transaction preparation/submission/filtering records.
    pub txs: Vec<TxLifecycleRecord>,
    /// Witness/prover records.
    pub witnesses: Vec<WitnessLifecycleRecord>,
    /// Restricted replay inputs for prepared transactions.
    pub replay_inputs: Vec<ReplayInputRecord>,
    /// Opening records.
    pub openings: Vec<OpeningLifecycleRecord>,
    /// Opened-payload diagnostic records.
    pub opened_payload_diagnostics: Vec<OpenedPayloadDiagnosticRecord>,
    /// Restricted lifecycle errors and expected negative-path records.
    pub errors: Vec<ErrorRecord>,
    /// Confirmation/filtering records.
    pub filtering: Vec<FilteringRecord>,
    /// Per-projected-block stream records.
    pub blocks: Vec<BlockLifecycleRecord>,
    /// Restricted scheduler diagnostics.
    pub scheduler: Vec<SchedulerDecisionRecord>,
    /// Builder-policy-safe encrypted candidate records.
    pub inclusion_candidates: Vec<InclusionCandidateRecord>,
    /// Builder-policy-safe inclusion records.
    pub inclusions: Vec<InclusionRecord>,
    /// Restricted projection registry links.
    pub projection_links: Vec<ProjectionLinkRecord>,
    /// Restricted projected account-state records.
    pub account_state: Vec<AccountStateRecord>,
    /// Per-block pool metrics.
    pub pool_metrics: Vec<PoolMetricsRecord>,
    /// Per-verification queue measurements.
    pub verifier_queue: Vec<VerifierQueueRecord>,
    /// Operator provenance for imported Reth live-submission evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub live_submission_source: Option<RethLiveSubmitSourceRecord>,
}

/// Operator provenance for a Reth live submit/include/confirm evidence import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RethLiveSubmitSourceRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Source contract label.
    pub source_kind: String,
    /// EVM chain ID observed by the operator sidecar.
    pub chain_id: u64,
    /// Event source label used by the imported lifecycle records.
    pub event_source: String,
    /// Transaction source label used by the imported lifecycle records.
    pub tx_source: String,
    /// Operator-side run ID.
    pub sidecar_run_id: String,
    /// Operator-side code revision.
    pub source_commit: String,
    /// Hash of the operator-side command/config.
    pub source_command_hash: B256,
    /// Hash of the raw operator-side RPC/sidecar transcript bundle.
    pub operator_transcript_hash: B256,
    /// Hash over the imported users, latency steps, and lifecycle record arrays.
    pub evidence_records_hash: B256,
    /// Operator-supplied Reth database/node fingerprint.
    pub reth_database_fingerprint: String,
    /// Operator-supplied witness RPC endpoint fingerprint.
    pub witness_rpc_fingerprint: String,
    /// Operator-supplied submission endpoint fingerprint.
    pub submission_endpoint_fingerprint: String,
    /// First canonical block captured by the operator source.
    pub capture_start_block: u64,
    /// Hash of the first captured canonical block.
    pub capture_start_block_hash: B256,
    /// Last canonical block captured by the operator source.
    pub capture_end_block: u64,
    /// Hash of the last captured canonical block.
    pub capture_end_block_hash: B256,
    /// Capture timestamp in milliseconds since Unix epoch.
    pub captured_at_unix_ms: u128,
    /// Capture duration in milliseconds.
    pub capture_duration_ms: u64,
    /// Non-secret Reth node/database label.
    pub reth_node_label: String,
    /// Non-secret witness-provider label.
    pub witness_provider_label: String,
    /// Live submission transport label.
    pub submission_transport: String,
    /// Inclusion observer label.
    pub inclusion_observer: String,
    /// Confirmation observer label.
    pub confirmation_observer: String,
    /// Whether exact-block witnesses were captured.
    pub exact_block_witnesses: bool,
    /// Whether the source used live submission transport.
    pub live_submission_transport: bool,
    /// Whether confirmed-nullifier events were extracted from canonical chain data.
    pub confirmed_nullifier_events: bool,
    /// Optional operator note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_notes: Option<String>,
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
    /// Block timestamp in seconds since Unix epoch.
    pub timestamp: u64,
    /// Block base fee.
    pub base_fee_per_gas: U256,
    /// Confirmed nullifier artifact count.
    pub confirmed_nullifier_count: usize,
    /// Confirmed nullifiers in event order.
    pub confirmed_nullifiers: Vec<NullifierIndex>,
    /// Lossless confirmed-nullifier artifacts in event order.
    pub confirmed_artifacts: Vec<ConfirmedNullifierArtifact>,
    /// Reorg split block for `reorg` events.
    pub reorg_split_block: Option<u64>,
    /// Removed blocks for `reorg` events.
    pub reorg_removed: Vec<RecordedBlockEventRecord>,
    /// Added blocks for `reorg` events.
    pub reorg_added: Vec<RecordedBlockEventRecord>,
}

/// Lossless block-event payload embedded in recorded reorg records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordedBlockEventRecord {
    /// Canonical block number associated with the event.
    pub block_number: u64,
    /// Canonical block hash associated with the event.
    pub block_hash: B256,
    /// Parent block hash.
    pub parent_hash: B256,
    /// State root.
    pub state_root: B256,
    /// Block timestamp in seconds since Unix epoch.
    pub timestamp: u64,
    /// Block base fee.
    pub base_fee_per_gas: U256,
    /// Confirmed nullifier artifact count.
    pub confirmed_nullifier_count: usize,
    /// Confirmed nullifiers in event order.
    pub confirmed_nullifiers: Vec<NullifierIndex>,
    /// Lossless confirmed-nullifier artifacts in event order.
    pub confirmed_artifacts: Vec<ConfirmedNullifierArtifact>,
}

impl RecordedBlockEventRecord {
    fn from_event(event: &NewBlockEvent) -> Self {
        Self {
            block_number: event.block.number,
            block_hash: event.block.hash,
            parent_hash: event.block.parent_hash,
            state_root: event.block.state_root,
            timestamp: event.block.timestamp,
            base_fee_per_gas: event.block.base_fee_per_gas,
            confirmed_nullifier_count: event.confirmed_nullifier_artifacts.len(),
            confirmed_nullifiers: event
                .confirmed_nullifier_artifacts
                .iter()
                .map(|artifact| artifact.nullifier_index)
                .collect(),
            confirmed_artifacts: event.confirmed_nullifier_artifacts.clone(),
        }
    }
}

impl ChainEventRecord {
    fn new_block(
        source: &str,
        sequence: u64,
        observed_at_unix_ms: u128,
        event: &NewBlockEvent,
    ) -> Self {
        let block = &event.block;
        let artifacts = &event.confirmed_nullifier_artifacts;
        Self {
            event_kind: "new-block".into(),
            source: source.into(),
            cursor: format!("event-{sequence}"),
            observed_at_unix_ms,
            block_number: block.number,
            block_hash: block.hash,
            parent_hash: block.parent_hash,
            state_root: block.state_root,
            timestamp: block.timestamp,
            base_fee_per_gas: block.base_fee_per_gas,
            confirmed_nullifier_count: artifacts.len(),
            confirmed_nullifiers: artifacts
                .iter()
                .map(|artifact| artifact.nullifier_index)
                .collect(),
            confirmed_artifacts: artifacts.to_vec(),
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        }
    }
}

/// JSONL record for one generated workload event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkloadEventRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Scenario identifier that received the workload.
    pub scenario: String,
    /// Workload label.
    pub workload: String,
    /// Stable workload event kind.
    pub event_kind: String,
    /// Stable sequence number from workload generation.
    pub sequence: u64,
    /// Logical timestamp in milliseconds.
    pub at_ms: u64,
    /// Local stream slot associated with this event when applicable.
    pub slot: Option<u64>,
    /// Human-readable workload event label.
    pub label: String,
    /// Optional generated user index.
    pub user_index: Option<usize>,
    /// Optional generated transaction index.
    pub tx_index: Option<usize>,
    /// Optional generated block number.
    pub block_number: Option<u64>,
    /// Whether the current scenario consumes this event kind as a transition.
    pub consumed: bool,
    /// Scenario transition or audit status for this event kind.
    pub consumed_transition: String,
}

impl WorkloadEventRecord {
    fn from_scheduled(
        scenario: &str,
        workload: &str,
        block_time_ms: u64,
        event: &ScheduledEvent,
        local_stage_events_consumed: bool,
    ) -> Self {
        let (consumed, consumed_transition) =
            workload_event_consumption(event.kind, local_stage_events_consumed);
        Self {
            privacy_class: "stream-metrics".into(),
            scenario: scenario.into(),
            workload: workload.into(),
            event_kind: event.kind.as_str().into(),
            sequence: event.sequence,
            at_ms: event.at_ms,
            slot: workload_event_slot(event, block_time_ms),
            label: event.label.clone(),
            user_index: event.user_index,
            tx_index: event.tx_index,
            block_number: event.block_number,
            consumed,
            consumed_transition: consumed_transition.into(),
        }
    }
}

fn workload_event_consumption(
    kind: WorkloadEventKind,
    local_stage_events_consumed: bool,
) -> (bool, &'static str) {
    match kind {
        WorkloadEventKind::TxArrival => (true, "slot-arrival-scheduler"),
        WorkloadEventKind::BlockSlot => (true, "block-loop-boundary"),
        WorkloadEventKind::ProofReady if local_stage_events_consumed => {
            (true, "event-proof-preparation")
        }
        WorkloadEventKind::VerifyReady if local_stage_events_consumed => {
            (true, "event-verifier-admission")
        }
        WorkloadEventKind::ChainEventReady if local_stage_events_consumed => {
            (true, "event-chain-observation")
        }
        WorkloadEventKind::ReplayInput if local_stage_events_consumed => {
            (true, "event-replay-input")
        }
        WorkloadEventKind::ProofReady => (false, "recorded-unconsumed-proof-ready"),
        WorkloadEventKind::VerifyReady => (false, "recorded-unconsumed-verify-ready"),
        WorkloadEventKind::ChainEventReady => (false, "recorded-unconsumed-chain-event-ready"),
        WorkloadEventKind::ReplayInput => (false, "recorded-unconsumed-replay-input"),
    }
}

fn workload_transition_matches_kind(event_kind: &str, transition: &str, consumed: bool) -> bool {
    match event_kind {
        "tx-arrival" => consumed && transition == "slot-arrival-scheduler",
        "block-slot" => consumed && transition == "block-loop-boundary",
        "proof-ready" => {
            (consumed && transition == "event-proof-preparation")
                || (!consumed && transition == "recorded-unconsumed-proof-ready")
        }
        "verify-ready" => {
            (consumed && transition == "event-verifier-admission")
                || (!consumed && transition == "recorded-unconsumed-verify-ready")
        }
        "chain-event-ready" => {
            (consumed && transition == "event-chain-observation")
                || (!consumed && transition == "recorded-unconsumed-chain-event-ready")
        }
        "replay-input" => {
            (consumed && transition == "event-replay-input")
                || (!consumed && transition == "recorded-unconsumed-replay-input")
        }
        _ => false,
    }
}

fn workload_event_slot(event: &ScheduledEvent, block_time_ms: u64) -> Option<u64> {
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

/// JSONL record for one transaction lifecycle transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxLifecycleRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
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
            privacy_class: "restricted-diagnostic".into(),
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
    /// Artifact privacy class.
    pub privacy_class: String,
    /// User label.
    pub user_label: String,
    /// Nullifier.
    pub nullifier: NullifierIndex,
    /// Exact-block witness report.
    pub witness_report: WitnessProviderReport,
    /// Prover report.
    pub prover_report: ProverReport,
}

/// Restricted expected encrypted envelope fingerprint for replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayEnvelopeExpectation {
    /// Expected nullifier.
    pub nullifier: NullifierIndex,
    /// Expected transaction commitment.
    pub tx_commit: TxCommit,
    /// Expected payload commitment.
    pub payload_commitment: PayloadCommitment,
    /// Expected ciphertext commitment.
    pub ciphertext_commitment: CiphertextCommitment,
    /// Expected ciphertext byte length.
    pub ciphertext_len: usize,
    /// Expected ciphertext diagnostic hash.
    pub ciphertext_hash: B256,
    /// Encryption evidence label from the preparation report.
    pub encryption_label: String,
    /// Local deterministic randomness label.
    pub encryption_randomness: String,
    /// Local deterministic encryption epoch/domain separator used for replay.
    pub encryption_epoch: String,
    /// Local deterministic encryption seed used for replay.
    pub encryption_seed: u64,
}

impl ReplayEnvelopeExpectation {
    /// Build an exact replay expectation from a prepared envelope.
    pub fn from_envelope(
        envelope: &TxEnvelope,
        preparation: &PreparationReport,
        encryption_epoch: impl Into<String>,
        encryption_seed: u64,
    ) -> Self {
        Self {
            nullifier: envelope.nullifier(),
            tx_commit: envelope.tx_commit(),
            payload_commitment: envelope.payload_commitment(),
            ciphertext_commitment: envelope.ciphertext_commitment(),
            ciphertext_len: envelope.ciphertext().len(),
            ciphertext_hash: keccak256(envelope.ciphertext()),
            encryption_label: preparation.encryption_label.clone(),
            encryption_randomness: "deterministic-local-fixed-rng".into(),
            encryption_epoch: encryption_epoch.into(),
            encryption_seed,
        }
    }
}

/// JSONL record with restricted raw inputs for client-path replay of one prepared tx.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayInputRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// User label.
    pub user_label: String,
    /// Transaction source label.
    pub tx_source: String,
    /// Sender address.
    pub sender: Address,
    /// Sender nonce.
    pub nonce: u64,
    /// Exact account-proof anchor.
    pub anchor: ChainAnchor,
    /// Exact EIP-2718 signed transaction bytes, hex encoded.
    pub signed_tx: String,
    /// Exact signed transaction byte length.
    pub signed_tx_len: usize,
    /// Keccak256 hash of the signed transaction bytes.
    pub signed_tx_hash: B256,
    /// Exact EIP-1186 account proof witness used by replay.
    pub account_proof: AccountProofWitness,
    /// Witness provenance and disclosure report.
    pub witness_report: WitnessProviderReport,
    /// Expected envelope fingerprint that replay must reproduce exactly.
    pub expected_envelope: ReplayEnvelopeExpectation,
    /// Optional full prepared envelope for replaying arbitrary source signers without exporting signing scalars.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_envelope: Option<TxEnvelope>,
}

impl ReplayInputRecord {
    /// Build a replay input record from signed transaction bytes and an exact account proof.
    #[allow(clippy::too_many_arguments)]
    pub fn from_account_proof(
        user_label: impl Into<String>,
        tx_source: impl Into<String>,
        sender: Address,
        nonce: u64,
        anchor: ChainAnchor,
        signed_tx: &[u8],
        account_proof: AccountProofWitness,
        witness_report: WitnessProviderReport,
        expected_envelope: ReplayEnvelopeExpectation,
    ) -> Self {
        Self {
            privacy_class: "restricted-diagnostic".into(),
            user_label: user_label.into(),
            tx_source: tx_source.into(),
            sender,
            nonce,
            anchor,
            signed_tx: hex::encode_prefixed(signed_tx),
            signed_tx_len: signed_tx.len(),
            signed_tx_hash: keccak256(signed_tx),
            account_proof,
            witness_report,
            expected_envelope,
            recorded_envelope: None,
        }
    }

    /// Attach the prepared source envelope for restricted envelope/submission replay.
    pub fn with_recorded_envelope(mut self, envelope: TxEnvelope) -> Self {
        self.recorded_envelope = Some(envelope);
        self
    }
}

/// JSONL record for one opening attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpeningLifecycleRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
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
            privacy_class: "restricted-diagnostic".into(),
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

/// JSONL record for one restricted opened-payload diagnostic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedPayloadDiagnosticRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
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

impl OpenedPayloadDiagnosticRecord {
    fn from_payload(phase: &str, payload: &OpenedPayloadDiagnostic) -> Self {
        Self {
            privacy_class: "restricted-diagnostic".into(),
            phase: phase.into(),
            nullifier: payload.nullifier,
            tx_commit: payload.tx_commit,
            payload_len: payload.payload_len,
            payload_hash: payload.payload_hash,
            anchor: payload.anchor,
            admitted_block_number: payload.admitted_at.block_number,
            opened_block_number: payload.opened_at.block_number,
        }
    }
}

/// Restricted diagnostic record for lifecycle failures and negative-path checks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Target synthetic block number.
    pub block_number: u64,
    /// Stream slot index.
    pub slot: u64,
    /// Lifecycle phase.
    pub phase: String,
    /// Error status label.
    pub status: String,
    /// Optional user label.
    pub user_label: Option<String>,
    /// Coarse error or negative-path reason.
    pub reason: String,
}

impl ErrorRecord {
    /// Create a restricted lifecycle error record.
    pub fn new(
        block_number: u64,
        slot: u64,
        phase: impl Into<String>,
        status: impl Into<String>,
        user_label: Option<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            privacy_class: "restricted-diagnostic".into(),
            block_number,
            slot,
            phase: phase.into(),
            status: status.into(),
            user_label,
            reason: reason.into(),
        }
    }
}

/// JSONL record for confirmation-driven filtering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilteringRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Filtering source label.
    pub source: String,
    /// Confirmation block number.
    pub confirmation_block_number: u64,
    /// Confirmation block hash.
    pub confirmation_block_hash: B256,
    /// Confirmed artifacts applied.
    pub confirmed_artifacts: Vec<ConfirmedNullifierArtifact>,
    /// Encrypted candidate count before confirmation.
    pub candidate_count_before: usize,
    /// Encrypted candidate count after confirmation.
    pub candidate_count_after: usize,
    /// Pool size before confirmation.
    pub pool_size_before: usize,
    /// Pool size after confirmation.
    pub pool_size_after: usize,
}

/// Builder-policy-safe record for one projected synthetic block slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockLifecycleRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Synthetic block number.
    pub block_number: u64,
    /// Synthetic block hash.
    pub block_hash: B256,
    /// Parent block hash.
    pub parent_hash: B256,
    /// Account state root after projection.
    pub state_root: B256,
    /// Synthetic timestamp.
    pub timestamp: u64,
    /// Base fee used for the block.
    pub base_fee_per_gas: U256,
    /// Users selected by the scheduler for this slot.
    pub scheduled_count: usize,
    /// Transactions prepared by clients.
    pub prepared_count: usize,
    /// Envelopes submitted to the pool.
    pub submitted_count: usize,
    /// Openings applied in this slot.
    pub opened_count: usize,
    /// Candidates exposed before builder selection.
    pub candidate_count: usize,
    /// Candidates included by builder policy.
    pub included_count: usize,
    /// Confirmed artifacts emitted with the block.
    pub confirmed_count: usize,
    /// Verified pool size after canonical event processing.
    pub pool_size_after: usize,
    /// Projection mode label.
    pub projection_mode: String,
}

/// Restricted diagnostic record for one scheduler decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchedulerDecisionRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Target synthetic block number.
    pub block_number: u64,
    /// Slot index from the run.
    pub slot: u64,
    /// User label.
    pub user_label: String,
    /// User address.
    pub address: Address,
    /// Scheduler decision.
    pub decision: String,
    /// Decision reason.
    pub reason: String,
    /// Selected anchor block number.
    pub anchor_block_number: u64,
    /// Selected anchor block hash.
    pub anchor_block_hash: B256,
    /// Exact-anchor nonce observed for this user.
    pub anchor_nonce: u64,
    /// User-owned pending reservation count before scheduling.
    pub pending_count: usize,
}

/// Builder-policy-safe encrypted candidate record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionCandidateRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Target synthetic block number.
    pub block_number: u64,
    /// Nullifier.
    pub nullifier: NullifierIndex,
    /// Transaction commitment.
    pub tx_commit: TxCommit,
    /// Ciphertext commitment.
    pub ciphertext_commitment: CiphertextCommitment,
    /// Payload commitment.
    pub payload_commitment: PayloadCommitment,
    /// Anchor block number.
    pub anchor_block_number: u64,
    /// Anchor block hash.
    pub anchor_block_hash: B256,
    /// Public gas limit.
    pub gas_limit: u64,
    /// Public max fee per gas.
    pub max_fee_per_gas: U256,
    /// Public max priority fee per gas.
    pub max_priority_fee_per_gas: U256,
    /// Stable candidate ordering sequence.
    pub candidate_sequence: u64,
    /// Candidate status on this surface.
    pub candidate_status: String,
    /// Filter reason if the candidate is filtered.
    pub filter_reason: Option<String>,
}

impl InclusionCandidateRecord {
    fn from_candidate(block_number: u64, candidate: &EncryptedInclusionCandidate) -> Self {
        Self::from_candidate_with_status(block_number, candidate, "exposed", None)
    }

    fn from_candidate_with_status(
        block_number: u64,
        candidate: &EncryptedInclusionCandidate,
        status: &str,
        reason: Option<&str>,
    ) -> Self {
        Self {
            privacy_class: "builder-visible-simulation".into(),
            block_number,
            nullifier: candidate.nullifier,
            tx_commit: candidate.tx_commit,
            ciphertext_commitment: candidate.ciphertext_commitment,
            payload_commitment: candidate.payload_commitment,
            anchor_block_number: candidate.anchor.block_number,
            anchor_block_hash: candidate.anchor.block_hash,
            gas_limit: candidate.public_meta.gas_limit,
            max_fee_per_gas: candidate.public_meta.max_fee_per_gas,
            max_priority_fee_per_gas: candidate.public_meta.max_priority_fee_per_gas,
            candidate_sequence: candidate.candidate_sequence,
            candidate_status: status.into(),
            filter_reason: reason.map(Into::into),
        }
    }
}

/// Builder-policy-safe inclusion record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Synthetic block number.
    pub block_number: u64,
    /// Synthetic block hash.
    pub block_hash: B256,
    /// Nullifier.
    pub nullifier: NullifierIndex,
    /// Transaction commitment.
    pub tx_commit: TxCommit,
    /// Ciphertext commitment.
    pub ciphertext_commitment: CiphertextCommitment,
    /// Inclusion policy label.
    pub inclusion_policy: String,
    /// Confirmed artifact hash.
    pub confirmation_artifact_hash: B256,
}

/// Restricted diagnostic link from inclusion to private projection state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectionLinkRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Synthetic block number.
    pub block_number: u64,
    /// Nullifier.
    pub nullifier: NullifierIndex,
    /// Transaction commitment.
    pub tx_commit: TxCommit,
    /// Ciphertext commitment.
    pub ciphertext_commitment: CiphertextCommitment,
    /// Private projection record identifier.
    pub projection_record_id: B256,
    /// Projection lifecycle status.
    pub projection_status: String,
}

/// Restricted diagnostic projected account-state change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountStateRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Synthetic block number.
    pub block_number: u64,
    /// Account address.
    pub address: Address,
    /// Parent nonce.
    pub previous_nonce: u64,
    /// Child nonce.
    pub next_nonce: u64,
    /// Parent balance.
    pub previous_balance: U256,
    /// Child balance.
    pub next_balance: U256,
    /// Projection mode label.
    pub projection_mode: String,
    /// Projection reason label.
    pub reason: String,
}

/// Per-block pool metrics record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolMetricsRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Synthetic block number.
    pub block_number: u64,
    /// Verified pool entry count after canonical event processing.
    pub verified_count: usize,
    /// Encrypted candidate count before builder selection.
    pub candidate_count: usize,
    /// Opened-valid entry count in this slot.
    pub opened_valid_count: usize,
    /// Confirmed artifacts applied through chain event processing.
    pub confirmed_applied_count: usize,
    /// Expected workload rejection count.
    pub rejected_count: usize,
    /// Ineligible/expired private projection records released in this slot.
    pub expired_count: usize,
    /// Replacement count in this slot.
    pub replacement_count: usize,
    /// Verifier-worker queue snapshot after this block.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verifier_queue: Option<VerifierQueueSnapshot>,
}

/// Per-verification queue evidence record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierQueueRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Queue evidence kind: measured wall-clock evidence or deterministic model.
    pub evidence_kind: String,
    /// Synthetic block number attributed by the harness scenario.
    pub block_number: u64,
    /// Monotonic verification sequence number within this run.
    pub sequence: u64,
    /// Configured verifier worker permits.
    pub workers: usize,
    /// Queue depth immediately after this request arrived.
    pub queued_at_arrival: u64,
    /// Active worker count immediately after this request started service.
    pub active_at_start: u64,
    /// Time spent waiting for a verifier worker.
    pub queue_wait_ns: u64,
    /// Time spent executing verifier service under a worker permit.
    pub service_ns: u64,
}

impl VerifierQueueRecord {
    fn from_measurement(block_number: u64, measurement: VerifierQueueMeasurement) -> Self {
        Self {
            privacy_class: "stream-metrics".into(),
            evidence_kind: "measured-wall-clock".into(),
            block_number,
            sequence: measurement.sequence,
            workers: measurement.workers,
            queued_at_arrival: measurement.queued_at_arrival,
            active_at_start: measurement.active_at_start,
            queue_wait_ns: measurement.queue_wait_ns,
            service_ns: measurement.service_ns,
        }
    }
}

impl StepMeasurement {
    /// Create an ok step from a duration.
    pub fn ok(step_id: impl Into<String>, label: impl Into<String>, elapsed: Duration) -> Self {
        Self {
            step_id: step_id.into(),
            label: label.into(),
            started_at_unix_ms: None,
            ended_at_unix_ms: None,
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

/// Structured paper claim labels generated from run metadata and evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaperClaims {
    /// Scenario identifier.
    pub scenario: String,
    /// Paper profile.
    pub profile: String,
    /// Artifact retention mode.
    pub artifact_mode: String,
    /// Chain backend label.
    pub backend: String,
    /// Event source label.
    pub event_source: String,
    /// Public prover mode label.
    pub prover_mode: String,
    /// Public verifier mode label.
    pub verifier_mode: String,
    /// Concrete proof backend label.
    pub proof_backend: String,
    /// Optional calibration source path.
    pub calibration_source: Option<String>,
    /// Optional calibration model label.
    pub calibration_model: Option<String>,
    /// Optional proof corpus hash.
    pub proof_corpus_hash: Option<String>,
    /// Optional proof corpus source manifest hash.
    pub proof_corpus_manifest_hash: Option<String>,
    /// Optional proof corpus size.
    pub proof_corpus_size: Option<usize>,
    /// Optional proof corpus sampling policy.
    pub proof_corpus_sampling: Option<String>,
    /// Optional proof corpus binding label.
    pub proof_corpus_binding: Option<String>,
    /// Local projection label.
    pub local_synthetic_projection: String,
    /// Client-path coverage label.
    pub client_path_coverage: String,
    /// Builder-visible surface label.
    pub builder_surface: String,
    /// Chain evidence label.
    pub chain_evidence_label: String,
    /// ZK/proof evidence label.
    pub zk_evidence_label: String,
    /// Claims explicitly blocked for this run.
    pub unsupported_claims: Vec<String>,
    /// Limitations that must accompany paper use of this artifact.
    pub limitations: Vec<String>,
}

/// One metric emitted by the paper artifact contract.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricRecord {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Run identifier.
    pub run_id: String,
    /// Metric name.
    pub name: String,
    /// Metric unit.
    pub unit: String,
    /// Numeric metric value.
    pub value: f64,
    /// Optional metric dimensions.
    pub dimensions: BTreeMap<String, String>,
}

/// Validation status for a gate or file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValidationStatus {
    /// The check passed.
    Pass,
    /// The check failed.
    Fail,
    /// The check is intentionally not applicable for this run.
    NotApplicable,
}

/// Result of one validation gate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationGate {
    /// Gate identifier.
    pub gate: String,
    /// Gate status.
    pub status: ValidationStatus,
    /// Human-readable details.
    pub details: String,
}

/// Validation result for one artifact file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactFileValidation {
    /// Artifact path relative to the bundle root.
    pub path: String,
    /// Schema label.
    pub schema: String,
    /// Privacy class.
    pub privacy_class: String,
    /// Validation status.
    pub status: ValidationStatus,
    /// Omission reason when the file is intentionally omitted.
    pub omitted_reason: Option<String>,
}

/// Count reconciliation across the lifecycle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountReconciliation {
    /// Prepared transaction records.
    pub prepared: usize,
    /// Submitted transaction records.
    pub submitted: usize,
    /// Builder-visible candidate records.
    pub candidate_records: usize,
    /// Selected candidate records.
    pub selected_candidates: usize,
    /// Inclusion records.
    pub inclusions: usize,
    /// Confirmed artifacts emitted in filtering records.
    pub confirmed_artifacts: usize,
    /// Filtering records.
    pub filtering_records: usize,
    /// Error records.
    pub errors: usize,
}

/// Complete validation report for a paper artifact bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationReport {
    /// Validation schema version.
    pub schema_version: u32,
    /// Overall status.
    pub status: String,
    /// Whether this bundle may be used for paper figures.
    pub paper_usable: bool,
    /// Gate results.
    pub gates: Vec<ValidationGate>,
    /// Per-file validation results.
    pub files: Vec<ArtifactFileValidation>,
    /// Deterministic hash over logical local-run evidence.
    pub deterministic_replay_hash: B256,
    /// Lifecycle count reconciliation.
    pub count_reconciliation: CountReconciliation,
    /// Dirty worktree state captured in the manifest.
    pub dirty_worktree: bool,
    /// Command line captured in the manifest.
    pub command_line: Vec<String>,
}

/// Calibration artifact for prover/verifier cost commands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CalibrationArtifact {
    /// Calibration kind.
    pub kind: String,
    /// Public mode label.
    pub mode: String,
    /// Backend label.
    pub backend: String,
    /// Sample count.
    pub samples: usize,
    /// Concurrency level when relevant.
    pub concurrency: usize,
    /// Sample latencies in nanoseconds.
    pub latency_ns: Vec<u128>,
    /// Proof or envelope sizes in bytes.
    pub size_bytes: Vec<usize>,
    /// Artifact hash over sample content.
    pub artifact_hash: B256,
    /// Limitation label.
    pub limitation: String,
    /// Optional evidence-kind label for calibration variants.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_kind: Option<String>,
    /// Optional source corpus path for replayed verifier measurements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_corpus_source: Option<String>,
    /// Optional unique proof count when verifier samples replay a smaller corpus.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique_proof_count: Option<usize>,
    /// Optional count of actual verifier calls represented by latency_ns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_invocations: Option<usize>,
    /// Optional corpus sampling policy for replayed verifier measurements.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_corpus_sampling: Option<String>,
}

/// One measured calibration sample bound to the replayable proof corpus.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CalibrationSampleRecord {
    /// Sample schema version.
    pub schema_version: u32,
    /// Calibration kind.
    pub kind: String,
    /// Backend label.
    pub backend: String,
    /// Zero-based row index in this calibration run.
    pub sample_index: usize,
    /// Stable sample index from the proof corpus row used for this measurement.
    pub proof_corpus_sample_index: usize,
    /// Measured latency in nanoseconds.
    pub latency_ns: u128,
    /// Measured proof/verifier size in bytes.
    pub size_bytes: usize,
    /// Proof backend manifest hash expected for this sample.
    pub manifest_hash: B256,
    /// Public input hash under the backend manifest.
    pub public_input_hash: B256,
    /// Proof byte size recorded in the replayable proof corpus.
    pub proof_size_bytes: usize,
}

impl CalibrationSampleRecord {
    /// Build a sample record from a measured latency/size pair and proof corpus row.
    pub fn new(
        kind: &str,
        backend: &str,
        sample_index: usize,
        latency_ns: u128,
        size_bytes: usize,
        proof_corpus_entry: &ProofCorpusEntry,
    ) -> Self {
        Self {
            schema_version: 1,
            kind: kind.into(),
            backend: backend.into(),
            sample_index,
            proof_corpus_sample_index: proof_corpus_entry.sample_index,
            latency_ns,
            size_bytes,
            manifest_hash: proof_corpus_entry.manifest_hash,
            public_input_hash: proof_corpus_entry.public_input_hash,
            proof_size_bytes: proof_corpus_entry.proof_size_bytes,
        }
    }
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
    /// Stable run identifier.
    pub run_id: String,
    /// Scenario identifier.
    pub scenario: String,
    /// Paper profile.
    pub profile: String,
    /// Artifact retention mode.
    pub artifact_mode: String,
    /// Workload label.
    pub workload: String,
    /// Local stream configuration when the scenario is `local-stream`.
    pub stream_config: Option<HarnessStreamConfigRecord>,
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
    /// Public prover mode label.
    pub prover_mode: String,
    /// Public verifier mode label.
    pub verifier_mode: String,
    /// Concrete proof backend label.
    pub proof_backend: String,
    /// Optional calibration model.
    pub calibration_model: Option<String>,
    /// Optional calibration source.
    pub calibration_source: Option<String>,
    /// Optional proof corpus hash.
    pub proof_corpus_hash: Option<String>,
    /// Optional proof corpus source manifest hash.
    pub proof_corpus_manifest_hash: Option<String>,
    /// Optional proof corpus size.
    pub proof_corpus_size: Option<usize>,
    /// Optional proof corpus sampling policy.
    pub proof_corpus_sampling: Option<String>,
    /// Optional proof corpus binding label.
    pub proof_corpus_binding: Option<String>,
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

/// Serializable local stream configuration captured in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessStreamConfigRecord {
    /// Number of synthetic stream blocks.
    pub blocks: u64,
    /// Maximum newly scheduled transactions per block.
    pub txs_per_block: usize,
    /// Maximum encrypted candidates included per block.
    pub builder_capacity: usize,
    /// Per-user pending reservation limit.
    pub max_in_flight_per_user: usize,
    /// Builder inclusion policy.
    pub inclusion_policy: String,
    /// Clock mode.
    pub clock: String,
    /// Logical block time increment in seconds.
    pub block_time_secs: u64,
    /// Logical block time increment in milliseconds as configured by CLI.
    pub block_time_ms: u64,
    /// Projection mode used by the default local stream.
    pub state_projection: String,
    /// Default opening policy.
    pub opening_policy: String,
    /// Anchor confirmation depth.
    pub anchor_confirmations: u64,
    /// Base-fee policy label.
    pub base_fee_policy: String,
    /// Determinism seed.
    pub seed: u64,
    /// Optional arrival model for event-generated workloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arrival_model: Option<String>,
    /// Optional arrival rate label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arrival_rate_tps: Option<String>,
    /// Optional workload mix label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workload_mix: Option<String>,
    /// Optional verifier worker count label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_workers: Option<usize>,
    /// Optional max verified pool size label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_pool_size: Option<usize>,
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
            dirty_worktree: dirty_worktree(),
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

    /// Artifact retention mode recorded for this run.
    pub fn artifact_mode(&self) -> &str {
        &self.run.artifact_mode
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
    let metrics = build_metrics(&manifest.run, summary, records);
    let claims = structured_claims(&manifest.run, records);
    let counts = count_reconciliation(records);

    fs::create_dir_all(out_dir)?;
    fs::create_dir_all(out_dir.join("evidence"))?;
    fs::create_dir_all(out_dir.join("metrics"))?;
    fs::create_dir_all(out_dir.join("plots"))?;
    fs::create_dir_all(out_dir.join("calibration"))?;
    fs::create_dir_all(out_dir.join("schemas"))?;

    write_json(out_dir.join("manifest.json"), manifest)?;
    write_json(out_dir.join("summary.json"), summary)?;
    write_json(out_dir.join("claims.json"), &claims)?;
    write_schema_files(out_dir)?;

    write_jsonl(out_dir.join("metrics").join("metrics.jsonl"), &metrics)?;
    write_metrics_csv(out_dir.join("metrics").join("metrics.csv"), &metrics)?;
    write_plot_inputs(out_dir.join("plots").join("counts.csv"), &counts)?;
    write_pool_timeseries_plot(out_dir.join("plots").join("pool-timeseries.csv"), records)?;
    write_throughput_plot(
        out_dir.join("plots").join("throughput.csv"),
        &manifest.run,
        records,
    )?;
    write_queue_timeseries_plot(
        out_dir.join("plots").join("queue-timeseries.csv"),
        &manifest.run,
        records,
    )?;
    write_throughput_windows_plot(
        out_dir.join("plots").join("throughput-windows.csv"),
        &manifest.run,
        records,
    )?;
    write_latency_summary_plot(out_dir.join("plots").join("latency-summary.csv"), summary)?;
    write_stage_latency_histogram_plot(
        out_dir.join("plots").join("stage-latency-histogram.csv"),
        summary,
    )?;
    write_resource_summary_plot(out_dir.join("plots").join("resource-summary.csv"), records)?;
    write_rejection_reasons_plot(out_dir.join("plots").join("rejection-reasons.csv"), records)?;

    let evidence_dir = out_dir.join("evidence");
    write_jsonl(evidence_dir.join("users.jsonl"), &manifest.run.users)?;
    {
        let mut file = BufWriter::new(File::create(out_dir.join("steps.jsonl"))?);
        for report in &summary.reports {
            for step in &report.steps {
                serde_json::to_writer(&mut file, step)?;
                file.write_all(b"\n")?;
            }
        }
    }

    write_jsonl(evidence_dir.join("events.jsonl"), &records.events)?;
    write_jsonl(
        evidence_dir.join("workload_events.jsonl"),
        &records.workload_events,
    )?;
    write_jsonl(evidence_dir.join("blocks.jsonl"), &records.blocks)?;
    write_jsonl(
        evidence_dir.join("pool_metrics.jsonl"),
        &records.pool_metrics,
    )?;
    write_jsonl(
        evidence_dir.join("verifier_queue.jsonl"),
        &records.verifier_queue,
    )?;
    if manifest.run.scenario == "reth-live-submit"
        && let Some(source) = &records.live_submission_source
    {
        write_json(evidence_dir.join("live_submission_source.json"), source)?;
    }
    write_jsonl(evidence_dir.join("filtering.jsonl"), &records.filtering)?;
    write_jsonl(evidence_dir.join("errors.jsonl"), &records.errors)?;
    write_jsonl(
        evidence_dir.join("inclusion_candidates.jsonl"),
        &records.inclusion_candidates,
    )?;

    if manifest.artifact_mode() == "full" {
        write_jsonl(evidence_dir.join("scheduler.jsonl"), &records.scheduler)?;
        write_jsonl(evidence_dir.join("txs.jsonl"), &records.txs)?;
        write_jsonl(evidence_dir.join("witnesses.jsonl"), &records.witnesses)?;
        write_jsonl(
            evidence_dir.join("replay_inputs.jsonl"),
            &records.replay_inputs,
        )?;
        write_jsonl(evidence_dir.join("inclusions.jsonl"), &records.inclusions)?;
        write_jsonl(
            evidence_dir.join("projection_links.jsonl"),
            &records.projection_links,
        )?;
        write_jsonl(
            evidence_dir.join("account_state.jsonl"),
            &records.account_state,
        )?;
        write_jsonl(evidence_dir.join("openings.jsonl"), &records.openings)?;
        write_jsonl(
            evidence_dir.join("opened_payload_diagnostics.jsonl"),
            &records.opened_payload_diagnostics,
        )?;
    }
    let provisional_files = artifact_file_validations(&manifest.run);
    let provisional_validation = validate_bundle_with_summary(
        manifest,
        Some(summary),
        records,
        &metrics,
        &claims,
        provisional_files,
    );
    write_json(out_dir.join("validation.json"), &provisional_validation)?;

    let file_validations =
        validate_artifact_files(out_dir, manifest, summary, records, &metrics, &claims);
    let validation = validate_bundle_with_summary(
        manifest,
        Some(summary),
        records,
        &metrics,
        &claims,
        file_validations,
    );
    write_json(out_dir.join("validation.json"), &validation)?;
    Ok(())
}

/// Build paper metrics from scenario reports and lifecycle records.
pub fn build_metrics(
    run: &HarnessRunDescriptor,
    summary: &HarnessSummary,
    records: &LifecycleRecords,
) -> Vec<MetricRecord> {
    let mut metrics = Vec::new();
    let counts = count_reconciliation(records);
    push_count_metric(&mut metrics, &run.run_id, "runs", summary.runs);
    push_count_metric(
        &mut metrics,
        &run.run_id,
        "successful_runs",
        summary.successful_runs,
    );
    push_count_metric(&mut metrics, &run.run_id, "prepared", counts.prepared);
    push_count_metric(&mut metrics, &run.run_id, "submitted", counts.submitted);
    push_count_metric(
        &mut metrics,
        &run.run_id,
        "candidate_records",
        counts.candidate_records,
    );
    push_count_metric(
        &mut metrics,
        &run.run_id,
        "selected_candidates",
        counts.selected_candidates,
    );
    push_count_metric(&mut metrics, &run.run_id, "inclusions", counts.inclusions);
    push_count_metric(
        &mut metrics,
        &run.run_id,
        "confirmed_artifacts",
        counts.confirmed_artifacts,
    );
    push_count_metric(
        &mut metrics,
        &run.run_id,
        "filtering_records",
        counts.filtering_records,
    );
    push_count_metric(&mut metrics, &run.run_id, "errors", counts.errors);
    push_count_metric(
        &mut metrics,
        &run.run_id,
        "workload_events",
        records.workload_events.len(),
    );
    push_count_metric(
        &mut metrics,
        &run.run_id,
        "workload_events_consumed",
        records
            .workload_events
            .iter()
            .filter(|event| event.consumed)
            .count(),
    );
    push_count_metric(
        &mut metrics,
        &run.run_id,
        "workload_events_unconsumed",
        records
            .workload_events
            .iter()
            .filter(|event| !event.consumed)
            .count(),
    );

    if let Some(last) = records.pool_metrics.last() {
        push_count_metric(
            &mut metrics,
            &run.run_id,
            "verified_pool_size_final",
            last.verified_count,
        );
        push_count_metric(
            &mut metrics,
            &run.run_id,
            "candidate_count_final_observed",
            last.candidate_count,
        );
        push_count_metric(
            &mut metrics,
            &run.run_id,
            "confirmed_applied_final_observed",
            last.confirmed_applied_count,
        );
        push_count_metric(
            &mut metrics,
            &run.run_id,
            "expired_final_observed",
            last.expired_count,
        );
        push_count_metric(
            &mut metrics,
            &run.run_id,
            "replacement_final_observed",
            last.replacement_count,
        );
    }

    push_numeric_summary(
        &mut metrics,
        &run.run_id,
        "admitted_pool_size",
        "count",
        records
            .pool_metrics
            .iter()
            .map(|record| record.verified_count as f64)
            .collect(),
    );
    push_numeric_summary(
        &mut metrics,
        &run.run_id,
        "candidate_count",
        "count",
        records
            .pool_metrics
            .iter()
            .map(|record| record.candidate_count as f64)
            .collect(),
    );
    push_numeric_summary(
        &mut metrics,
        &run.run_id,
        "submitted_per_block",
        "count",
        records
            .blocks
            .iter()
            .map(|record| record.submitted_count as f64)
            .collect(),
    );
    push_numeric_summary(
        &mut metrics,
        &run.run_id,
        "included_per_block",
        "count",
        records
            .blocks
            .iter()
            .map(|record| record.included_count as f64)
            .collect(),
    );
    if let Some(config) = run.stream_config.as_ref()
        && config.block_time_ms > 0
    {
        let block_seconds = config.block_time_ms as f64 / 1_000.0;
        metrics.push(MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: run.run_id.clone(),
            name: "throughput_window_block_seconds".into(),
            unit: "s".into(),
            value: block_seconds,
            dimensions: BTreeMap::new(),
        });
        push_numeric_summary(
            &mut metrics,
            &run.run_id,
            "submitted_throughput",
            "tx/s",
            records
                .blocks
                .iter()
                .map(|record| record.submitted_count as f64 / block_seconds)
                .collect(),
        );
        push_numeric_summary(
            &mut metrics,
            &run.run_id,
            "included_throughput",
            "tx/s",
            records
                .blocks
                .iter()
                .map(|record| record.included_count as f64 / block_seconds)
                .collect(),
        );
        if let Some(workers) = config.verify_workers.filter(|workers| *workers > 0) {
            push_numeric_summary(
                &mut metrics,
                &run.run_id,
                "configured_verifier_queue_depth_estimate",
                "tx",
                records
                    .blocks
                    .iter()
                    .map(|record| record.submitted_count.saturating_sub(workers) as f64)
                    .collect(),
            );
            push_numeric_summary(
                &mut metrics,
                &run.run_id,
                "configured_worker_saturation_estimate",
                "ratio",
                records
                    .blocks
                    .iter()
                    .map(|record| (record.submitted_count as f64 / workers as f64).min(1.0))
                    .collect(),
            );
        }
    }
    let verifier_queue_snapshots = records
        .pool_metrics
        .iter()
        .filter_map(|record| record.verifier_queue.as_ref())
        .collect::<Vec<_>>();
    if !verifier_queue_snapshots.is_empty() {
        let queue_dimensions = verifier_queue_metric_dimensions(
            verifier_queue_snapshots
                .first()
                .map(|snapshot| snapshot.evidence_kind.as_str())
                .unwrap_or("unknown"),
        );
        push_numeric_summary_with_dimensions(
            &mut metrics,
            &run.run_id,
            "verifier_queue_depth",
            "tx",
            verifier_queue_snapshots
                .iter()
                .map(|snapshot| snapshot.max_queued as f64)
                .collect(),
            queue_dimensions.clone(),
        );
        push_numeric_summary_with_dimensions(
            &mut metrics,
            &run.run_id,
            "verifier_active_workers",
            "workers",
            verifier_queue_snapshots
                .iter()
                .map(|snapshot| snapshot.max_active as f64)
                .collect(),
            queue_dimensions.clone(),
        );
        push_numeric_summary_with_dimensions(
            &mut metrics,
            &run.run_id,
            "verifier_worker_saturation",
            "ratio",
            verifier_queue_snapshots
                .iter()
                .map(|snapshot| verifier_worker_saturation(snapshot))
                .collect(),
            queue_dimensions.clone(),
        );
        push_numeric_summary_with_dimensions(
            &mut metrics,
            &run.run_id,
            "verifier_queue_wait",
            "ns",
            if records.verifier_queue.is_empty() {
                verifier_queue_snapshots
                    .iter()
                    .map(|snapshot| snapshot.last_queue_wait_ns as f64)
                    .collect()
            } else {
                records
                    .verifier_queue
                    .iter()
                    .map(|record| record.queue_wait_ns as f64)
                    .collect()
            },
            queue_dimensions.clone(),
        );
        push_numeric_summary_with_dimensions(
            &mut metrics,
            &run.run_id,
            "verifier_service_time",
            "ns",
            if records.verifier_queue.is_empty() {
                verifier_queue_snapshots
                    .iter()
                    .map(|snapshot| snapshot.last_service_ns as f64)
                    .collect()
            } else {
                records
                    .verifier_queue
                    .iter()
                    .map(|record| record.service_ns as f64)
                    .collect()
            },
            queue_dimensions.clone(),
        );
        metrics.push(MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: run.run_id.clone(),
            name: "verifier_queue_measurements".into(),
            unit: "count".into(),
            value: records.verifier_queue.len() as f64,
            dimensions: BTreeMap::new(),
        });
        if let Some(last) = verifier_queue_snapshots.last() {
            metrics.push(MetricRecord {
                privacy_class: "aggregate".into(),
                run_id: run.run_id.clone(),
                name: "verifier_submitted_final".into(),
                unit: "count".into(),
                value: last.submitted as f64,
                dimensions: BTreeMap::new(),
            });
            metrics.push(MetricRecord {
                privacy_class: "aggregate".into(),
                run_id: run.run_id.clone(),
                name: "verifier_completed_final".into(),
                unit: "count".into(),
                value: last.completed as f64,
                dimensions: BTreeMap::new(),
            });
        }
    }
    push_numeric_summary(
        &mut metrics,
        &run.run_id,
        "expired_per_block",
        "count",
        records
            .pool_metrics
            .iter()
            .map(|record| record.expired_count as f64)
            .collect(),
    );
    push_numeric_summary(
        &mut metrics,
        &run.run_id,
        "replacement_per_block",
        "count",
        records
            .pool_metrics
            .iter()
            .map(|record| record.replacement_count as f64)
            .collect(),
    );

    let signed_tx_sizes = prepared_signed_tx_byte_values(records);
    push_numeric_summary(
        &mut metrics,
        &run.run_id,
        "signed_tx_bytes",
        "bytes",
        signed_tx_sizes,
    );

    let ciphertext_sizes = prepared_ciphertext_byte_values(records);
    push_numeric_summary(
        &mut metrics,
        &run.run_id,
        "ciphertext_bytes",
        "bytes",
        ciphertext_sizes,
    );

    let proof_sizes = proof_byte_values(records);
    push_numeric_summary(
        &mut metrics,
        &run.run_id,
        "proof_bytes",
        "bytes",
        proof_sizes,
    );

    let mut step_durations = summary
        .reports
        .iter()
        .flat_map(|report| report.steps.iter().map(|step| step.elapsed_ns as f64))
        .collect::<Vec<_>>();
    step_durations.sort_by(|a, b| a.total_cmp(b));
    if !step_durations.is_empty() {
        for (name, value) in latency_summary("step_elapsed", &step_durations) {
            metrics.push(MetricRecord {
                privacy_class: "aggregate".into(),
                run_id: run.run_id.clone(),
                name,
                unit: "ns".into(),
                value,
                dimensions: BTreeMap::new(),
            });
        }
    }
    let mut stage_durations = BTreeMap::<String, Vec<f64>>::new();
    for step in summary.reports.iter().flat_map(|report| &report.steps) {
        stage_durations
            .entry(step_stage(&step.step_id).into())
            .or_default()
            .push(step.elapsed_ns as f64);
    }
    for (stage, values) in stage_durations {
        push_numeric_summary_with_dimensions(
            &mut metrics,
            &run.run_id,
            "stage_latency",
            "ns",
            values,
            BTreeMap::from([("stage".into(), stage)]),
        );
    }
    for (name, unit, value) in resource_summary_values(records) {
        metrics.push(MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: run.run_id.clone(),
            name,
            unit,
            value,
            dimensions: BTreeMap::new(),
        });
    }
    for ((phase, status, reason_class), count) in rejection_reason_counts(records) {
        metrics.push(MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: run.run_id.clone(),
            name: "rejection_reason_count".into(),
            unit: "count".into(),
            value: count as f64,
            dimensions: BTreeMap::from([
                ("phase".into(), phase),
                ("status".into(), status),
                ("reason_class".into(), reason_class),
            ]),
        });
    }
    metrics
}

fn push_count_metric(metrics: &mut Vec<MetricRecord>, run_id: &str, name: &str, value: usize) {
    metrics.push(MetricRecord {
        privacy_class: "aggregate".into(),
        run_id: run_id.into(),
        name: name.into(),
        unit: "count".into(),
        value: value as f64,
        dimensions: BTreeMap::new(),
    });
}

fn push_numeric_summary(
    metrics: &mut Vec<MetricRecord>,
    run_id: &str,
    prefix: &str,
    unit: &str,
    mut values: Vec<f64>,
) {
    if values.is_empty() {
        return;
    }
    values.sort_by(|a, b| a.total_cmp(b));
    for (name, value) in latency_summary(prefix, &values) {
        metrics.push(MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: run_id.into(),
            name,
            unit: unit.into(),
            value,
            dimensions: BTreeMap::new(),
        });
    }
}

fn push_numeric_summary_with_dimensions(
    metrics: &mut Vec<MetricRecord>,
    run_id: &str,
    prefix: &str,
    unit: &str,
    mut values: Vec<f64>,
    dimensions: BTreeMap<String, String>,
) {
    if values.is_empty() {
        return;
    }
    values.sort_by(|a, b| a.total_cmp(b));
    for (name, value) in latency_summary(prefix, &values) {
        metrics.push(MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: run_id.into(),
            name,
            unit: unit.into(),
            value,
            dimensions: dimensions.clone(),
        });
    }
}

fn verifier_queue_metric_dimensions(evidence_kind: &str) -> BTreeMap<String, String> {
    BTreeMap::from([("queue_evidence_kind".into(), evidence_kind.into())])
}

/// Build structured paper claims from normalized run labels and records.
pub fn structured_claims(run: &HarnessRunDescriptor, records: &LifecycleRecords) -> PaperClaims {
    let prepared = prepared_ok_count(records) > 0;
    let submitted = submitted_ok_count(records) > 0;
    let boundary_pass = boundary_audit(records).is_empty();
    let exact_anchor_pass = exact_anchor_violations(run, records).is_empty();
    let local_projection = run
        .stream_config
        .as_ref()
        .map(|config| config.state_projection.clone())
        .unwrap_or_else(|| "not-applicable".into());
    let mut unsupported_claims = Vec::new();
    let mut limitations = Vec::new();

    if run.chain_backend_kind == ChainBackendKind::LocalSynthetic {
        unsupported_claims.extend([
            "live Ethereum txpool behavior".into(),
            "Reth payload-builder integration".into(),
            "exact EVM execution cost".into(),
        ]);
        limitations
            .push("local synthetic chain evidence is not live-chain performance evidence".into());
    }
    if run.chain_backend_kind == ChainBackendKind::Reth {
        if !run.backend_capabilities.live_submission_transport {
            unsupported_claims.push("reth live submission transport".into());
        }
        if !run.backend_capabilities.exact_block_witnesses {
            unsupported_claims.push("reth exact-block client witness generation".into());
        }
        if !run.backend_capabilities.confirmed_nullifier_events {
            unsupported_claims.push("reth confirmed-nullifier extraction".into());
        }
        if !run.backend_capabilities.local_projection_appender {
            unsupported_claims.push("reth payload-builder integration".into());
        }
        limitations.push(
            "current Reth evidence is read-only canonical header observation unless capabilities explicitly say otherwise"
                .into(),
        );
    }
    if run.prover_mode == "fixture" || run.verifier_mode == "fixture" {
        unsupported_claims.push("production-admission ZK proof cost".into());
        limitations
            .push("fixture/native proof evidence is not zero-knowledge proving evidence".into());
    }
    if run.proof_backend == "sp1-compressed" {
        unsupported_claims.extend([
            "zero-knowledge privacy from compressed SP1 proof evidence".into(),
            "production-admission ZK proof completion".into(),
        ]);
        limitations.push(
            "SP1 compressed evidence supports real verifier-boundary and zkVM integration claims only; it is not admission-grade zero-knowledge privacy or production-admission evidence"
                .into(),
        );
    }
    if run.verifier_mode == "calibrated" {
        unsupported_claims.push("all transactions verified with matching real proofs".into());
        limitations.push("calibrated verifier results must cite their calibration artifact".into());
    }
    if run.calibration_model.as_deref() == Some("modeled-queue") {
        unsupported_claims.push("wall-clock verifier queue timing".into());
        limitations.push(
            "modeled-queue results use deterministic queue simulation from real verifier calibration samples without injecting wall-clock verifier delay"
                .into(),
        );
    }
    if run.calibration_model.as_deref() == Some("proof-corpus-replay") {
        unsupported_claims
            .push("per-transaction matching proof verification for generated workload".into());
        limitations.push(
            "proof-corpus-replay verifies sampled manifest-bound corpus proofs to anchor verifier cost; generated workload envelopes are not claimed to carry matching real proofs"
                .into(),
        );
    }
    if local_projection == "nonce-only" {
        limitations
            .push("nonce-only projection is not full EVM execution or gas accounting".into());
    }

    PaperClaims {
        scenario: run.scenario.clone(),
        profile: run.profile.clone(),
        artifact_mode: run.artifact_mode.clone(),
        backend: run.chain_backend.clone(),
        event_source: run.event_source.clone(),
        prover_mode: run.prover_mode.clone(),
        verifier_mode: run.verifier_mode.clone(),
        proof_backend: run.proof_backend.clone(),
        calibration_source: run.calibration_source.clone(),
        calibration_model: run.calibration_model.clone(),
        proof_corpus_hash: run.proof_corpus_hash.clone(),
        proof_corpus_manifest_hash: run.proof_corpus_manifest_hash.clone(),
        proof_corpus_size: run.proof_corpus_size,
        proof_corpus_sampling: run.proof_corpus_sampling.clone(),
        proof_corpus_binding: run.proof_corpus_binding.clone(),
        local_synthetic_projection: local_projection,
        client_path_coverage: if prepared && submitted && exact_anchor_pass {
            "real-client-prepare-path".into()
        } else {
            "not-claimed".into()
        },
        builder_surface: if boundary_pass && !records.inclusion_candidates.is_empty() {
            "encrypted-candidate-public-metadata-only".into()
        } else {
            "not-claimed".into()
        },
        chain_evidence_label: match run.chain_backend_kind {
            ChainBackendKind::LocalSynthetic => "local-synthetic".into(),
            ChainBackendKind::Recorded => "recorded-replay".into(),
            ChainBackendKind::JsonRpc => "json-rpc-exact-block".into(),
            ChainBackendKind::Reth if run.scenario == "reth-live-submit" => {
                "reth-live-submit".into()
            }
            ChainBackendKind::Reth => "reth-anchor".into(),
        },
        zk_evidence_label: zk_evidence_label(run),
        unsupported_claims,
        limitations,
    }
}

fn zk_evidence_label(run: &HarnessRunDescriptor) -> String {
    match run.prover_mode.as_str() {
        "real" => return run.proof_backend.clone(),
        "calibrated" => return "calibrated-prover-from-real-artifact".into(),
        _ => {}
    }
    match run.verifier_mode.as_str() {
        "real" => run.proof_backend.clone(),
        "calibrated" => match run.calibration_model.as_deref() {
            Some("logical-delay") => "calibrated-verifier-logical-delay".into(),
            Some("modeled-queue") => "calibrated-verifier-modeled-queue".into(),
            Some("proof-corpus-replay") => "calibrated-verifier-proof-corpus-replay".into(),
            _ => "calibrated-prover-from-real-artifact".into(),
        },
        _ => "fixture-or-reference-only".into(),
    }
}

/// Validate a bundle before it is used as paper evidence.
pub fn validate_bundle(
    manifest: &HarnessManifest,
    records: &LifecycleRecords,
    metrics: &[MetricRecord],
    claims: &PaperClaims,
    files: Vec<ArtifactFileValidation>,
) -> ValidationReport {
    validate_bundle_with_summary(manifest, None, records, metrics, claims, files)
}

fn validate_bundle_with_summary(
    manifest: &HarnessManifest,
    summary: Option<&HarnessSummary>,
    records: &LifecycleRecords,
    metrics: &[MetricRecord],
    claims: &PaperClaims,
    files: Vec<ArtifactFileValidation>,
) -> ValidationReport {
    let counts = count_reconciliation(records);
    let boundary_violations = boundary_audit(records);
    let anchor_violations = exact_anchor_violations(&manifest.run, records);
    let consistency_violations =
        artifact_consistency_violations(manifest, summary, records, metrics, claims);
    let count_ok = count_gate_ok(&manifest.run, &counts);
    let config_ok = matches!(manifest.run.profile.as_str(), "evidence" | "evaluation")
        && matches!(manifest.run.artifact_mode.as_str(), "full" | "summary")
        && matches!(
            manifest.run.prover_mode.as_str(),
            "fixture" | "calibrated" | "real"
        )
        && matches!(
            manifest.run.verifier_mode.as_str(),
            "fixture" | "calibrated" | "real"
        );
    let calibration_ok =
        if manifest.run.verifier_mode == "calibrated" || manifest.run.prover_mode == "calibrated" {
            manifest.run.calibration_model.is_some() && manifest.run.calibration_source.is_some()
        } else {
            true
        };
    let claim_ok = if claims.prover_mode == "real" || claims.verifier_mode == "real" {
        claims.zk_evidence_label != "fixture-or-reference-only"
    } else {
        true
    };
    let schema_ok = !metrics.is_empty()
        && files.iter().all(|file| {
            matches!(
                file.status,
                ValidationStatus::Pass | ValidationStatus::NotApplicable
            )
        });

    let mut gates = Vec::new();
    push_gate(
        &mut gates,
        "config",
        config_ok,
        "normalized config contains required paper labels",
    );
    push_gate(
        &mut gates,
        "schema",
        schema_ok,
        "typed Rust writers emitted schema-described artifacts and external draft-2020-12 validation passed",
    );
    push_gate(
        &mut gates,
        "boundary",
        boundary_violations.is_empty(),
        if boundary_violations.is_empty() {
            "builder-visible artifacts exclude restricted fields".into()
        } else {
            boundary_violations.join("; ")
        },
    );
    push_gate(
        &mut gates,
        "anchor",
        anchor_violations.is_empty(),
        if anchor_violations.is_empty() {
            "witness reports match envelope exact anchors".into()
        } else {
            anchor_violations.join("; ")
        },
    );
    push_gate(
        &mut gates,
        "count",
        count_ok,
        format!(
            "prepared={}, submitted={}, selected={}, inclusions={}, confirmed={}",
            counts.prepared,
            counts.submitted,
            counts.selected_candidates,
            counts.inclusions,
            counts.confirmed_artifacts
        ),
    );
    push_gate(
        &mut gates,
        "consistency",
        consistency_violations.is_empty(),
        if consistency_violations.is_empty() {
            "cross-field artifact relationships are internally consistent".into()
        } else {
            consistency_gate_details(&consistency_violations)
        },
    );
    push_gate(
        &mut gates,
        "calibration",
        calibration_ok,
        "calibrated modes reference calibration source and model",
    );
    push_gate(
        &mut gates,
        "claim",
        claim_ok,
        "claim labels block unsupported evidence promotion",
    );
    push_gate(
        &mut gates,
        "provenance",
        !manifest.dirty_worktree && manifest.code_revision != "unknown",
        if manifest.dirty_worktree {
            String::from("artifact was produced from a dirty worktree")
        } else if manifest.code_revision == "unknown" {
            String::from("artifact does not record a concrete git revision")
        } else {
            String::from("artifact records a clean git revision")
        },
    );
    let reproducibility_ok = reproducibility_gate_ok(&manifest.run);
    push_gate(
        &mut gates,
        "reproducibility",
        reproducibility_ok,
        if manifest.run.stream_config.is_some() {
            "local synthetic run records seed and deterministic replay hash"
        } else {
            "non-stream artifact records command line and deterministic artifact hash"
        },
    );

    let paper_usable = gates.iter().all(|gate| {
        matches!(
            gate.status,
            ValidationStatus::Pass | ValidationStatus::NotApplicable
        )
    });
    ValidationReport {
        schema_version: 1,
        status: if paper_usable { "pass" } else { "fail" }.into(),
        paper_usable,
        gates,
        files,
        deterministic_replay_hash: deterministic_replay_hash(records),
        count_reconciliation: counts,
        dirty_worktree: manifest.dirty_worktree,
        command_line: manifest.command_line.clone(),
    }
}

type TxRecordKey = (NullifierIndex, TxCommit, CiphertextCommitment);
type CandidateRecordKey = (u64, NullifierIndex, TxCommit, CiphertextCommitment);
type OpeningKey = (NullifierIndex, TxCommit);
type SchedulerKey<'a> = (u64, u64, &'a str);

fn artifact_consistency_violations(
    manifest: &HarnessManifest,
    summary: Option<&HarnessSummary>,
    records: &LifecycleRecords,
    metrics: &[MetricRecord],
    claims: &PaperClaims,
) -> Vec<String> {
    let mut violations = Vec::new();
    let run = &manifest.run;
    validate_manifest_users(run, records, &mut violations);
    validate_run_label_consistency(run, &mut violations);
    let manifest_users_by_label = run
        .users
        .iter()
        .map(|user| (user.label.as_str(), user))
        .collect::<HashMap<_, _>>();

    if let Some(summary) = summary {
        if summary.runs != summary.reports.len() {
            violations.push(format!(
                "summary.runs {} does not match report count {}",
                summary.runs,
                summary.reports.len()
            ));
        }
        let completed_reports = summary
            .reports
            .iter()
            .filter(|report| report.status == "completed")
            .count();
        if summary.successful_runs != completed_reports {
            violations.push(format!(
                "summary.successful_runs {} does not match completed report count {}",
                summary.successful_runs, completed_reports
            ));
        }
        for (index, report) in summary.reports.iter().enumerate() {
            if !SUMMARY_REPORT_STATUSES.contains(&report.status.as_str()) {
                violations.push(format!(
                    "summary.reports[{index}].status {} is not a known summary report status",
                    report.status
                ));
            }
            if report.scenario != run.scenario {
                violations.push(format!(
                    "summary.reports[{index}].scenario {} does not match manifest.run.scenario {}",
                    report.scenario, run.scenario
                ));
            }
            if run.workload != "calibration" && report.workload != run.workload {
                violations.push(format!(
                    "summary.reports[{index}].workload {} does not match manifest.run.workload {}",
                    report.workload, run.workload
                ));
            }
            for (step_index, step) in report.steps.iter().enumerate() {
                if !STEP_STATUSES.contains(&step.status.as_str()) {
                    violations.push(format!(
                        "summary.reports[{index}].steps[{step_index}].status {} is not a known step status",
                        step.status
                    ));
                }
            }
        }
    }

    push_claim_mismatch(&mut violations, "scenario", &run.scenario, &claims.scenario);
    push_claim_mismatch(&mut violations, "profile", &run.profile, &claims.profile);
    push_claim_mismatch(
        &mut violations,
        "artifact_mode",
        &run.artifact_mode,
        &claims.artifact_mode,
    );
    push_claim_mismatch(
        &mut violations,
        "backend",
        &run.chain_backend,
        &claims.backend,
    );
    push_claim_mismatch(
        &mut violations,
        "event_source",
        &run.event_source,
        &claims.event_source,
    );
    push_claim_mismatch(
        &mut violations,
        "prover_mode",
        &run.prover_mode,
        &claims.prover_mode,
    );
    push_claim_mismatch(
        &mut violations,
        "verifier_mode",
        &run.verifier_mode,
        &claims.verifier_mode,
    );
    push_claim_mismatch(
        &mut violations,
        "proof_backend",
        &run.proof_backend,
        &claims.proof_backend,
    );
    push_option_mismatch(
        &mut violations,
        "calibration_model",
        run.calibration_model.as_deref(),
        claims.calibration_model.as_deref(),
    );
    push_option_mismatch(
        &mut violations,
        "calibration_source",
        run.calibration_source.as_deref(),
        claims.calibration_source.as_deref(),
    );
    push_option_mismatch(
        &mut violations,
        "proof_corpus_hash",
        run.proof_corpus_hash.as_deref(),
        claims.proof_corpus_hash.as_deref(),
    );
    push_option_mismatch(
        &mut violations,
        "proof_corpus_manifest_hash",
        run.proof_corpus_manifest_hash.as_deref(),
        claims.proof_corpus_manifest_hash.as_deref(),
    );
    if run.proof_corpus_size != claims.proof_corpus_size {
        violations.push(format!(
            "claims.proof_corpus_size {:?} does not match manifest {:?}",
            claims.proof_corpus_size, run.proof_corpus_size
        ));
    }
    push_option_mismatch(
        &mut violations,
        "proof_corpus_sampling",
        run.proof_corpus_sampling.as_deref(),
        claims.proof_corpus_sampling.as_deref(),
    );
    push_option_mismatch(
        &mut violations,
        "proof_corpus_binding",
        run.proof_corpus_binding.as_deref(),
        claims.proof_corpus_binding.as_deref(),
    );
    let expected_claims = structured_claims(run, records);
    if claims != &expected_claims {
        violations.push("structured claims do not match observed run/evidence labels".into());
    }

    let expected_manifest_claims = observed_claims(run, records);
    if manifest.claims != expected_manifest_claims {
        violations.push("manifest claim boundaries do not match observed lifecycle claims".into());
    }
    for event in &records.events {
        validate_chain_event_record_consistency(event, &mut violations);
    }
    let event_artifacts_by_block =
        chain_event_confirmed_artifacts_by_block(records, &mut violations);
    for filtering in &records.filtering {
        if !FILTERING_SOURCES.contains(&filtering.source.as_str()) {
            violations.push(format!(
                "filtering record for block ({}, {}) has unknown source {}",
                filtering.confirmation_block_number,
                filtering.confirmation_block_hash,
                filtering.source
            ));
        }
        if filtering.candidate_count_after > filtering.candidate_count_before {
            violations.push(format!(
                "filtering record for block ({}, {}) candidate_count_after {} exceeds candidate_count_before {}",
                filtering.confirmation_block_number,
                filtering.confirmation_block_hash,
                filtering.candidate_count_after,
                filtering.candidate_count_before
            ));
        }
        if filtering.pool_size_after > filtering.pool_size_before {
            violations.push(format!(
                "filtering record for block ({}, {}) pool_size_after {} exceeds pool_size_before {}",
                filtering.confirmation_block_number,
                filtering.confirmation_block_hash,
                filtering.pool_size_after,
                filtering.pool_size_before
            ));
        }
        match event_artifacts_by_block.get(&(
            filtering.confirmation_block_number,
            filtering.confirmation_block_hash,
        )) {
            Some(event_artifacts) if event_artifacts != &filtering.confirmed_artifacts => {
                violations.push(format!(
                    "filtering record for block ({}, {}) confirmed_artifacts do not match recorded chain event",
                    filtering.confirmation_block_number, filtering.confirmation_block_hash
                ));
            }
            Some(_) => {}
            None => {
                violations.push(format!(
                    "filtering record for block ({}, {}) has no matching recorded chain event",
                    filtering.confirmation_block_number, filtering.confirmation_block_hash
                ));
            }
        }
    }

    if matches!(
        run.scenario.as_str(),
        "reth-live" | "reth-live-prepare" | "reth-live-submit"
    ) {
        if run.chain_backend_kind != ChainBackendKind::Reth {
            violations.push(format!(
                "{} scenario must use the Reth backend",
                run.scenario
            ));
        }
        if run.event_source != "reth-live" {
            violations.push(format!(
                "{} event_source {} must be reth-live",
                run.scenario, run.event_source
            ));
        }
        if !run.backend_capabilities.chain_events {
            violations.push(format!(
                "{} backend must provide canonical chain events",
                run.scenario
            ));
        }
        if records.events.is_empty() {
            violations.push(format!(
                "{} bundle has no observed canonical Reth events",
                run.scenario
            ));
        }
        if records
            .events
            .iter()
            .any(|event| event.event_kind != "new-block" || event.source != "reth")
        {
            violations.push(format!(
                "{} bundle must contain only new-block events sourced from reth",
                run.scenario
            ));
        }
        if run.scenario != "reth-live-submit"
            && records
                .events
                .iter()
                .any(|event| event.confirmed_nullifier_count != 0)
        {
            violations.push(format!(
                "{} canonical-header observation cannot carry confirmed nullifiers without an audited extractor",
                run.scenario
            ));
        }
        if run.scenario == "reth-live-prepare" {
            let counts = count_reconciliation(records);
            if !run.backend_capabilities.exact_block_witnesses {
                violations
                    .push("reth-live-prepare backend must provide exact-block witnesses".into());
            }
            if counts.prepared == 0 {
                violations.push("reth-live-prepare bundle has no prepared transaction".into());
            }
            if records.witnesses.is_empty() {
                violations.push("reth-live-prepare bundle has no witness records".into());
            }
            if records.replay_inputs.is_empty() {
                violations.push("reth-live-prepare bundle has no replay input records".into());
            }
            if counts.submitted != 0
                || counts.selected_candidates != 0
                || counts.inclusions != 0
                || counts.confirmed_artifacts != 0
                || counts.filtering_records != 0
                || counts.errors != 0
                || !records.inclusion_candidates.is_empty()
            {
                violations.push(
                    "reth-live-prepare is prepare-only and must not contain submitted, candidate, inclusion, filtering, confirmed, or error records"
                        .into(),
                );
            }
        }
        if run.scenario == "reth-live-submit" {
            let counts = count_reconciliation(records);
            validate_reth_live_submit_source(run, summary, records, &mut violations);
            if run.artifact_mode != "full" {
                violations.push(
                    "reth-live-submit evidence must use artifact_mode=full so lifecycle files are retained"
                        .into(),
                );
            }
            if !run.backend_capabilities.exact_block_witnesses {
                violations
                    .push("reth-live-submit backend must provide exact-block witnesses".into());
            }
            if !run.backend_capabilities.live_submission_transport {
                violations.push(
                    "reth-live-submit backend must provide live submission transport evidence"
                        .into(),
                );
            }
            if !run.backend_capabilities.confirmed_nullifier_events {
                violations.push(
                    "reth-live-submit backend must provide confirmed-nullifier event evidence"
                        .into(),
                );
            }
            if counts.prepared == 0
                || counts.submitted == 0
                || counts.selected_candidates == 0
                || counts.inclusions == 0
                || counts.confirmed_artifacts == 0
                || counts.filtering_records == 0
            {
                violations.push(
                    "reth-live-submit bundle must contain prepared, submitted, selected candidate, inclusion, confirmed, and filtering evidence"
                        .into(),
                );
            }
            if records.witnesses.is_empty() {
                violations.push("reth-live-submit bundle has no witness records".into());
            }
            if records.replay_inputs.is_empty() {
                violations.push("reth-live-submit bundle has no replay input records".into());
            }
            if !records
                .events
                .iter()
                .any(|event| event.confirmed_nullifier_count > 0)
            {
                violations.push(
                    "reth-live-submit bundle has no canonical event with confirmed nullifier artifacts"
                        .into(),
                );
            }
            let observed_steps = summary
                .into_iter()
                .flat_map(|summary| summary.reports.iter())
                .flat_map(|report| report.steps.iter())
                .map(|step| (step.step_id.as_str(), step))
                .collect::<HashMap<_, _>>();
            for required_step in RETH_LIVE_SUBMIT_STEP_IDS {
                match observed_steps.get(required_step) {
                    Some(step) if step.elapsed_ns > 0 => {}
                    Some(_) => violations.push(format!(
                        "reth-live-submit latency step {required_step} must have positive elapsed_ns"
                    )),
                    None => violations.push(format!(
                        "reth-live-submit bundle is missing latency step {required_step}"
                    )),
                }
            }
            validate_reth_live_submit_step_timestamps(&observed_steps, &mut violations);
        }
    }
    if run.scenario == "recorded-replay" {
        validate_recorded_replay_consistency(
            run,
            records,
            &event_artifacts_by_block,
            &mut violations,
        );
    }

    for metric in metrics {
        if metric.privacy_class != METRIC_PRIVACY_CLASS {
            violations.push(format!(
                "metric {} has privacy_class {}, expected {}",
                metric.name, metric.privacy_class, METRIC_PRIVACY_CLASS
            ));
        }
        if metric.run_id != run.run_id {
            violations.push(format!(
                "metric {} has run_id {}, expected {}",
                metric.name, metric.run_id, run.run_id
            ));
        }
        if metric.name.trim().is_empty() {
            violations.push("metric record has empty name".into());
        }
        if metric.unit.trim().is_empty() {
            violations.push(format!("metric {} has empty unit", metric.name));
        } else if !METRIC_UNITS.contains(&metric.unit.as_str()) {
            violations.push(format!(
                "metric {} has unknown unit {}",
                metric.name, metric.unit
            ));
        }
        if !metric.value.is_finite() {
            violations.push(format!(
                "metric {} has non-finite value {}",
                metric.name, metric.value
            ));
        }
        if let Some(empty_key) = metric
            .dimensions
            .keys()
            .find(|dimension| dimension.trim().is_empty())
        {
            violations.push(format!(
                "metric {} has empty dimension key {:?}",
                metric.name, empty_key
            ));
        }
    }
    validate_count_metric_consistency(summary, records, metrics, &mut violations);
    validate_summary_metric_consistency(run, summary, records, metrics, &mut violations);

    let prepared_ok = records
        .txs
        .iter()
        .filter(|record| record.stage == "prepared" && record.status == "ok")
        .collect::<Vec<_>>();
    let prepared_records = records
        .txs
        .iter()
        .filter(|record| record.stage == "prepared")
        .collect::<Vec<_>>();
    let submitted_ok = records
        .txs
        .iter()
        .filter(|record| record.stage == "submitted" && record.status == "ok")
        .collect::<Vec<_>>();
    let prepared_keys = prepared_ok
        .iter()
        .map(|record| tx_record_key(record))
        .collect::<HashSet<_>>();
    let witness_keys = records
        .witnesses
        .iter()
        .map(|record| (record.user_label.clone(), record.nullifier))
        .collect::<HashSet<_>>();

    for submitted in submitted_ok {
        if !prepared_keys.contains(&tx_record_key(submitted)) {
            violations.push(format!(
                "submitted tx {} for {} has no matching prepared record",
                submitted.nullifier, submitted.user_label
            ));
        }
    }
    for prepared in &prepared_ok {
        if !witness_keys.contains(&(prepared.user_label.clone(), prepared.nullifier)) {
            violations.push(format!(
                "prepared tx {} for {} has no matching witness record",
                prepared.nullifier, prepared.user_label
            ));
        }
    }
    for tx in &records.txs {
        if !TX_LIFECYCLE_STAGES.contains(&tx.stage.as_str()) {
            violations.push(format!(
                "unknown tx lifecycle stage {} for {} nonce {}",
                tx.stage, tx.user_label, tx.nonce
            ));
        } else if !tx_lifecycle_status_allowed(&tx.stage, &tx.status) {
            violations.push(format!(
                "invalid tx lifecycle status {} for stage {} on {} nonce {}",
                tx.status, tx.stage, tx.user_label, tx.nonce
            ));
        }
        match manifest_users_by_label.get(tx.user_label.as_str()) {
            Some(user) => {
                if user.address != tx.sender {
                    violations.push(format!(
                        "tx record for {} sender {} does not match manifest user address {}",
                        tx.user_label, tx.sender, user.address
                    ));
                }
                if user.tx_source != tx.tx_source {
                    violations.push(format!(
                        "tx record for {} tx_source {} does not match manifest user tx_source {}",
                        tx.user_label, tx.tx_source, user.tx_source
                    ));
                }
            }
            None => {
                violations.push(format!(
                    "tx record references user {} not present in manifest.run.users",
                    tx.user_label
                ));
            }
        }
    }
    for witness in &records.witnesses {
        if !manifest_users_by_label.contains_key(witness.user_label.as_str()) {
            violations.push(format!(
                "witness record references user {} not present in manifest.run.users",
                witness.user_label
            ));
        }
        validate_witness_report_semantics(run, witness, &mut violations);
    }
    let opened_valid_keys = records
        .openings
        .iter()
        .filter(|record| record.result == "opened-valid")
        .map(opening_key)
        .collect::<HashSet<_>>();
    for opening in &records.openings {
        if !OPENING_RESULTS.contains(&opening.result.as_str()) {
            violations.push(format!(
                "unknown opening result {} for {}",
                opening.result, opening.user_label
            ));
        }
        if opening.result == "opened-valid" {
            if opening.payload_len.is_none() {
                violations.push(format!(
                    "opened-valid opening {} for {} has no payload_len",
                    opening.nullifier, opening.user_label
                ));
            }
        } else if opening.payload_len.is_some() {
            violations.push(format!(
                "non-valid opening result {} for {} carries payload_len",
                opening.result, opening.user_label
            ));
        }
        if !manifest_users_by_label.contains_key(opening.user_label.as_str()) {
            violations.push(format!(
                "opening record references user {} not present in manifest.run.users",
                opening.user_label
            ));
        }
    }
    for diagnostic in &records.opened_payload_diagnostics {
        let key = opening_diagnostic_key(diagnostic);
        if !opened_valid_keys.contains(&key) {
            violations.push(format!(
                "opened-payload diagnostic {} has no matching opened-valid opening record",
                diagnostic.nullifier
            ));
        }
        if diagnostic.opened_block_number < diagnostic.admitted_block_number {
            violations.push(format!(
                "opened-payload diagnostic {} opened at block {} before admission block {}",
                diagnostic.nullifier,
                diagnostic.opened_block_number,
                diagnostic.admitted_block_number
            ));
        }
        if diagnostic.anchor.block_number > diagnostic.admitted_block_number {
            violations.push(format!(
                "opened-payload diagnostic {} anchor block {} is after admission block {}",
                diagnostic.nullifier,
                diagnostic.anchor.block_number,
                diagnostic.admitted_block_number
            ));
        }
    }
    for error in &records.errors {
        if !ERROR_PHASES.contains(&error.phase.as_str()) {
            violations.push(format!(
                "unknown error phase {} at block {} slot {}",
                error.phase, error.block_number, error.slot
            ));
        }
        if !ERROR_STATUSES.contains(&error.status.as_str()) {
            violations.push(format!(
                "unknown error status {} at block {} slot {}",
                error.status, error.block_number, error.slot
            ));
        }
        if error.status == "invariant-failure" {
            violations.push(format!(
                "invariant failure in {} at block {} slot {}: {}",
                error.phase, error.block_number, error.slot, error.reason
            ));
        }
        if error.reason.trim().is_empty() {
            violations.push(format!(
                "error record at block {} slot {} has empty reason",
                error.block_number, error.slot
            ));
        }
        if let Some(user_label) = error.user_label.as_deref()
            && !manifest_users_by_label.contains_key(user_label)
        {
            violations.push(format!(
                "error record references user {user_label} not present in manifest.run.users"
            ));
        }
    }
    for replay_input in &records.replay_inputs {
        match manifest_users_by_label.get(replay_input.user_label.as_str()) {
            Some(user)
                if user.address != replay_input.sender
                    || user.tx_source != replay_input.tx_source =>
            {
                violations.push(format!(
                    "replay input for {} does not match manifest user: sender {} vs {}, tx_source {} vs {}",
                    replay_input.user_label,
                    replay_input.sender,
                    user.address,
                    replay_input.tx_source,
                    user.tx_source
                ));
            }
            Some(_) => {}
            None => {
                violations.push(format!(
                    "replay input references user {} not present in manifest.run.users",
                    replay_input.user_label
                ));
            }
        }
        match hex::decode(&replay_input.signed_tx) {
            Ok(signed_tx) => {
                if signed_tx.len() != replay_input.signed_tx_len {
                    violations.push(format!(
                        "replay input for {} nonce {} signed_tx_len {} does not match encoded bytes {}",
                        replay_input.user_label,
                        replay_input.nonce,
                        replay_input.signed_tx_len,
                        signed_tx.len()
                    ));
                }
                let signed_tx_hash = keccak256(&signed_tx);
                if signed_tx_hash != replay_input.signed_tx_hash {
                    violations.push(format!(
                        "replay input for {} nonce {} signed_tx_hash {} does not match encoded bytes {}",
                        replay_input.user_label,
                        replay_input.nonce,
                        replay_input.signed_tx_hash,
                        signed_tx_hash
                    ));
                }
            }
            Err(err) => {
                violations.push(format!(
                    "replay input for {} nonce {} has invalid signed_tx hex: {err}",
                    replay_input.user_label, replay_input.nonce
                ));
            }
        }
        if replay_input.witness_report.exact_block_hash != replay_input.anchor.block_hash {
            violations.push(format!(
                "replay input for {} nonce {} witness block {} does not match anchor {}",
                replay_input.user_label,
                replay_input.nonce,
                replay_input.witness_report.exact_block_hash,
                replay_input.anchor.block_hash
            ));
        }
        if replay_input.witness_report.chain_id != run.chain_id {
            violations.push(format!(
                "replay input for {} nonce {} witness chain_id {} does not match manifest {}",
                replay_input.user_label,
                replay_input.nonce,
                replay_input.witness_report.chain_id,
                run.chain_id
            ));
        }
        if let Some(envelope) = replay_input.recorded_envelope.as_ref() {
            violations.extend(recorded_replay_envelope_violations(
                replay_input,
                envelope,
                run.chain_id,
                run.protocol_version,
            ));
        }
        if !prepared_records
            .iter()
            .any(|prepared| replay_input_matches_prepared(replay_input, prepared))
        {
            violations.push(format!(
                "replay input for {} nonce {} has no matching prepared tx record",
                replay_input.user_label, replay_input.nonce
            ));
        }
    }

    let submitted_keys = records
        .txs
        .iter()
        .filter(|record| record.stage == "submitted" && record.status == "ok")
        .map(tx_record_key)
        .collect::<HashSet<_>>();
    if !submitted_keys.is_empty() {
        for candidate in &records.inclusion_candidates {
            let key = tx_record_key_from_candidate(candidate);
            if !submitted_keys.contains(&key) {
                violations.push(format!(
                    "candidate {} in block {} has no matching submitted tx",
                    candidate.nullifier, candidate.block_number
                ));
            }
        }
    }

    let selected_candidate_keys = records
        .inclusion_candidates
        .iter()
        .filter(|record| record.candidate_status == "selected")
        .map(candidate_record_key_from_candidate)
        .collect::<HashSet<_>>();
    let inclusion_keys = records
        .inclusions
        .iter()
        .map(candidate_record_key_from_inclusion)
        .collect::<HashSet<_>>();
    for candidate in &records.inclusion_candidates {
        if !CANDIDATE_STATUSES.contains(&candidate.candidate_status.as_str()) {
            violations.push(format!(
                "candidate {} in block {} has unknown candidate_status {}",
                candidate.nullifier, candidate.block_number, candidate.candidate_status
            ));
        }
        match (
            candidate.candidate_status.as_str(),
            candidate.filter_reason.as_deref(),
        ) {
            ("deferred", Some(reason)) if CANDIDATE_DEFERRAL_REASONS.contains(&reason) => {}
            ("deferred", Some(reason)) => violations.push(format!(
                "deferred candidate {} in block {} has unknown filter_reason {}",
                candidate.nullifier, candidate.block_number, reason
            )),
            ("deferred", None) => violations.push(format!(
                "deferred candidate {} in block {} has no filter_reason",
                candidate.nullifier, candidate.block_number
            )),
            ("exposed" | "selected", Some(reason)) => violations.push(format!(
                "{} candidate {} in block {} carries filter_reason {}",
                candidate.candidate_status, candidate.nullifier, candidate.block_number, reason
            )),
            _ => {}
        }
        if candidate.candidate_status == "selected"
            && !inclusion_keys.contains(&candidate_record_key_from_candidate(candidate))
        {
            violations.push(format!(
                "selected candidate {} in block {} has no matching inclusion",
                candidate.nullifier, candidate.block_number
            ));
        }
    }
    for inclusion in &records.inclusions {
        if !INCLUSION_POLICIES.contains(&inclusion.inclusion_policy.as_str()) {
            violations.push(format!(
                "inclusion {} in block {} has unknown inclusion_policy {}",
                inclusion.nullifier, inclusion.block_number, inclusion.inclusion_policy
            ));
        }
        if !selected_candidate_keys.contains(&candidate_record_key_from_inclusion(inclusion)) {
            violations.push(format!(
                "inclusion {} in block {} has no matching selected candidate",
                inclusion.nullifier, inclusion.block_number
            ));
        }
        validate_inclusion_confirmation_artifact(
            inclusion,
            &event_artifacts_by_block,
            &mut violations,
        );
    }
    for link in &records.projection_links {
        if link.privacy_class != "restricted-diagnostic" {
            violations.push(format!(
                "projection link {} in block {} has privacy_class {}, expected restricted-diagnostic",
                link.nullifier, link.block_number, link.privacy_class
            ));
        }
        if link.projection_status != "confirmed-applied" {
            violations.push(format!(
                "projection link {} in block {} has unknown projection_status {}",
                link.nullifier, link.block_number, link.projection_status
            ));
        }
        let link_key = (
            link.block_number,
            link.nullifier,
            link.tx_commit,
            link.ciphertext_commitment,
        );
        if !inclusion_keys.contains(&link_key) {
            violations.push(format!(
                "projection link {} in block {} has no matching inclusion",
                link.nullifier, link.block_number
            ));
        }
    }

    let known_block_identities = records
        .blocks
        .iter()
        .map(|record| (record.block_number, record.block_hash))
        .chain(
            records
                .events
                .iter()
                .map(|record| (record.block_number, record.block_hash)),
        )
        .collect::<HashSet<_>>();
    for inclusion in &records.inclusions {
        if !known_block_identities.contains(&(inclusion.block_number, inclusion.block_hash)) {
            violations.push(format!(
                "inclusion {} block identity ({}, {}) does not match any recorded block or chain event",
                inclusion.nullifier, inclusion.block_number, inclusion.block_hash
            ));
        }
    }
    let known_block_numbers = records
        .blocks
        .iter()
        .map(|record| record.block_number)
        .chain(records.events.iter().map(|record| record.block_number))
        .chain(
            event_artifacts_by_block
                .keys()
                .map(|(block_number, _)| *block_number),
        )
        .collect::<HashSet<_>>();
    for state in &records.account_state {
        if state.privacy_class != "restricted-diagnostic" {
            violations.push(format!(
                "account_state for {} in block {} has privacy_class {}, expected restricted-diagnostic",
                state.address, state.block_number, state.privacy_class
            ));
        }
        if !known_block_numbers.contains(&state.block_number) {
            violations.push(format!(
                "account_state for {} references block {} with no block lifecycle or chain event",
                state.address, state.block_number
            ));
        }
        if state.projection_mode != "nonce-only" {
            violations.push(format!(
                "account_state for {} in block {} has unknown projection_mode {}",
                state.address, state.block_number, state.projection_mode
            ));
        }
        if state.reason != "included-candidate" {
            violations.push(format!(
                "account_state for {} in block {} has unknown reason {}",
                state.address, state.block_number, state.reason
            ));
        }
        match state.previous_nonce.checked_add(1) {
            Some(expected_nonce) if state.next_nonce == expected_nonce => {}
            Some(expected_nonce) => violations.push(format!(
                "account_state for {} in block {} next_nonce {} does not match nonce-only expected {}",
                state.address, state.block_number, state.next_nonce, expected_nonce
            )),
            None => violations.push(format!(
                "account_state for {} in block {} previous_nonce overflows nonce-only projection",
                state.address, state.block_number
            )),
        }
        if state.next_balance != state.previous_balance {
            violations.push(format!(
                "account_state for {} in block {} changes balance under nonce-only projection",
                state.address, state.block_number
            ));
        }
    }

    let recorded_block_numbers = records
        .blocks
        .iter()
        .map(|record| record.block_number)
        .collect::<HashSet<_>>();
    let known_anchor_identities = records
        .events
        .iter()
        .map(|record| (record.block_number, record.block_hash))
        .collect::<HashSet<_>>();
    let mut scheduler_keys = HashSet::<SchedulerKey<'_>>::new();
    let mut scheduler_selected_by_block = HashMap::<u64, usize>::new();
    for decision in &records.scheduler {
        if decision.privacy_class != "restricted-diagnostic" {
            violations.push(format!(
                "scheduler decision for {} in block {} has privacy_class {}, expected restricted-diagnostic",
                decision.user_label, decision.block_number, decision.privacy_class
            ));
        }
        let key = (
            decision.block_number,
            decision.slot,
            decision.user_label.as_str(),
        );
        if !scheduler_keys.insert(key) {
            violations.push(format!(
                "duplicate scheduler decision for {} in block {} slot {}",
                decision.user_label, decision.block_number, decision.slot
            ));
        }
        match manifest_users_by_label.get(decision.user_label.as_str()) {
            Some(user) if user.address != decision.address => {
                violations.push(format!(
                    "scheduler decision for {} address {} does not match manifest user address {}",
                    decision.user_label, decision.address, user.address
                ));
            }
            Some(_) => {}
            None => {
                violations.push(format!(
                    "scheduler decision references user {} not present in manifest.run.users",
                    decision.user_label
                ));
            }
        }
        if !recorded_block_numbers.contains(&decision.block_number) {
            violations.push(format!(
                "scheduler decision for {} references block {} with no block lifecycle record",
                decision.user_label, decision.block_number
            ));
        }
        if !known_anchor_identities
            .contains(&(decision.anchor_block_number, decision.anchor_block_hash))
        {
            violations.push(format!(
                "scheduler decision for {} references anchor ({}, {}) with no matching chain event",
                decision.user_label, decision.anchor_block_number, decision.anchor_block_hash
            ));
        }
        if !matches!(decision.decision.as_str(), "selected" | "skipped") {
            violations.push(format!(
                "scheduler decision for {} in block {} has unknown decision {}",
                decision.user_label, decision.block_number, decision.decision
            ));
        }
        if !matches!(
            decision.reason.as_str(),
            "selected"
                | "stale-anchor-nonce"
                | "pending-anchor-nonce"
                | "pending-limit"
                | "block-capacity"
        ) {
            violations.push(format!(
                "scheduler decision for {} in block {} has unknown reason {}",
                decision.user_label, decision.block_number, decision.reason
            ));
        }
        if decision.decision == "skipped" && decision.reason == "selected" {
            violations.push(format!(
                "scheduler decision for {} in block {} is skipped with selected reason",
                decision.user_label, decision.block_number
            ));
        }
        if decision.decision == "selected" {
            *scheduler_selected_by_block
                .entry(decision.block_number)
                .or_default() += 1;
        }
    }
    for block in &records.blocks {
        if let Some(selected_count) = scheduler_selected_by_block.get(&block.block_number)
            && *selected_count != block.scheduled_count
        {
            violations.push(format!(
                "block {} scheduled_count {} does not match selected scheduler decisions {}",
                block.block_number, block.scheduled_count, selected_count
            ));
        }
    }

    let pool_metrics_by_number = records
        .pool_metrics
        .iter()
        .map(|record| (record.block_number, record))
        .collect::<HashMap<_, _>>();
    for block in &records.blocks {
        let Some(pool_metrics) = pool_metrics_by_number.get(&block.block_number) else {
            violations.push(format!(
                "block {} has no matching pool_metrics record",
                block.block_number
            ));
            continue;
        };
        if pool_metrics.verified_count != block.pool_size_after {
            violations.push(format!(
                "block {} pool_size_after {} does not match pool verified_count {}",
                block.block_number, block.pool_size_after, pool_metrics.verified_count
            ));
        }
        if pool_metrics.candidate_count != block.candidate_count {
            violations.push(format!(
                "block {} candidate_count {} does not match pool candidate_count {}",
                block.block_number, block.candidate_count, pool_metrics.candidate_count
            ));
        }
        if pool_metrics.opened_valid_count != block.opened_count {
            violations.push(format!(
                "block {} opened_count {} does not match pool opened_valid_count {}",
                block.block_number, block.opened_count, pool_metrics.opened_valid_count
            ));
        }
        if pool_metrics.confirmed_applied_count != block.confirmed_count {
            violations.push(format!(
                "block {} confirmed_count {} does not match pool confirmed_applied_count {}",
                block.block_number, block.confirmed_count, pool_metrics.confirmed_applied_count
            ));
        }
    }

    let mut workload_event_sequences = HashSet::new();
    let mut event_proof_preparations = 0usize;
    let mut event_verifier_admissions = 0usize;
    let mut event_chain_observations = 0usize;
    let mut event_replay_inputs = 0usize;
    for event in &records.workload_events {
        if event.scenario.trim().is_empty() {
            violations.push(format!(
                "workload event {} has an empty scenario",
                event.sequence
            ));
        }
        if event.workload.trim().is_empty() {
            violations.push(format!(
                "workload event {} has an empty workload",
                event.sequence
            ));
        }
        if event.label.trim().is_empty() {
            violations.push(format!(
                "workload event {} has an empty label",
                event.sequence
            ));
        }
        let event_kind = event.event_kind.as_str();
        let transition = event.consumed_transition.as_str();
        let known_event_kind = WORKLOAD_EVENT_KINDS.contains(&event_kind);
        let known_transition = WORKLOAD_TRANSITIONS.contains(&transition);
        if !known_event_kind {
            violations.push(format!(
                "workload event {} has unknown event_kind {}",
                event.sequence, event.event_kind
            ));
        }
        if !known_transition {
            violations.push(format!(
                "workload event {} has unknown transition {}",
                event.sequence, event.consumed_transition
            ));
        }
        if known_event_kind
            && known_transition
            && !workload_transition_matches_kind(event_kind, transition, event.consumed)
        {
            violations.push(format!(
                "workload event {} transition {} does not match event_kind {}",
                event.sequence, event.consumed_transition, event.event_kind
            ));
        }
        if !workload_event_sequences.insert(event.sequence) {
            violations.push(format!(
                "duplicate workload event sequence {}",
                event.sequence
            ));
        }
        if event.consumed && WORKLOAD_UNCONSUMED_TRANSITIONS.contains(&transition) {
            violations.push(format!(
                "workload event {} is marked consumed with unconsumed transition {}",
                event.sequence, event.consumed_transition
            ));
        }
        if !event.consumed && WORKLOAD_CONSUMED_TRANSITIONS.contains(&transition) {
            violations.push(format!(
                "workload event {} is marked unconsumed with transition {}",
                event.sequence, event.consumed_transition
            ));
        }
        if event.consumed_transition == "event-proof-preparation" {
            event_proof_preparations += 1;
            if event.tx_index.is_none() {
                violations.push(format!(
                    "workload proof-ready event {} is missing tx_index",
                    event.sequence
                ));
            }
        }
        if event.consumed_transition == "event-verifier-admission" {
            event_verifier_admissions += 1;
            if event.tx_index.is_none() {
                violations.push(format!(
                    "workload verify-ready event {} is missing tx_index",
                    event.sequence
                ));
            }
        }
        if event.consumed_transition == "event-chain-observation" {
            event_chain_observations += 1;
            if event.block_number.is_none() {
                violations.push(format!(
                    "workload chain-event-ready event {} is missing block_number",
                    event.sequence
                ));
            }
        }
        if event.consumed_transition == "event-replay-input" {
            event_replay_inputs += 1;
            if event.tx_index.is_none() {
                violations.push(format!(
                    "workload replay-input event {} is missing tx_index",
                    event.sequence
                ));
            }
            if event.user_index.is_none() {
                violations.push(format!(
                    "workload replay-input event {} is missing user_index",
                    event.sequence
                ));
            }
        }
        if let Some(user_index) = event.user_index
            && user_index >= run.users.len()
        {
            violations.push(format!(
                "workload event {} references user_index {} but manifest has {} users",
                event.sequence,
                user_index,
                run.users.len()
            ));
        }
    }
    if event_verifier_admissions > event_proof_preparations {
        violations.push(format!(
            "workload verifier admissions {} exceed proof preparations {}",
            event_verifier_admissions, event_proof_preparations
        ));
    }
    let prepared_ok_count = prepared_ok_count(records);
    let submitted_ok_count = submitted_ok_count(records);
    if event_proof_preparations > prepared_ok_count {
        violations.push(format!(
            "workload proof preparations {} exceed prepared tx records {}",
            event_proof_preparations, prepared_ok_count
        ));
    }
    if event_replay_inputs > prepared_ok_count {
        violations.push(format!(
            "workload replay inputs {} exceed prepared tx records {}",
            event_replay_inputs, prepared_ok_count
        ));
    }
    if event_verifier_admissions > submitted_ok_count {
        violations.push(format!(
            "workload verifier admissions {} exceed submitted tx records {}",
            event_verifier_admissions, submitted_ok_count
        ));
    }
    let chain_observation_limit = if run.scenario == "recorded-replay" {
        records.events.len()
    } else {
        records.blocks.len()
    };
    if event_chain_observations > chain_observation_limit {
        violations.push(format!(
            "workload chain observations {} exceed chain observation records {}",
            event_chain_observations, chain_observation_limit
        ));
    }

    let mut verifier_queue_sequences = HashSet::new();
    for queue in &records.verifier_queue {
        if !VERIFIER_QUEUE_EVIDENCE_KINDS.contains(&queue.evidence_kind.as_str()) {
            violations.push(format!(
                "verifier queue measurement {} has unknown evidence_kind {}",
                queue.sequence, queue.evidence_kind
            ));
        }
        if !pool_metrics_by_number.contains_key(&queue.block_number) {
            violations.push(format!(
                "verifier queue measurement {} references block {} with no pool_metrics record",
                queue.sequence, queue.block_number
            ));
        }
        if !verifier_queue_sequences.insert(queue.sequence) {
            violations.push(format!(
                "duplicate verifier queue measurement sequence {}",
                queue.sequence
            ));
        }
        if queue.workers == 0 {
            violations.push(format!(
                "verifier queue measurement {} has zero workers",
                queue.sequence
            ));
        }
        if queue.queued_at_arrival == 0 {
            violations.push(format!(
                "verifier queue measurement {} has zero arrival queue depth",
                queue.sequence
            ));
        }
        if queue.active_at_start == 0 || queue.active_at_start > queue.workers as u64 {
            violations.push(format!(
                "verifier queue measurement {} active_at_start {} is outside worker capacity {}",
                queue.sequence, queue.active_at_start, queue.workers
            ));
        }
    }
    validate_verifier_queue_consistency(run, records, &mut violations);

    violations
}

fn recorded_replay_envelope_violations(
    replay_input: &ReplayInputRecord,
    envelope: &TxEnvelope,
    chain_id: u64,
    protocol_version: u8,
) -> Vec<String> {
    let mut violations = Vec::new();
    if envelope.anchor() != replay_input.anchor {
        violations.push(format!(
            "replay input for {} nonce {} recorded envelope anchor does not match replay anchor",
            replay_input.user_label, replay_input.nonce
        ));
    }
    if envelope.chain_id() != chain_id {
        violations.push(format!(
            "replay input for {} nonce {} recorded envelope chain_id {} does not match manifest {}",
            replay_input.user_label,
            replay_input.nonce,
            envelope.chain_id(),
            chain_id
        ));
    }
    if envelope.protocol_version() != protocol_version {
        violations.push(format!(
            "replay input for {} nonce {} recorded envelope protocol_version {} does not match manifest {}",
            replay_input.user_label,
            replay_input.nonce,
            envelope.protocol_version(),
            protocol_version
        ));
    }
    let expected = &replay_input.expected_envelope;
    let ciphertext_hash = keccak256(envelope.ciphertext());
    if envelope.nullifier() != expected.nullifier
        || envelope.tx_commit() != expected.tx_commit
        || envelope.payload_commitment() != expected.payload_commitment
        || envelope.ciphertext_commitment() != expected.ciphertext_commitment
        || envelope.ciphertext().len() != expected.ciphertext_len
        || ciphertext_hash != expected.ciphertext_hash
    {
        violations.push(format!(
            "replay input for {} nonce {} recorded envelope does not match expected envelope fingerprint",
            replay_input.user_label, replay_input.nonce
        ));
    }
    violations
}

fn validate_manifest_users(
    run: &HarnessRunDescriptor,
    records: &LifecycleRecords,
    violations: &mut Vec<String>,
) {
    let has_user_scoped_evidence = !records.txs.is_empty()
        || !records.witnesses.is_empty()
        || !records.replay_inputs.is_empty()
        || !records.scheduler.is_empty()
        || !records.openings.is_empty()
        || records
            .errors
            .iter()
            .any(|record| record.user_label.is_some());
    if has_user_scoped_evidence && run.users.is_empty() {
        violations
            .push("user-scoped lifecycle evidence exists but manifest.run.users is empty".into());
    }

    let mut labels = HashSet::new();
    let mut addresses = HashSet::new();
    for user in &run.users {
        if user.privacy_class != "restricted-diagnostic" {
            violations.push(format!(
                "manifest user {} has privacy_class {}, expected restricted-diagnostic",
                user.label, user.privacy_class
            ));
        }
        if user.label.trim().is_empty() {
            violations.push("manifest user has empty label".into());
        } else if !labels.insert(user.label.as_str()) {
            violations.push(format!("duplicate manifest user label {}", user.label));
        }
        if !addresses.insert(user.address) {
            violations.push(format!(
                "duplicate manifest user address {} for {}",
                user.address, user.label
            ));
        }
        if user.tx_source.trim().is_empty() {
            violations.push(format!("manifest user {} has empty tx_source", user.label));
        }
        if user.nonce_plan.trim().is_empty() {
            violations.push(format!("manifest user {} has empty nonce_plan", user.label));
        }
    }
}

fn validate_verifier_queue_consistency(
    run: &HarnessRunDescriptor,
    records: &LifecycleRecords,
    violations: &mut Vec<String>,
) {
    let snapshots = records
        .pool_metrics
        .iter()
        .filter_map(|record| record.verifier_queue.as_ref())
        .collect::<Vec<_>>();
    let Some(final_snapshot) = snapshots.last() else {
        if !records.verifier_queue.is_empty() {
            violations.push(
                "verifier queue records exist without embedded verifier queue snapshot".into(),
            );
        }
        return;
    };
    let expected_evidence_kind = verifier_queue_evidence_kind_for_run(run);

    for snapshot in &snapshots {
        if !VERIFIER_QUEUE_EVIDENCE_KINDS.contains(&snapshot.evidence_kind.as_str()) {
            violations.push(format!(
                "verifier queue snapshot has unknown evidence_kind {}",
                snapshot.evidence_kind
            ));
        }
        if snapshot.evidence_kind != expected_evidence_kind {
            violations.push(format!(
                "verifier queue snapshot evidence_kind {} does not match run evidence kind {}",
                snapshot.evidence_kind, expected_evidence_kind
            ));
        }
        if snapshot.workers == 0 {
            violations.push("verifier queue snapshot has zero workers".into());
        }
        if snapshot.completed > snapshot.submitted {
            violations.push(format!(
                "verifier queue snapshot completed {} exceeds submitted {}",
                snapshot.completed, snapshot.submitted
            ));
        }
        if snapshot.active_current > snapshot.workers as u64 {
            violations.push(format!(
                "verifier queue snapshot active_current {} exceeds worker capacity {}",
                snapshot.active_current, snapshot.workers
            ));
        }
        if snapshot.max_active > snapshot.workers as u64 {
            violations.push(format!(
                "verifier queue snapshot max_active {} exceeds worker capacity {}",
                snapshot.max_active, snapshot.workers
            ));
        }
    }

    for window in snapshots.windows(2) {
        let previous = window[0];
        let next = window[1];
        if next.submitted < previous.submitted {
            violations.push(format!(
                "verifier queue submitted counter regressed from {} to {}",
                previous.submitted, next.submitted
            ));
        }
        if next.completed < previous.completed {
            violations.push(format!(
                "verifier queue completed counter regressed from {} to {}",
                previous.completed, next.completed
            ));
        }
        if next.max_queued < previous.max_queued {
            violations.push(format!(
                "verifier queue max_queued counter regressed from {} to {}",
                previous.max_queued, next.max_queued
            ));
        }
        if next.max_active < previous.max_active {
            violations.push(format!(
                "verifier queue max_active counter regressed from {} to {}",
                previous.max_active, next.max_active
            ));
        }
        if next.total_queue_wait_ns < previous.total_queue_wait_ns {
            violations.push(format!(
                "verifier queue total_queue_wait_ns regressed from {} to {}",
                previous.total_queue_wait_ns, next.total_queue_wait_ns
            ));
        }
        if next.total_service_ns < previous.total_service_ns {
            violations.push(format!(
                "verifier queue total_service_ns regressed from {} to {}",
                previous.total_service_ns, next.total_service_ns
            ));
        }
    }

    if final_snapshot.completed == 0 && records.verifier_queue.is_empty() {
        return;
    }

    let measurement_count = records.verifier_queue.len() as u64;
    if measurement_count != final_snapshot.completed {
        violations.push(format!(
            "verifier queue measurement count {} does not match final completed count {}",
            records.verifier_queue.len(),
            final_snapshot.completed
        ));
    }
    if final_snapshot.submitted != final_snapshot.completed {
        violations.push(format!(
            "verifier queue final submitted count {} does not match completed count {}",
            final_snapshot.submitted, final_snapshot.completed
        ));
    }
    if final_snapshot.queued_current != 0 {
        violations.push(format!(
            "verifier queue final queued_current {} is not drained",
            final_snapshot.queued_current
        ));
    }
    if final_snapshot.active_current != 0 {
        violations.push(format!(
            "verifier queue final active_current {} is not drained",
            final_snapshot.active_current
        ));
    }

    let mut total_queue_wait_ns = 0u64;
    let mut queue_wait_sum_overflowed = false;
    for record in &records.verifier_queue {
        match total_queue_wait_ns.checked_add(record.queue_wait_ns) {
            Some(next) => total_queue_wait_ns = next,
            None => queue_wait_sum_overflowed = true,
        }
    }
    if queue_wait_sum_overflowed {
        violations.push("verifier queue total_queue_wait_ns raw measurement sum overflowed".into());
    } else if total_queue_wait_ns != final_snapshot.total_queue_wait_ns {
        violations.push(format!(
            "verifier queue total_queue_wait_ns {} does not match raw measurement sum {}",
            final_snapshot.total_queue_wait_ns, total_queue_wait_ns
        ));
    }

    let mut total_service_ns = 0u64;
    let mut service_sum_overflowed = false;
    for record in &records.verifier_queue {
        match total_service_ns.checked_add(record.service_ns) {
            Some(next) => total_service_ns = next,
            None => service_sum_overflowed = true,
        }
    }
    if service_sum_overflowed {
        violations.push("verifier queue total_service_ns raw measurement sum overflowed".into());
    } else if total_service_ns != final_snapshot.total_service_ns {
        violations.push(format!(
            "verifier queue total_service_ns {} does not match raw measurement sum {}",
            final_snapshot.total_service_ns, total_service_ns
        ));
    }

    let max_queued = records
        .verifier_queue
        .iter()
        .map(|record| record.queued_at_arrival)
        .max()
        .unwrap_or_default();
    if max_queued != final_snapshot.max_queued {
        violations.push(format!(
            "verifier queue max_queued {} does not match raw measurement max {}",
            final_snapshot.max_queued, max_queued
        ));
    }

    let max_active = records
        .verifier_queue
        .iter()
        .map(|record| record.active_at_start)
        .max()
        .unwrap_or_default();
    if max_active != final_snapshot.max_active {
        violations.push(format!(
            "verifier queue max_active {} does not match raw measurement max {}",
            final_snapshot.max_active, max_active
        ));
    }

    for record in &records.verifier_queue {
        if record.evidence_kind != final_snapshot.evidence_kind {
            violations.push(format!(
                "verifier queue measurement {} evidence_kind {} does not match final snapshot evidence_kind {}",
                record.sequence, record.evidence_kind, final_snapshot.evidence_kind
            ));
        }
        if record.evidence_kind != expected_evidence_kind {
            violations.push(format!(
                "verifier queue measurement {} evidence_kind {} does not match run evidence kind {}",
                record.sequence, record.evidence_kind, expected_evidence_kind
            ));
        }
        if record.workers != final_snapshot.workers {
            violations.push(format!(
                "verifier queue measurement {} workers {} does not match final snapshot workers {}",
                record.sequence, record.workers, final_snapshot.workers
            ));
        }
    }
}

fn verifier_queue_evidence_kind_for_run(run: &HarnessRunDescriptor) -> &'static str {
    match run.calibration_model.as_deref() {
        Some("modeled-queue") => "modeled-queue",
        _ => "measured-wall-clock",
    }
}

fn validate_chain_event_record_consistency(event: &ChainEventRecord, violations: &mut Vec<String>) {
    validate_confirmed_artifact_summary(
        &format!("chain event {}", event.cursor),
        event.confirmed_nullifier_count,
        &event.confirmed_nullifiers,
        &event.confirmed_artifacts,
        violations,
    );
    match event.event_kind.as_str() {
        "new-block" => {
            if event.reorg_split_block.is_some()
                || !event.reorg_removed.is_empty()
                || !event.reorg_added.is_empty()
            {
                violations.push(format!(
                    "new-block event {} carries reorg payload fields",
                    event.cursor
                ));
            }
        }
        "reorg" => {
            if event.reorg_split_block.is_none() {
                violations.push(format!("reorg event {} missing split block", event.cursor));
            }
            for (index, block) in event.reorg_removed.iter().enumerate() {
                validate_recorded_block_event_consistency(
                    &format!("reorg event {} removed block {index}", event.cursor),
                    block,
                    violations,
                );
            }
            for (index, block) in event.reorg_added.iter().enumerate() {
                validate_recorded_block_event_consistency(
                    &format!("reorg event {} added block {index}", event.cursor),
                    block,
                    violations,
                );
            }
            let added_artifacts = event
                .reorg_added
                .iter()
                .flat_map(|block| block.confirmed_artifacts.iter().cloned())
                .collect::<Vec<_>>();
            if added_artifacts != event.confirmed_artifacts {
                violations.push(format!(
                    "reorg event {} top-level confirmed artifacts do not match added block artifacts",
                    event.cursor
                ));
            }
        }
        other => violations.push(format!(
            "chain event {} has unknown event_kind {}",
            event.cursor, other
        )),
    }
}

fn validate_recorded_block_event_consistency(
    context: &str,
    block: &RecordedBlockEventRecord,
    violations: &mut Vec<String>,
) {
    validate_confirmed_artifact_summary(
        context,
        block.confirmed_nullifier_count,
        &block.confirmed_nullifiers,
        &block.confirmed_artifacts,
        violations,
    );
}

fn validate_confirmed_artifact_summary(
    context: &str,
    confirmed_nullifier_count: usize,
    confirmed_nullifiers: &[NullifierIndex],
    confirmed_artifacts: &[ConfirmedNullifierArtifact],
    violations: &mut Vec<String>,
) {
    if confirmed_nullifier_count != confirmed_artifacts.len() {
        violations.push(format!(
            "{context} confirmed_nullifier_count {} does not match confirmed_artifacts length {}",
            confirmed_nullifier_count,
            confirmed_artifacts.len()
        ));
    }
    let artifact_nullifiers = confirmed_artifacts
        .iter()
        .map(|artifact| artifact.nullifier_index)
        .collect::<Vec<_>>();
    if confirmed_nullifiers != artifact_nullifiers {
        violations.push(format!(
            "{context} confirmed_nullifiers do not match confirmed_artifacts nullifiers"
        ));
    }
    for artifact in confirmed_artifacts {
        if let Err(error) = artifact.validate_shape() {
            violations.push(format!(
                "{context} confirmed_artifact {} has invalid shape: {error}",
                artifact.nullifier_index
            ));
        }
    }
}

fn chain_event_confirmed_artifacts_by_block(
    records: &LifecycleRecords,
    violations: &mut Vec<String>,
) -> HashMap<(u64, B256), Vec<ConfirmedNullifierArtifact>> {
    let mut artifacts_by_block = HashMap::new();
    for event in &records.events {
        match event.event_kind.as_str() {
            "new-block" => insert_recorded_event_artifacts(
                &mut artifacts_by_block,
                (event.block_number, event.block_hash),
                event.confirmed_artifacts.clone(),
                &format!("chain event {}", event.cursor),
                violations,
            ),
            "reorg" => {
                for (index, block) in event.reorg_removed.iter().enumerate() {
                    insert_recorded_event_artifacts(
                        &mut artifacts_by_block,
                        (block.block_number, block.block_hash),
                        block.confirmed_artifacts.clone(),
                        &format!("reorg event {} removed block {index}", event.cursor),
                        violations,
                    );
                }
                for (index, block) in event.reorg_added.iter().enumerate() {
                    insert_recorded_event_artifacts(
                        &mut artifacts_by_block,
                        (block.block_number, block.block_hash),
                        block.confirmed_artifacts.clone(),
                        &format!("reorg event {} added block {index}", event.cursor),
                        violations,
                    );
                }
            }
            _ => {}
        }
    }
    artifacts_by_block
}

fn validate_inclusion_confirmation_artifact(
    inclusion: &InclusionRecord,
    artifacts_by_block: &HashMap<(u64, B256), Vec<ConfirmedNullifierArtifact>>,
    violations: &mut Vec<String>,
) {
    let Some(artifacts) = artifacts_by_block.get(&(inclusion.block_number, inclusion.block_hash))
    else {
        violations.push(format!(
            "inclusion {} in block ({}, {}) has no matching recorded chain-event artifact block",
            inclusion.nullifier, inclusion.block_number, inclusion.block_hash
        ));
        return;
    };
    let Some(artifact) = artifacts
        .iter()
        .find(|artifact| artifact.artifact_hash() == inclusion.confirmation_artifact_hash)
    else {
        violations.push(format!(
            "inclusion {} in block ({}, {}) confirmation_artifact_hash {} is not present in recorded chain-event artifacts",
            inclusion.nullifier,
            inclusion.block_number,
            inclusion.block_hash,
            inclusion.confirmation_artifact_hash
        ));
        return;
    };
    if artifact.nullifier_index != inclusion.nullifier {
        violations.push(format!(
            "inclusion {} confirmation artifact nullifier {} does not match inclusion nullifier",
            inclusion.nullifier, artifact.nullifier_index
        ));
    }
    if artifact.source_kind != ConfirmedNullifierSourceKind::PlaintextDleq
        && artifact.tx_commit != Some(inclusion.tx_commit)
    {
        violations.push(format!(
            "inclusion {} confirmation artifact tx_commit {:?} does not match inclusion tx_commit {}",
            inclusion.nullifier, artifact.tx_commit, inclusion.tx_commit
        ));
    }
}

fn validate_recorded_replay_consistency(
    run: &HarnessRunDescriptor,
    records: &LifecycleRecords,
    artifacts_by_block: &HashMap<(u64, B256), Vec<ConfirmedNullifierArtifact>>,
    violations: &mut Vec<String>,
) {
    if run.chain_backend_kind != ChainBackendKind::Recorded {
        violations.push("recorded-replay scenario must use the recorded backend".into());
    }
    if run.event_source != "recorded-chain-events" {
        violations.push(format!(
            "recorded-replay event_source {} must be recorded-chain-events",
            run.event_source
        ));
    }
    if run.tx_source != "recorded-replay-inputs" {
        violations.push(format!(
            "recorded-replay tx_source {} must be recorded-replay-inputs",
            run.tx_source
        ));
    }
    if !run.backend_capabilities.chain_events {
        violations.push("recorded-replay backend must expose source chain events".into());
    }
    if !run.backend_capabilities.exact_block_witnesses {
        violations.push("recorded-replay backend must expose exact replay witnesses".into());
    }
    if records.events.is_empty() {
        violations.push("recorded-replay bundle has no recorded source chain events".into());
    }
    if records.replay_inputs.is_empty() {
        violations.push("recorded-replay bundle has no replay input records".into());
    }
    validate_recorded_replay_workload(records, violations);
    for replay_input in &records.replay_inputs {
        if !artifacts_by_block.contains_key(&(
            replay_input.anchor.block_number,
            replay_input.anchor.block_hash,
        )) {
            violations.push(format!(
                "recorded replay input for {} nonce {} anchor ({}, {}) has no matching recorded chain event",
                replay_input.user_label,
                replay_input.nonce,
                replay_input.anchor.block_number,
                replay_input.anchor.block_hash
            ));
        }
    }
}

fn validate_recorded_replay_workload(records: &LifecycleRecords, violations: &mut Vec<String>) {
    if records.workload_events.is_empty() {
        violations.push("recorded-replay bundle has no interleaved workload trace".into());
        return;
    }

    let mut coverage = BTreeMap::<usize, RecordedReplayWorkloadCoverage>::new();
    let mut chain_observations = 0usize;
    for event in &records.workload_events {
        match event.event_kind.as_str() {
            "replay-input" | "tx-arrival" | "proof-ready" | "verify-ready" => {
                let Some(tx_index) = event.tx_index else {
                    continue;
                };
                let entry = coverage.entry(tx_index).or_default();
                match event.event_kind.as_str() {
                    "replay-input" => entry.replay_input = event.consumed,
                    "tx-arrival" => entry.tx_arrival = event.consumed,
                    "proof-ready" => entry.proof_ready = event.consumed,
                    "verify-ready" => entry.verify_ready = event.consumed,
                    _ => {}
                }
            }
            "chain-event-ready" if event.consumed => chain_observations += 1,
            _ => {}
        }
    }

    for tx_index in 0..records.replay_inputs.len() {
        let Some(entry) = coverage.get(&tx_index) else {
            violations.push(format!(
                "recorded-replay workload trace has no stage events for replay input {tx_index}"
            ));
            continue;
        };
        let missing = entry.missing_stages();
        if !missing.is_empty() {
            violations.push(format!(
                "recorded-replay workload trace for replay input {tx_index} is missing consumed stages: {}",
                missing.join(",")
            ));
        }
    }
    for tx_index in coverage.keys() {
        if *tx_index >= records.replay_inputs.len() {
            violations.push(format!(
                "recorded-replay workload trace references tx_index {} but only {} replay inputs exist",
                tx_index,
                records.replay_inputs.len()
            ));
        }
    }
    if !records.events.is_empty() && chain_observations == 0 {
        violations.push(
            "recorded-replay workload trace has no consumed chain-event-ready observation".into(),
        );
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct RecordedReplayWorkloadCoverage {
    replay_input: bool,
    tx_arrival: bool,
    proof_ready: bool,
    verify_ready: bool,
}

impl RecordedReplayWorkloadCoverage {
    fn missing_stages(self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if !self.replay_input {
            missing.push("replay-input");
        }
        if !self.tx_arrival {
            missing.push("tx-arrival");
        }
        if !self.proof_ready {
            missing.push("proof-ready");
        }
        if !self.verify_ready {
            missing.push("verify-ready");
        }
        missing
    }
}

fn insert_recorded_event_artifacts(
    artifacts_by_block: &mut HashMap<(u64, B256), Vec<ConfirmedNullifierArtifact>>,
    block: (u64, B256),
    artifacts: Vec<ConfirmedNullifierArtifact>,
    context: &str,
    violations: &mut Vec<String>,
) {
    if let Some(existing) = artifacts_by_block.insert(block, artifacts.clone())
        && existing != artifacts
    {
        violations.push(format!(
            "{context} conflicts with another recorded chain event for block ({}, {})",
            block.0, block.1
        ));
    }
}

fn push_claim_mismatch(violations: &mut Vec<String>, field: &str, expected: &str, got: &str) {
    if expected != got {
        violations.push(format!(
            "claims.{field} {got:?} does not match manifest {expected:?}"
        ));
    }
}

fn push_option_mismatch(
    violations: &mut Vec<String>,
    field: &str,
    expected: Option<&str>,
    got: Option<&str>,
) {
    if expected != got {
        violations.push(format!(
            "claims.{field} {got:?} does not match manifest {expected:?}"
        ));
    }
}

fn consistency_gate_details(violations: &[String]) -> String {
    const MAX_DETAILS: usize = 6;
    let mut details = violations
        .iter()
        .take(MAX_DETAILS)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    if violations.len() > MAX_DETAILS {
        details.push_str(&format!(
            "; and {} more consistency violation(s)",
            violations.len() - MAX_DETAILS
        ));
    }
    details
}

fn tx_record_key(record: &TxLifecycleRecord) -> TxRecordKey {
    (
        record.nullifier,
        record.tx_commit,
        record.ciphertext_commitment,
    )
}

fn tx_lifecycle_status_allowed(stage: &str, status: &str) -> bool {
    match stage {
        "prepared" => PREPARED_TX_LIFECYCLE_STATUSES.contains(&status),
        "submitted" => SUBMITTED_TX_LIFECYCLE_STATUSES.contains(&status),
        _ => false,
    }
}

fn chain_backend_kind_label(kind: ChainBackendKind) -> &'static str {
    match kind {
        ChainBackendKind::LocalSynthetic => "local-synthetic",
        ChainBackendKind::Recorded => "recorded",
        ChainBackendKind::JsonRpc => "json-rpc",
        ChainBackendKind::Reth => "reth",
    }
}

fn validate_run_label_consistency(run: &HarnessRunDescriptor, violations: &mut Vec<String>) {
    validate_stream_config_consistency(run, violations);

    let expected_chain_backend = chain_backend_kind_label(run.chain_backend_kind);
    if !CHAIN_BACKEND_LABELS.contains(&run.chain_backend.as_str()) {
        violations.push(format!("unknown chain_backend {}", run.chain_backend));
    }
    if run.chain_backend != expected_chain_backend {
        violations.push(format!(
            "manifest.run.chain_backend {} does not match chain_backend_kind {}",
            run.chain_backend, expected_chain_backend
        ));
    }
    if !PROOF_BACKEND_LABELS.contains(&run.proof_backend.as_str()) {
        violations.push(format!("unknown proof_backend {}", run.proof_backend));
    }
    if !OPENING_SOURCE_LABELS.contains(&run.opening_source.as_str()) {
        violations.push(format!("unknown opening_source {}", run.opening_source));
    }
    if !CONFIRMATION_SOURCE_LABELS.contains(&run.confirmation_source.as_str()) {
        violations.push(format!(
            "unknown confirmation_source {}",
            run.confirmation_source
        ));
    }

    let calibrated = run.prover_mode == "calibrated" || run.verifier_mode == "calibrated";
    match run.calibration_model.as_deref() {
        Some(model) if !CALIBRATION_MODELS.contains(&model) => {
            violations.push(format!("unknown calibration_model {model}"));
        }
        Some(model) if !calibrated => {
            violations.push(format!(
                "calibration_model {model} is set but neither prover_mode nor verifier_mode is calibrated"
            ));
        }
        None if calibrated => {
            violations.push("calibrated modes require calibration_model".into());
        }
        _ => {}
    }
    if run.calibration_source.is_some() && !calibrated {
        violations.push(
            "calibration_source is set but neither prover_mode nor verifier_mode is calibrated"
                .into(),
        );
    }
    if calibrated && run.calibration_source.is_none() {
        violations.push("calibrated modes require calibration_source".into());
    }

    match run.calibration_model.as_deref() {
        Some("proof-corpus-replay") => {
            validate_proof_corpus_replay_labels(run, violations);
        }
        Some("logical-delay" | "modeled-queue") => {
            if run.proof_corpus_hash.is_some()
                || run.proof_corpus_manifest_hash.is_some()
                || run.proof_corpus_size.is_some()
                || run.proof_corpus_sampling.is_some()
                || run.proof_corpus_binding.is_some()
            {
                violations.push(
                    "logical-delay/modeled-queue calibration must not carry proof-corpus replay metadata".into(),
                );
            }
        }
        _ => {
            if run.proof_corpus_hash.is_some()
                || run.proof_corpus_manifest_hash.is_some()
                || run.proof_corpus_size.is_some()
                || run.proof_corpus_sampling.is_some()
                || run.proof_corpus_binding.is_some()
            {
                violations.push(
                    "proof-corpus metadata requires calibration_model proof-corpus-replay".into(),
                );
            }
        }
    }
}

fn validate_stream_config_consistency(run: &HarnessRunDescriptor, violations: &mut Vec<String>) {
    let Some(config) = run.stream_config.as_ref() else {
        return;
    };
    validate_known_label(
        "stream_config.inclusion_policy",
        &config.inclusion_policy,
        STREAM_INCLUSION_POLICIES,
        violations,
    );
    validate_known_label(
        "stream_config.clock",
        &config.clock,
        STREAM_CLOCK_MODES,
        violations,
    );
    validate_known_label(
        "stream_config.state_projection",
        &config.state_projection,
        STREAM_STATE_PROJECTIONS,
        violations,
    );
    validate_known_label(
        "stream_config.opening_policy",
        &config.opening_policy,
        STREAM_OPENING_POLICIES,
        violations,
    );
    validate_known_label(
        "stream_config.base_fee_policy",
        &config.base_fee_policy,
        STREAM_BASE_FEE_POLICIES,
        violations,
    );
    if let Some(model) = config.arrival_model.as_deref()
        && !ARRIVAL_MODELS.contains(&model)
    {
        violations.push(format!("unknown stream_config.arrival_model {model}"));
    }
    if let Some(mix) = config.workload_mix.as_deref()
        && !workload_mix_label_allowed(mix)
    {
        violations.push(format!("unknown stream_config.workload_mix {mix}"));
    }
    if config.blocks == 0 {
        violations.push("stream_config.blocks must be positive".into());
    }
    if config.max_in_flight_per_user == 0 {
        violations.push("stream_config.max_in_flight_per_user must be positive".into());
    }
    if config.block_time_ms == 0 {
        violations.push("stream_config.block_time_ms must be positive".into());
    }
    match config
        .block_time_ms
        .checked_add(999)
        .map(|millis| millis / 1_000)
    {
        Some(expected_secs) if config.block_time_secs != expected_secs => violations.push(format!(
            "stream_config.block_time_secs {} does not match ceil(block_time_ms/1000) {}",
            config.block_time_secs, expected_secs
        )),
        None => violations.push("stream_config.block_time_ms overflowed second conversion".into()),
        _ => {}
    }
    if let Some(workers) = config.verify_workers
        && workers == 0
    {
        violations.push("stream_config.verify_workers must be positive when set".into());
    }
    if let Some(max_pool_size) = config.max_pool_size
        && max_pool_size == 0
    {
        violations.push("stream_config.max_pool_size must be positive when set".into());
    }
    if let Some(rate) = config.arrival_rate_tps.as_deref() {
        match rate.parse::<f64>() {
            Ok(value) if value.is_finite() && value > 0.0 => {}
            _ => violations.push(format!(
                "stream_config.arrival_rate_tps {rate:?} must be positive and finite"
            )),
        }
        if config.arrival_model.is_none() {
            violations.push("stream_config.arrival_rate_tps requires arrival_model".into());
        }
    }
}

fn validate_known_label(field: &str, value: &str, allowed: &[&str], violations: &mut Vec<String>) {
    if !allowed.contains(&value) {
        violations.push(format!("unknown {field} {value}"));
    }
}

fn workload_mix_label_allowed(mix: &str) -> bool {
    WORKLOAD_MIX_LABELS.contains(&mix)
        || retention_reorg_workload_mix_allowed(mix)
        || adversarial_workload_mix_allowed(mix)
}

fn retention_reorg_workload_mix_allowed(mix: &str) -> bool {
    let Some(rest) = mix.strip_prefix("confirmed-nullifier-reorg-readmit:") else {
        return false;
    };
    let mut parts = rest.split(':');
    let batch = parts.next();
    let horizon = parts.next();
    let depth = parts.next();
    let confirmation = parts.next();
    let no_extra = parts.next().is_none();
    matches!(
        (batch, horizon, depth),
        (Some(batch), Some(horizon), Some(depth))
            if positive_usize_suffix(batch, "batch-")
                && positive_usize_suffix(horizon, "horizon-")
                && positive_usize_suffix(depth, "depth-")
                && no_extra
                && confirmation
                    .is_none_or(|part| matches!(part, "confirmation-plaintext-dleq"))
    )
}

fn adversarial_workload_mix_allowed(mix: &str) -> bool {
    let Some(rest) = mix
        .strip_prefix("invalid-opening+duplicate-nullifier:")
        .or_else(|| {
            mix.strip_prefix(
                "invalid-opening+duplicate-nullifier+malformed-ciphertext+invalid-proof+honest-underpriced+forged-underpriced+stale-anchor:",
            )
        })
    else {
        return false;
    };
    let mut parts = rest.split(':');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(rounds), Some(controls), None)
            if positive_usize_suffix(rounds, "rounds-")
                && positive_usize_suffix(controls, "controls-")
    )
}

fn positive_usize_suffix(value: &str, prefix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .and_then(|suffix| suffix.parse::<usize>().ok())
        .is_some_and(|parsed| parsed > 0)
}

fn validate_proof_corpus_replay_labels(run: &HarnessRunDescriptor, violations: &mut Vec<String>) {
    match run.proof_corpus_hash.as_deref() {
        Some(hash) if hash.parse::<B256>().is_err() => {
            violations.push(format!("proof_corpus_hash {hash} is not a valid B256"));
        }
        Some(_) => {}
        None => violations.push("proof-corpus-replay requires proof_corpus_hash".into()),
    }
    match run.proof_corpus_manifest_hash.as_deref() {
        Some(hash) if hash.parse::<B256>().is_err() => {
            violations.push(format!(
                "proof_corpus_manifest_hash {hash} is not a valid B256"
            ));
        }
        Some(_) => {}
        None => violations.push("proof-corpus-replay requires proof_corpus_manifest_hash".into()),
    }
    match run.proof_corpus_size {
        Some(size) if size > 0 => {}
        Some(_) => violations.push("proof-corpus-replay requires nonzero proof_corpus_size".into()),
        None => violations.push("proof-corpus-replay requires proof_corpus_size".into()),
    }
    match run.proof_corpus_sampling.as_deref() {
        Some(sampling) if parse_proof_corpus_sampling_seed(sampling).is_some() => {}
        Some(sampling) => violations.push(format!(
            "proof_corpus_sampling {sampling} is not deterministic-seeded-round-robin:<u64 seed>"
        )),
        None => violations.push("proof-corpus-replay requires proof_corpus_sampling".into()),
    }
    match run.proof_corpus_binding.as_deref() {
        Some(binding) if PROOF_CORPUS_BINDINGS.contains(&binding) => {}
        Some(binding) => violations.push(format!(
            "proof_corpus_binding {binding} is not manifest-bound"
        )),
        None => violations.push("proof-corpus-replay requires proof_corpus_binding".into()),
    }
}

fn validate_witness_report_semantics(
    run: &HarnessRunDescriptor,
    witness: &WitnessLifecycleRecord,
    violations: &mut Vec<String>,
) {
    let prover = &witness.prover_report;
    if prover.backend_kind != run.proof_backend_kind {
        violations.push(format!(
            "witness for {} prover backend {:?} does not match manifest {:?}",
            witness.nullifier, prover.backend_kind, run.proof_backend_kind
        ));
    }
    if prover.proof_mode != run.proof_mode {
        violations.push(format!(
            "witness for {} proof mode {:?} does not match manifest {:?}",
            witness.nullifier, prover.proof_mode, run.proof_mode
        ));
    }
    if prover.manifest_hash != run.proof_manifest_hash {
        violations.push(format!(
            "witness for {} prover manifest_hash {} does not match manifest {}",
            witness.nullifier, prover.manifest_hash, run.proof_manifest_hash
        ));
    }
    if prover.proof_size_bytes == 0 {
        violations.push(format!(
            "witness for {} has zero-byte prover proof",
            witness.nullifier
        ));
    }
    if !prover.privacy_profile.local_prover {
        violations.push(format!(
            "witness for {} prover report is not local-prover",
            witness.nullifier
        ));
    }
    if prover.privacy_profile.remote_witness_disclosure {
        violations.push(format!(
            "witness for {} prover report discloses remote witness material",
            witness.nullifier
        ));
    }
    if prover.privacy_profile.witness_disclosure.trim().is_empty() {
        violations.push(format!(
            "witness for {} prover report has empty witness disclosure",
            witness.nullifier
        ));
    }

    let report = &witness.witness_report;
    if report.disclosure.trim().is_empty() {
        violations.push(format!(
            "witness for {} has empty witness-provider disclosure",
            witness.nullifier
        ));
    }
    match &report.provider_kind {
        WitnessProviderKind::JsonRpc
            if !report.remote_endpoint_used
                || !report.address_disclosed
                || !report.nonce_disclosed =>
        {
            violations.push(format!(
                "JSON-RPC witness for {} must report remote endpoint and address/nonce disclosure",
                witness.nullifier
            ));
        }
        WitnessProviderKind::Mock
        | WitnessProviderKind::LocalSynthetic
        | WitnessProviderKind::Reth
            if report.remote_endpoint_used =>
        {
            violations.push(format!(
                "local witness provider {:?} for {} must not report remote endpoint usage",
                report.provider_kind, witness.nullifier
            ));
        }
        WitnessProviderKind::Custom(label) if label.trim().is_empty() => {
            violations.push(format!(
                "custom witness provider for {} has empty label",
                witness.nullifier
            ));
        }
        _ => {}
    }
}

fn opening_key(record: &OpeningLifecycleRecord) -> OpeningKey {
    (record.nullifier, record.tx_commit)
}

fn opening_diagnostic_key(record: &OpenedPayloadDiagnosticRecord) -> OpeningKey {
    (record.nullifier, record.tx_commit)
}

fn tx_record_key_from_candidate(record: &InclusionCandidateRecord) -> TxRecordKey {
    (
        record.nullifier,
        record.tx_commit,
        record.ciphertext_commitment,
    )
}

fn candidate_record_key_from_candidate(record: &InclusionCandidateRecord) -> CandidateRecordKey {
    (
        record.block_number,
        record.nullifier,
        record.tx_commit,
        record.ciphertext_commitment,
    )
}

fn candidate_record_key_from_inclusion(record: &InclusionRecord) -> CandidateRecordKey {
    (
        record.block_number,
        record.nullifier,
        record.tx_commit,
        record.ciphertext_commitment,
    )
}

fn replay_input_matches_prepared(
    replay_input: &ReplayInputRecord,
    record: &TxLifecycleRecord,
) -> bool {
    replay_input.user_label == record.user_label
        && replay_input.tx_source == record.tx_source
        && replay_input.sender == record.sender
        && replay_input.nonce == record.nonce
        && replay_input.anchor == record.anchor
        && replay_input.signed_tx_len == record.signed_tx_len
        && replay_input.expected_envelope.nullifier == record.nullifier
        && replay_input.expected_envelope.tx_commit == record.tx_commit
        && replay_input.expected_envelope.payload_commitment == record.payload_commitment
        && replay_input.expected_envelope.ciphertext_commitment == record.ciphertext_commitment
        && replay_input.expected_envelope.ciphertext_len == record.ciphertext_len
        && replay_input.expected_envelope.ciphertext_hash == record.ciphertext_hash
        && replay_input.expected_envelope.encryption_label == record.encryption_label
        && replay_input.expected_envelope.encryption_randomness == record.encryption_randomness
}

fn count_gate_ok(run: &HarnessRunDescriptor, counts: &CountReconciliation) -> bool {
    if run.scenario == "reth-live-prepare" {
        return counts.prepared > 0
            && counts.submitted == 0
            && counts.selected_candidates == 0
            && counts.inclusions == 0
            && counts.confirmed_artifacts == 0
            && counts.filtering_records == 0
            && counts.errors == 0;
    }
    let lifecycle_ok =
        counts.prepared == counts.submitted && counts.selected_candidates == counts.inclusions;
    if !lifecycle_ok {
        return false;
    }
    if run.scenario == "retention" {
        counts.confirmed_artifacts >= counts.inclusions
    } else {
        counts.confirmed_artifacts == counts.inclusions
    }
}

fn reproducibility_gate_ok(run: &HarnessRunDescriptor) -> bool {
    if run.chain_backend_kind != ChainBackendKind::LocalSynthetic {
        return true;
    }
    if run.stream_config.is_some() {
        return true;
    }
    run.scenario.ends_with("-calibration") || run.scenario == "envelope-size-analysis"
}

fn push_gate(
    gates: &mut Vec<ValidationGate>,
    gate: &str,
    passed: bool,
    details: impl Into<String>,
) {
    gates.push(ValidationGate {
        gate: gate.into(),
        status: if passed {
            ValidationStatus::Pass
        } else {
            ValidationStatus::Fail
        },
        details: details.into(),
    });
}

fn count_reconciliation(records: &LifecycleRecords) -> CountReconciliation {
    let candidate_records = if records.aggregates.candidate_records > 0 {
        records.aggregates.candidate_records
    } else {
        records.inclusion_candidates.len()
    };
    let selected_candidates = if records.aggregates.candidate_records > 0 {
        records.aggregates.selected_candidates
    } else {
        records
            .inclusion_candidates
            .iter()
            .filter(|record| record.candidate_status == "selected")
            .count()
    };
    CountReconciliation {
        prepared: prepared_ok_count(records),
        submitted: submitted_ok_count(records),
        candidate_records,
        selected_candidates,
        inclusions: records.inclusions.len(),
        confirmed_artifacts: records
            .filtering
            .iter()
            .map(|record| record.confirmed_artifacts.len())
            .sum(),
        filtering_records: records.filtering.len(),
        errors: records.errors.len(),
    }
}

fn validate_count_metric_consistency(
    summary: Option<&HarnessSummary>,
    records: &LifecycleRecords,
    metrics: &[MetricRecord],
    violations: &mut Vec<String>,
) {
    let expected = expected_count_metrics(summary, records);
    let mut observed = HashMap::<&str, &MetricRecord>::new();

    for metric in metrics {
        if metric.unit != "count" || !metric.dimensions.is_empty() {
            continue;
        }
        if !expected.contains_key(metric.name.as_str()) {
            continue;
        }
        if observed.contains_key(metric.name.as_str()) {
            violations.push(format!(
                "metric {} has duplicate aggregate count records",
                metric.name
            ));
            continue;
        }
        observed.insert(metric.name.as_str(), metric);
    }

    for (name, expected_value) in &expected {
        match observed.get(name) {
            Some(metric) if metric.value != *expected_value as f64 => {
                violations.push(format!(
                    "metric {name} value {} does not match evidence count {expected_value}",
                    metric.value
                ));
            }
            Some(_) => {}
            None if summary.is_some() => {
                violations.push(format!(
                    "metric {name} is missing expected evidence count {expected_value}"
                ));
            }
            None => {}
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct MetricConsistencyKey {
    name: String,
    unit: String,
    dimensions: Vec<(String, String)>,
}

impl MetricConsistencyKey {
    fn from_metric(metric: &MetricRecord) -> Self {
        Self {
            name: metric.name.clone(),
            unit: metric.unit.clone(),
            dimensions: metric
                .dimensions
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect(),
        }
    }

    fn label(&self) -> String {
        if self.dimensions.is_empty() {
            format!("metric {}", self.name)
        } else {
            format!("metric {} dimensions {:?}", self.name, self.dimensions)
        }
    }
}

fn validate_summary_metric_consistency(
    run: &HarnessRunDescriptor,
    summary: Option<&HarnessSummary>,
    records: &LifecycleRecords,
    metrics: &[MetricRecord],
    violations: &mut Vec<String>,
) {
    let Some(summary) = summary else {
        return;
    };
    let count_metrics = expected_count_metrics(Some(summary), records);
    let expected = build_metrics(run, summary, records);
    let mut expected_by_key = BTreeMap::<MetricConsistencyKey, &MetricRecord>::new();
    for metric in &expected {
        if !is_rebuildable_summary_metric(metric, &count_metrics) {
            continue;
        }
        let key = MetricConsistencyKey::from_metric(metric);
        if expected_by_key.insert(key.clone(), metric).is_some() {
            violations.push(format!(
                "{} has duplicate derived evidence records",
                key.label()
            ));
        }
    }

    let mut observed_by_key = BTreeMap::<MetricConsistencyKey, &MetricRecord>::new();
    for metric in metrics {
        let key = MetricConsistencyKey::from_metric(metric);
        if !expected_by_key.contains_key(&key) {
            continue;
        }
        if observed_by_key.insert(key.clone(), metric).is_some() {
            violations.push(format!("{} has duplicate aggregate records", key.label()));
        }
    }

    for (key, expected_metric) in expected_by_key {
        match observed_by_key.get(&key) {
            Some(metric) if metric.value != expected_metric.value => {
                violations.push(format!(
                    "{} value {} does not match derived evidence value {}",
                    key.label(),
                    metric.value,
                    expected_metric.value
                ));
            }
            Some(_) => {}
            None => {
                violations.push(format!(
                    "{} is missing derived evidence value {}",
                    key.label(),
                    expected_metric.value
                ));
            }
        }
    }
}

fn is_rebuildable_summary_metric(
    metric: &MetricRecord,
    count_metrics: &BTreeMap<&'static str, usize>,
) -> bool {
    if count_metrics.contains_key(metric.name.as_str())
        && metric.unit == "count"
        && metric.dimensions.is_empty()
    {
        return false;
    }
    !matches!(
        metric.name.as_str(),
        "process_rss_current_bytes" | "process_rss_high_water_bytes"
    )
}

fn expected_count_metrics(
    summary: Option<&HarnessSummary>,
    records: &LifecycleRecords,
) -> BTreeMap<&'static str, usize> {
    let counts = count_reconciliation(records);
    let mut expected = BTreeMap::new();
    if let Some(summary) = summary {
        expected.insert("runs", summary.runs);
        expected.insert("successful_runs", summary.successful_runs);
    }
    expected.insert("prepared", counts.prepared);
    expected.insert("submitted", counts.submitted);
    expected.insert("candidate_records", counts.candidate_records);
    expected.insert("selected_candidates", counts.selected_candidates);
    expected.insert("inclusions", counts.inclusions);
    expected.insert("confirmed_artifacts", counts.confirmed_artifacts);
    expected.insert("filtering_records", counts.filtering_records);
    expected.insert("errors", counts.errors);
    expected.insert("workload_events", records.workload_events.len());
    expected.insert(
        "workload_events_consumed",
        records
            .workload_events
            .iter()
            .filter(|event| event.consumed)
            .count(),
    );
    expected.insert(
        "workload_events_unconsumed",
        records
            .workload_events
            .iter()
            .filter(|event| !event.consumed)
            .count(),
    );

    if let Some(last) = records.pool_metrics.last() {
        expected.insert("verified_pool_size_final", last.verified_count);
        expected.insert("candidate_count_final_observed", last.candidate_count);
        expected.insert(
            "confirmed_applied_final_observed",
            last.confirmed_applied_count,
        );
        expected.insert("expired_final_observed", last.expired_count);
        expected.insert("replacement_final_observed", last.replacement_count);
    }

    let verifier_queue_snapshots = records
        .pool_metrics
        .iter()
        .filter_map(|record| record.verifier_queue.as_ref())
        .collect::<Vec<_>>();
    if let Some(last) = verifier_queue_snapshots.last() {
        expected.insert("verifier_queue_measurements", records.verifier_queue.len());
        expected.insert("verifier_submitted_final", last.submitted as usize);
        expected.insert("verifier_completed_final", last.completed as usize);
    }

    expected
}

fn prepared_ok_count(records: &LifecycleRecords) -> usize {
    if records.aggregates.tx_records > 0 {
        records.aggregates.prepared_ok
    } else {
        records
            .txs
            .iter()
            .filter(|record| record.stage == "prepared" && record.status == "ok")
            .count()
    }
}

fn submitted_ok_count(records: &LifecycleRecords) -> usize {
    if records.aggregates.tx_records > 0 {
        records.aggregates.submitted_ok
    } else {
        records
            .txs
            .iter()
            .filter(|record| record.stage == "submitted" && record.status == "ok")
            .count()
    }
}

fn prepared_signed_tx_byte_values(records: &LifecycleRecords) -> Vec<f64> {
    if records.aggregates.tx_records > 0 {
        records
            .aggregates
            .prepared_signed_tx_bytes
            .iter()
            .map(|value| *value as f64)
            .collect()
    } else {
        records
            .txs
            .iter()
            .filter(|record| record.stage == "prepared")
            .map(|record| record.signed_tx_len as f64)
            .collect()
    }
}

fn prepared_ciphertext_byte_values(records: &LifecycleRecords) -> Vec<f64> {
    if records.aggregates.tx_records > 0 {
        records
            .aggregates
            .prepared_ciphertext_bytes
            .iter()
            .map(|value| *value as f64)
            .collect()
    } else {
        records
            .txs
            .iter()
            .filter(|record| record.stage == "prepared")
            .map(|record| record.ciphertext_len as f64)
            .collect()
    }
}

fn proof_byte_values(records: &LifecycleRecords) -> Vec<f64> {
    if records.aggregates.witness_records > 0 {
        records
            .aggregates
            .proof_bytes
            .iter()
            .map(|value| *value as f64)
            .collect()
    } else {
        records
            .witnesses
            .iter()
            .map(|record| record.prover_report.proof_size_bytes as f64)
            .collect()
    }
}

fn latency_summary(prefix: &str, sorted_values: &[f64]) -> Vec<(String, f64)> {
    let count = sorted_values.len();
    let mean = sorted_values.iter().sum::<f64>() / count as f64;
    let variance = sorted_values
        .iter()
        .map(|value| {
            let delta = value - mean;
            delta * delta
        })
        .sum::<f64>()
        / count as f64;
    vec![
        (format!("{prefix}_count"), count as f64),
        (format!("{prefix}_min"), sorted_values[0]),
        (format!("{prefix}_p50"), percentile(sorted_values, 50.0)),
        (format!("{prefix}_p90"), percentile(sorted_values, 90.0)),
        (format!("{prefix}_p95"), percentile(sorted_values, 95.0)),
        (format!("{prefix}_p99"), percentile(sorted_values, 99.0)),
        (format!("{prefix}_max"), sorted_values[count - 1]),
        (format!("{prefix}_mean"), mean),
        (format!("{prefix}_stddev"), variance.sqrt()),
    ]
}

fn percentile(sorted_values: &[f64], pct: f64) -> f64 {
    if sorted_values.is_empty() {
        return 0.0;
    }
    let rank = ((pct / 100.0) * (sorted_values.len().saturating_sub(1)) as f64).round() as usize;
    sorted_values[rank.min(sorted_values.len() - 1)]
}

fn boundary_audit(records: &LifecycleRecords) -> Vec<String> {
    let mut violations = Vec::new();
    audit_builder_visible_records(
        "evidence/inclusion_candidates.jsonl",
        &records.inclusion_candidates,
        &mut violations,
    );
    audit_builder_visible_records(
        "evidence/inclusions.jsonl",
        &records.inclusions,
        &mut violations,
    );
    violations
}

fn audit_builder_visible_records<T: Serialize>(
    path: &str,
    records: &[T],
    violations: &mut Vec<String>,
) {
    for (index, record) in records.iter().enumerate() {
        let Ok(value) = serde_json::to_value(record) else {
            violations.push(format!(
                "{path}:{} cannot be serialized for audit",
                index + 1
            ));
            continue;
        };
        let Some(object) = value.as_object() else {
            violations.push(format!("{path}:{} is not a JSON object", index + 1));
            continue;
        };
        for field in FORBIDDEN_BUILDER_FIELDS {
            if object.contains_key(*field) {
                violations.push(format!(
                    "{path}:{} contains forbidden builder-visible field {field}",
                    index + 1
                ));
            }
        }
        if object.get("privacy_class").and_then(|value| value.as_str())
            != Some("builder-visible-simulation")
        {
            violations.push(format!(
                "{path}:{} has non-builder-visible privacy class",
                index + 1
            ));
        }
    }
}

fn exact_anchor_violations(run: &HarnessRunDescriptor, records: &LifecycleRecords) -> Vec<String> {
    let mut tx_anchor_by_nullifier = HashMap::new();
    for tx in &records.txs {
        if tx.stage == "prepared" {
            tx_anchor_by_nullifier.insert(tx.nullifier, tx.anchor.block_hash);
        }
    }

    let mut violations = Vec::new();
    for witness in &records.witnesses {
        match tx_anchor_by_nullifier.get(&witness.nullifier) {
            Some(anchor_hash) if *anchor_hash == witness.witness_report.exact_block_hash => {}
            Some(anchor_hash) => violations.push(format!(
                "witness for {} queried {}, expected {}",
                witness.nullifier, witness.witness_report.exact_block_hash, anchor_hash
            )),
            None => violations.push(format!(
                "witness for {} has no prepared tx record",
                witness.nullifier
            )),
        }
        if witness.witness_report.chain_id != run.chain_id {
            violations.push(format!(
                "witness for {} queried chain {}, expected {}",
                witness.nullifier, witness.witness_report.chain_id, run.chain_id
            ));
        }
    }
    violations
}

fn validate_reth_live_submit_source(
    run: &HarnessRunDescriptor,
    summary: Option<&HarnessSummary>,
    records: &LifecycleRecords,
    violations: &mut Vec<String>,
) {
    let Some(source) = records.live_submission_source.as_ref() else {
        violations.push(
            "reth-live-submit bundle must include evidence/live_submission_source.json".into(),
        );
        return;
    };
    if source.privacy_class != "aggregate" {
        violations.push(format!(
            "reth-live-submit source privacy_class {} must be aggregate",
            source.privacy_class
        ));
    }
    if source.source_kind != "operator-reth-live-submit" {
        violations.push(format!(
            "reth-live-submit source_kind {} must be operator-reth-live-submit",
            source.source_kind
        ));
    }
    if source.chain_id != run.chain_id {
        violations.push(format!(
            "reth-live-submit source chain_id {} does not match manifest chain_id {}",
            source.chain_id, run.chain_id
        ));
    }
    if source.event_source != run.event_source {
        violations.push(format!(
            "reth-live-submit source event_source {} does not match manifest event_source {}",
            source.event_source, run.event_source
        ));
    }
    if source.tx_source != run.tx_source {
        violations.push(format!(
            "reth-live-submit source tx_source {} does not match manifest tx_source {}",
            source.tx_source, run.tx_source
        ));
    }
    if source.sidecar_run_id.trim().is_empty() {
        violations.push("reth-live-submit source sidecar_run_id must be nonempty".into());
    }
    if source.source_commit.trim().is_empty() {
        violations.push("reth-live-submit source source_commit must be nonempty".into());
    }
    if source.reth_database_fingerprint.trim().is_empty() {
        violations
            .push("reth-live-submit source reth_database_fingerprint must be nonempty".into());
    }
    if source.witness_rpc_fingerprint.trim().is_empty() {
        violations.push("reth-live-submit source witness_rpc_fingerprint must be nonempty".into());
    }
    if source.submission_endpoint_fingerprint.trim().is_empty() {
        violations.push(
            "reth-live-submit source submission_endpoint_fingerprint must be nonempty".into(),
        );
    }
    if source.capture_start_block > source.capture_end_block {
        violations.push(format!(
            "reth-live-submit source capture_start_block {} exceeds capture_end_block {}",
            source.capture_start_block, source.capture_end_block
        ));
    }
    if source.source_command_hash == B256::ZERO
        || source.operator_transcript_hash == B256::ZERO
        || source.evidence_records_hash == B256::ZERO
        || source.capture_start_block_hash == B256::ZERO
        || source.capture_end_block_hash == B256::ZERO
    {
        violations.push(
            "reth-live-submit source command, operator transcript, evidence record, and capture block hashes must be nonzero".into(),
        );
    }
    validate_reth_live_submit_evidence_records_hash(source, run, summary, records, violations);
    validate_reth_live_submit_source_event_range(source, records, violations);
    if source.captured_at_unix_ms == 0 {
        violations.push("reth-live-submit source captured_at_unix_ms must be positive".into());
    }
    if source.reth_node_label.trim().is_empty() {
        violations.push("reth-live-submit source reth_node_label must be nonempty".into());
    }
    if source.witness_provider_label.trim().is_empty() {
        violations.push("reth-live-submit source witness_provider_label must be nonempty".into());
    }
    if source.submission_transport != "live-sidecar" {
        violations.push(format!(
            "reth-live-submit source submission_transport {} must be live-sidecar",
            source.submission_transport
        ));
    }
    if source.inclusion_observer != "reth-canonical-chain" {
        violations.push(format!(
            "reth-live-submit source inclusion_observer {} must be reth-canonical-chain",
            source.inclusion_observer
        ));
    }
    if source.confirmation_observer != "confirmed-nullifier-event" {
        violations.push(format!(
            "reth-live-submit source confirmation_observer {} must be confirmed-nullifier-event",
            source.confirmation_observer
        ));
    }
    if !source.exact_block_witnesses
        || source.exact_block_witnesses != run.backend_capabilities.exact_block_witnesses
    {
        violations.push(
            "reth-live-submit source must attest exact_block_witnesses matching manifest capabilities"
                .into(),
        );
    }
    if !source.live_submission_transport
        || source.live_submission_transport != run.backend_capabilities.live_submission_transport
    {
        violations.push(
            "reth-live-submit source must attest live_submission_transport matching manifest capabilities"
                .into(),
        );
    }
    if !source.confirmed_nullifier_events
        || source.confirmed_nullifier_events != run.backend_capabilities.confirmed_nullifier_events
    {
        violations.push(
            "reth-live-submit source must attest confirmed_nullifier_events matching manifest capabilities"
                .into(),
        );
    }
}

fn validate_reth_live_submit_evidence_records_hash(
    source: &RethLiveSubmitSourceRecord,
    run: &HarnessRunDescriptor,
    summary: Option<&HarnessSummary>,
    records: &LifecycleRecords,
    violations: &mut Vec<String>,
) {
    let Some(summary) = summary else {
        violations
            .push("reth-live-submit source evidence_records_hash requires summary steps".into());
        return;
    };
    let reports = summary
        .reports
        .iter()
        .filter(|report| report.scenario == run.scenario)
        .collect::<Vec<_>>();
    let [report] = reports.as_slice() else {
        violations.push(format!(
            "reth-live-submit source evidence_records_hash requires exactly one summary report for {}, found {}",
            run.scenario,
            reports.len()
        ));
        return;
    };
    let computed = reth_live_submit_evidence_records_hash(&run.users, &report.steps, records);
    if source.evidence_records_hash != computed {
        violations.push(format!(
            "reth-live-submit source evidence_records_hash {} does not match imported evidence hash {}",
            source.evidence_records_hash, computed
        ));
    }
}

fn validate_reth_live_submit_source_event_range(
    source: &RethLiveSubmitSourceRecord,
    records: &LifecycleRecords,
    violations: &mut Vec<String>,
) {
    let mut reth_events = records
        .events
        .iter()
        .filter(|event| event.event_kind == "new-block" && event.source == "reth")
        .collect::<Vec<_>>();
    reth_events.sort_by_key(|event| event.block_number);
    let Some(first) = reth_events.first() else {
        violations.push(
            "reth-live-submit source capture range requires at least one Reth new-block event"
                .into(),
        );
        return;
    };
    let last = reth_events.last().expect("first event exists");
    if source.capture_start_block != first.block_number
        || source.capture_start_block_hash != first.block_hash
    {
        violations.push(format!(
            "reth-live-submit source capture start ({}, {}) does not match first Reth event ({}, {})",
            source.capture_start_block,
            source.capture_start_block_hash,
            first.block_number,
            first.block_hash
        ));
    }
    if source.capture_end_block != last.block_number
        || source.capture_end_block_hash != last.block_hash
    {
        violations.push(format!(
            "reth-live-submit source capture end ({}, {}) does not match last Reth event ({}, {})",
            source.capture_end_block,
            source.capture_end_block_hash,
            last.block_number,
            last.block_hash
        ));
    }
    if last.confirmed_nullifier_count == 0 || last.confirmed_artifacts.is_empty() {
        violations.push(
            "reth-live-submit source capture end block must be a confirmed-nullifier Reth event with confirmed_artifacts"
                .into(),
        );
    }
    for pair in reth_events.windows(2) {
        let current = pair[0];
        let next = pair[1];
        if current.block_number.checked_add(1) != Some(next.block_number) {
            violations.push(format!(
                "reth-live-submit source capture range is not contiguous: block {} is followed by block {}",
                current.block_number, next.block_number
            ));
        }
    }
}

fn validate_reth_live_submit_step_timestamps(
    observed_steps: &HashMap<&str, &StepMeasurement>,
    violations: &mut Vec<String>,
) {
    let mut previous_start = None;
    for required_step in RETH_LIVE_SUBMIT_STEP_IDS {
        let Some(step) = observed_steps.get(required_step) else {
            continue;
        };
        let Some(started_at_unix_ms) = step.started_at_unix_ms else {
            violations.push(format!(
                "reth-live-submit latency step {required_step} must include started_at_unix_ms"
            ));
            continue;
        };
        let Some(ended_at_unix_ms) = step.ended_at_unix_ms else {
            violations.push(format!(
                "reth-live-submit latency step {required_step} must include ended_at_unix_ms"
            ));
            continue;
        };
        if started_at_unix_ms == 0 || ended_at_unix_ms == 0 {
            violations.push(format!(
                "reth-live-submit latency step {required_step} timestamps must be positive"
            ));
        }
        if ended_at_unix_ms < started_at_unix_ms {
            violations.push(format!(
                "reth-live-submit latency step {required_step} ended before it started"
            ));
        }
        if let Some(previous_start) = previous_start
            && started_at_unix_ms < previous_start
        {
            violations.push(format!(
                "reth-live-submit latency step {required_step} starts before the previous required step"
            ));
        }
        previous_start = Some(started_at_unix_ms);
    }
}

fn deterministic_replay_hash(records: &LifecycleRecords) -> B256 {
    let value = serde_json::json!({
        "events": records.events,
        "workload_events": records.workload_events,
        "blocks": records.blocks,
        "inclusion_candidates": records.inclusion_candidates,
        "inclusions": records.inclusions,
        "filtering": records.filtering,
        "pool_metrics": records.pool_metrics,
        "verifier_queue": records.verifier_queue,
        "live_submission_source": records.live_submission_source,
    });
    let bytes = serde_json::to_vec(&value).unwrap_or_default();
    keccak256(bytes)
}

/// Hash the imported Reth live-submit evidence rows that the source attests.
pub fn reth_live_submit_evidence_records_hash(
    users: &[HarnessUserManifest],
    steps: &[StepMeasurement],
    records: &LifecycleRecords,
) -> B256 {
    let mut bytes = Vec::new();
    append_hash_part(&mut bytes, "domain", "reth-live-submit-evidence-records-v1");
    append_hash_part(&mut bytes, "users", users);
    append_hash_part(&mut bytes, "steps", steps);
    append_hash_part(&mut bytes, "events", &records.events);
    append_hash_part(&mut bytes, "workload_events", &records.workload_events);
    append_hash_part(&mut bytes, "txs", &records.txs);
    append_hash_part(&mut bytes, "witnesses", &records.witnesses);
    append_hash_part(&mut bytes, "replay_inputs", &records.replay_inputs);
    append_hash_part(&mut bytes, "openings", &records.openings);
    append_hash_part(
        &mut bytes,
        "opened_payload_diagnostics",
        &records.opened_payload_diagnostics,
    );
    append_hash_part(&mut bytes, "errors", &records.errors);
    append_hash_part(&mut bytes, "filtering", &records.filtering);
    append_hash_part(&mut bytes, "blocks", &records.blocks);
    append_hash_part(&mut bytes, "scheduler", &records.scheduler);
    append_hash_part(
        &mut bytes,
        "inclusion_candidates",
        &records.inclusion_candidates,
    );
    append_hash_part(&mut bytes, "inclusions", &records.inclusions);
    append_hash_part(&mut bytes, "projection_links", &records.projection_links);
    append_hash_part(&mut bytes, "account_state", &records.account_state);
    append_hash_part(&mut bytes, "pool_metrics", &records.pool_metrics);
    append_hash_part(&mut bytes, "verifier_queue", &records.verifier_queue);
    keccak256(bytes)
}

fn append_hash_part<T: Serialize + ?Sized>(bytes: &mut Vec<u8>, label: &str, value: &T) {
    let payload = serde_json::to_vec(value).expect("harness evidence hash input must serialize");
    bytes.extend_from_slice(&(label.len() as u64).to_le_bytes());
    bytes.extend_from_slice(label.as_bytes());
    bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
    bytes.extend_from_slice(&payload);
}

#[derive(Debug, Clone, Copy)]
struct ArtifactContract {
    path: &'static str,
    schema: &'static str,
    privacy_class: &'static str,
    full_only: bool,
    applicability: ArtifactApplicability,
    format: ArtifactFormat,
}

#[derive(Debug, Clone, Copy)]
enum ArtifactApplicability {
    All,
    Scenario(&'static str),
    Scenarios(&'static [&'static str]),
}

#[derive(Debug, Clone, Copy)]
enum ArtifactFormat {
    Json {
        required: &'static [&'static str],
    },
    Jsonl {
        required: &'static [&'static str],
        expected_privacy_class: Option<&'static str>,
    },
    Csv {
        header: &'static str,
    },
}

const MANIFEST_REQUIRED: &[&str] = &[
    "schema_version",
    "generated_at_unix_ms",
    "code_revision",
    "dirty_worktree",
    "command_line",
    "package",
    "target",
    "host",
    "run",
    "claims",
];
const SUMMARY_REQUIRED: &[&str] = &["runs", "successful_runs", "reports"];
const CLAIMS_REQUIRED: &[&str] = &[
    "scenario",
    "profile",
    "artifact_mode",
    "backend",
    "event_source",
    "prover_mode",
    "verifier_mode",
    "proof_backend",
    "client_path_coverage",
    "builder_surface",
    "chain_evidence_label",
    "zk_evidence_label",
    "unsupported_claims",
    "limitations",
];
const VALIDATION_REQUIRED: &[&str] = &[
    "schema_version",
    "status",
    "paper_usable",
    "gates",
    "files",
    "deterministic_replay_hash",
    "count_reconciliation",
    "dirty_worktree",
    "command_line",
];
const METRIC_REQUIRED: &[&str] = &[
    "privacy_class",
    "run_id",
    "name",
    "unit",
    "value",
    "dimensions",
];
const STEP_REQUIRED: &[&str] = &["step_id", "label", "elapsed_ns", "status"];
const USER_REQUIRED: &[&str] = &[
    "privacy_class",
    "label",
    "address",
    "tx_source",
    "nonce_plan",
];
const EVENT_REQUIRED: &[&str] = &[
    "event_kind",
    "source",
    "cursor",
    "observed_at_unix_ms",
    "block_number",
    "block_hash",
    "parent_hash",
    "state_root",
    "timestamp",
    "base_fee_per_gas",
    "confirmed_nullifier_count",
    "confirmed_nullifiers",
    "confirmed_artifacts",
    "reorg_split_block",
    "reorg_removed",
    "reorg_added",
];
const WORKLOAD_EVENT_REQUIRED: &[&str] = &[
    "privacy_class",
    "scenario",
    "workload",
    "event_kind",
    "sequence",
    "at_ms",
    "slot",
    "label",
    "user_index",
    "tx_index",
    "block_number",
    "consumed",
    "consumed_transition",
];
const BLOCK_REQUIRED: &[&str] = &[
    "privacy_class",
    "block_number",
    "block_hash",
    "parent_hash",
    "state_root",
    "scheduled_count",
    "prepared_count",
    "submitted_count",
    "candidate_count",
    "included_count",
    "confirmed_count",
    "pool_size_after",
];
const POOL_METRICS_REQUIRED: &[&str] = &[
    "privacy_class",
    "block_number",
    "verified_count",
    "candidate_count",
    "opened_valid_count",
    "confirmed_applied_count",
    "rejected_count",
    "expired_count",
    "replacement_count",
];
const VERIFIER_QUEUE_REQUIRED: &[&str] = &[
    "privacy_class",
    "evidence_kind",
    "block_number",
    "sequence",
    "workers",
    "queued_at_arrival",
    "active_at_start",
    "queue_wait_ns",
    "service_ns",
];
const CANDIDATE_REQUIRED: &[&str] = &[
    "privacy_class",
    "block_number",
    "nullifier",
    "tx_commit",
    "ciphertext_commitment",
    "payload_commitment",
    "anchor_block_number",
    "anchor_block_hash",
    "gas_limit",
    "max_fee_per_gas",
    "max_priority_fee_per_gas",
    "candidate_sequence",
    "candidate_status",
    "filter_reason",
];
const FILTERING_REQUIRED: &[&str] = &[
    "privacy_class",
    "source",
    "confirmation_block_number",
    "confirmation_block_hash",
    "confirmed_artifacts",
    "candidate_count_before",
    "candidate_count_after",
    "pool_size_before",
    "pool_size_after",
];
const ERROR_REQUIRED: &[&str] = &[
    "privacy_class",
    "block_number",
    "slot",
    "phase",
    "status",
    "reason",
];
const SCHEDULER_REQUIRED: &[&str] = &[
    "privacy_class",
    "block_number",
    "slot",
    "user_label",
    "address",
    "decision",
    "reason",
    "anchor_block_number",
    "anchor_block_hash",
    "anchor_nonce",
    "pending_count",
];
const TX_REQUIRED: &[&str] = &[
    "privacy_class",
    "stage",
    "status",
    "user_label",
    "tx_source",
    "sender",
    "nonce",
    "signed_tx_len",
    "nullifier",
    "tx_commit",
    "anchor",
    "payload_commitment",
    "ciphertext_commitment",
    "ciphertext_hash",
    "ciphertext_len",
    "encryption_label",
    "encryption_randomness",
];
const WITNESS_REQUIRED: &[&str] = &[
    "privacy_class",
    "user_label",
    "nullifier",
    "witness_report",
    "prover_report",
];
const REPLAY_INPUT_REQUIRED: &[&str] = &[
    "privacy_class",
    "user_label",
    "tx_source",
    "sender",
    "nonce",
    "anchor",
    "signed_tx",
    "signed_tx_len",
    "signed_tx_hash",
    "account_proof",
    "witness_report",
    "expected_envelope",
];
const RETH_LIVE_SUBMIT_SOURCE_REQUIRED: &[&str] = &[
    "privacy_class",
    "source_kind",
    "chain_id",
    "event_source",
    "tx_source",
    "sidecar_run_id",
    "source_commit",
    "source_command_hash",
    "operator_transcript_hash",
    "evidence_records_hash",
    "reth_database_fingerprint",
    "witness_rpc_fingerprint",
    "submission_endpoint_fingerprint",
    "capture_start_block",
    "capture_start_block_hash",
    "capture_end_block",
    "capture_end_block_hash",
    "captured_at_unix_ms",
    "capture_duration_ms",
    "reth_node_label",
    "witness_provider_label",
    "submission_transport",
    "inclusion_observer",
    "confirmation_observer",
    "exact_block_witnesses",
    "live_submission_transport",
    "confirmed_nullifier_events",
];
const INCLUSION_REQUIRED: &[&str] = &[
    "privacy_class",
    "block_number",
    "block_hash",
    "nullifier",
    "tx_commit",
    "ciphertext_commitment",
    "inclusion_policy",
    "confirmation_artifact_hash",
];
const PROJECTION_LINK_REQUIRED: &[&str] = &[
    "privacy_class",
    "block_number",
    "nullifier",
    "tx_commit",
    "ciphertext_commitment",
    "projection_record_id",
    "projection_status",
];
const ACCOUNT_STATE_REQUIRED: &[&str] = &[
    "privacy_class",
    "block_number",
    "address",
    "previous_nonce",
    "next_nonce",
    "previous_balance",
    "next_balance",
    "projection_mode",
    "reason",
];
const OPENING_REQUIRED: &[&str] = &[
    "privacy_class",
    "user_label",
    "nullifier",
    "tx_commit",
    "scheme_id",
    "transcript_hash",
    "result",
];
const OPENED_PAYLOAD_REQUIRED: &[&str] = &[
    "privacy_class",
    "phase",
    "nullifier",
    "tx_commit",
    "payload_len",
    "payload_hash",
    "anchor",
    "admitted_block_number",
    "opened_block_number",
];
const CALIBRATION_REQUIRED: &[&str] = &[
    "kind",
    "mode",
    "backend",
    "samples",
    "concurrency",
    "latency_ns",
    "size_bytes",
    "artifact_hash",
    "limitation",
];
const PROOF_CORPUS_REQUIRED: &[&str] = &[
    "schema_version",
    "sample_index",
    "manifest_hash",
    "public_input_hash",
    "proof",
    "public_inputs",
    "proof_size_bytes",
];
const CALIBRATION_SAMPLE_REQUIRED: &[&str] = &[
    "schema_version",
    "kind",
    "backend",
    "sample_index",
    "proof_corpus_sample_index",
    "latency_ns",
    "size_bytes",
    "manifest_hash",
    "public_input_hash",
    "proof_size_bytes",
];
const CALIBRATION_PROOF_CORPUS_SCENARIOS: &[&str] = &["prover-calibration", "verifier-calibration"];
const PLOT_COUNTS_HEADER: &str = "name,value";
const PLOT_POOL_TIMESERIES_HEADER: &str = "block_number,verified_count,candidate_count,submitted_count,included_count,confirmed_count,rejected_count,expired_count,replacement_count";
const PLOT_THROUGHPUT_HEADER: &str = "block_number,submitted_count,included_count,confirmed_count,block_time_ms,submitted_tps,included_tps";
const PLOT_QUEUE_TIMESERIES_HEADER: &str = "block_number,scheduled_count,prepared_count,submitted_count,included_count,verified_pool_size,candidate_count,verify_workers,verifier_queue_evidence_kind,configured_verifier_queue_depth_estimate,configured_worker_saturation_estimate,verifier_queue_submitted,verifier_queue_completed,verifier_queue_queued_current,verifier_queue_active_current,verifier_queue_depth_max,verifier_active_workers_max,verifier_worker_saturation_max,verifier_queue_wait_ns_total,verifier_service_ns_total";
const PLOT_THROUGHPUT_WINDOWS_HEADER: &str = "window_label,start_block,end_block,block_count,duration_ms,submitted_count,included_count,confirmed_count,submitted_tps,included_tps,confirmed_tps";
const PLOT_LATENCY_SUMMARY_HEADER: &str = "name,unit,count,min,p50,p90,p95,p99,max,mean,stddev";
const PLOT_STAGE_LATENCY_HISTOGRAM_HEADER: &str = "stage,bucket_lower_ns,bucket_upper_ns,count";
const PLOT_RESOURCE_SUMMARY_HEADER: &str = "name,unit,value";
const PLOT_REJECTION_REASONS_HEADER: &str = "phase,status,reason_class,count";

const ARTIFACT_CONTRACTS: &[ArtifactContract] = &[
    ArtifactContract::json(
        "manifest.json",
        "manifest.schema.json",
        "aggregate",
        false,
        MANIFEST_REQUIRED,
    ),
    ArtifactContract::json(
        "summary.json",
        "summary.schema.json",
        "aggregate",
        false,
        SUMMARY_REQUIRED,
    ),
    ArtifactContract::json(
        "claims.json",
        "claims.schema.json",
        "aggregate",
        false,
        CLAIMS_REQUIRED,
    ),
    ArtifactContract::json(
        "validation.json",
        "validation.schema.json",
        "aggregate",
        false,
        VALIDATION_REQUIRED,
    ),
    ArtifactContract::json_for_scenario(
        "calibration/proof-calibration.json",
        "proof-calibration.schema.json",
        "aggregate",
        false,
        "prover-calibration",
        CALIBRATION_REQUIRED,
    ),
    ArtifactContract::json_for_scenario(
        "calibration/verifier-calibration.json",
        "verifier-calibration.schema.json",
        "aggregate",
        false,
        "verifier-calibration",
        CALIBRATION_REQUIRED,
    ),
    ArtifactContract::jsonl_for_scenarios(
        "calibration/proof-corpus.jsonl",
        "proof-corpus.schema.json",
        "aggregate",
        false,
        CALIBRATION_PROOF_CORPUS_SCENARIOS,
        PROOF_CORPUS_REQUIRED,
        None,
    ),
    ArtifactContract::jsonl_for_scenarios(
        "calibration/samples.jsonl",
        "calibration-samples.schema.json",
        "aggregate",
        false,
        CALIBRATION_PROOF_CORPUS_SCENARIOS,
        CALIBRATION_SAMPLE_REQUIRED,
        None,
    ),
    ArtifactContract::jsonl(
        "steps.jsonl",
        "steps.schema.json",
        "aggregate",
        false,
        STEP_REQUIRED,
        None,
    ),
    ArtifactContract::jsonl(
        "metrics/metrics.jsonl",
        "metrics.schema.json",
        "aggregate",
        false,
        METRIC_REQUIRED,
        Some("aggregate"),
    ),
    ArtifactContract::csv(
        "metrics/metrics.csv",
        "metrics-csv.schema.json",
        "aggregate",
        false,
        "run_id,name,unit,value,dimensions",
    ),
    ArtifactContract::csv(
        "plots/counts.csv",
        "plot-counts.schema.json",
        "aggregate",
        false,
        PLOT_COUNTS_HEADER,
    ),
    ArtifactContract::csv(
        "plots/pool-timeseries.csv",
        "plot-pool-timeseries.schema.json",
        "aggregate",
        false,
        PLOT_POOL_TIMESERIES_HEADER,
    ),
    ArtifactContract::csv(
        "plots/throughput.csv",
        "plot-throughput.schema.json",
        "aggregate",
        false,
        PLOT_THROUGHPUT_HEADER,
    ),
    ArtifactContract::csv(
        "plots/queue-timeseries.csv",
        "plot-queue-timeseries.schema.json",
        "aggregate",
        false,
        PLOT_QUEUE_TIMESERIES_HEADER,
    ),
    ArtifactContract::csv(
        "plots/throughput-windows.csv",
        "plot-throughput-windows.schema.json",
        "aggregate",
        false,
        PLOT_THROUGHPUT_WINDOWS_HEADER,
    ),
    ArtifactContract::csv(
        "plots/latency-summary.csv",
        "plot-latency-summary.schema.json",
        "aggregate",
        false,
        PLOT_LATENCY_SUMMARY_HEADER,
    ),
    ArtifactContract::csv(
        "plots/stage-latency-histogram.csv",
        "plot-stage-latency-histogram.schema.json",
        "aggregate",
        false,
        PLOT_STAGE_LATENCY_HISTOGRAM_HEADER,
    ),
    ArtifactContract::csv(
        "plots/resource-summary.csv",
        "plot-resource-summary.schema.json",
        "aggregate",
        false,
        PLOT_RESOURCE_SUMMARY_HEADER,
    ),
    ArtifactContract::csv(
        "plots/rejection-reasons.csv",
        "plot-rejection-reasons.schema.json",
        "aggregate",
        false,
        PLOT_REJECTION_REASONS_HEADER,
    ),
    ArtifactContract::jsonl(
        "evidence/users.jsonl",
        "users.schema.json",
        "user-private",
        false,
        USER_REQUIRED,
        Some("restricted-diagnostic"),
    ),
    ArtifactContract::json_for_scenario(
        "evidence/live_submission_source.json",
        "live-submission-source.schema.json",
        "aggregate",
        false,
        "reth-live-submit",
        RETH_LIVE_SUBMIT_SOURCE_REQUIRED,
    ),
    ArtifactContract::jsonl(
        "evidence/events.jsonl",
        "events.schema.json",
        "validator-visible",
        false,
        EVENT_REQUIRED,
        None,
    ),
    ArtifactContract::jsonl(
        "evidence/workload_events.jsonl",
        "workload-events.schema.json",
        "aggregate",
        false,
        WORKLOAD_EVENT_REQUIRED,
        Some("stream-metrics"),
    ),
    ArtifactContract::jsonl(
        "evidence/blocks.jsonl",
        "blocks.schema.json",
        "aggregate",
        false,
        BLOCK_REQUIRED,
        Some("stream-metrics"),
    ),
    ArtifactContract::jsonl(
        "evidence/pool_metrics.jsonl",
        "pool-metrics.schema.json",
        "aggregate",
        false,
        POOL_METRICS_REQUIRED,
        Some("stream-metrics"),
    ),
    ArtifactContract::jsonl(
        "evidence/verifier_queue.jsonl",
        "verifier-queue.schema.json",
        "aggregate",
        false,
        VERIFIER_QUEUE_REQUIRED,
        Some("stream-metrics"),
    ),
    ArtifactContract::jsonl(
        "evidence/inclusion_candidates.jsonl",
        "inclusion-candidates.schema.json",
        "builder-visible",
        false,
        CANDIDATE_REQUIRED,
        Some("builder-visible-simulation"),
    ),
    ArtifactContract::jsonl(
        "evidence/filtering.jsonl",
        "filtering.schema.json",
        "aggregate",
        false,
        FILTERING_REQUIRED,
        Some("stream-metrics"),
    ),
    ArtifactContract::jsonl(
        "evidence/errors.jsonl",
        "errors.schema.json",
        "user-private",
        false,
        ERROR_REQUIRED,
        Some("restricted-diagnostic"),
    ),
    ArtifactContract::jsonl(
        "evidence/scheduler.jsonl",
        "scheduler.schema.json",
        "user-private",
        true,
        SCHEDULER_REQUIRED,
        Some("restricted-diagnostic"),
    ),
    ArtifactContract::jsonl(
        "evidence/txs.jsonl",
        "txs.schema.json",
        "user-private",
        true,
        TX_REQUIRED,
        Some("restricted-diagnostic"),
    ),
    ArtifactContract::jsonl(
        "evidence/witnesses.jsonl",
        "witnesses.schema.json",
        "user-private",
        true,
        WITNESS_REQUIRED,
        Some("restricted-diagnostic"),
    ),
    ArtifactContract::jsonl(
        "evidence/replay_inputs.jsonl",
        "replay-inputs.schema.json",
        "user-private",
        true,
        REPLAY_INPUT_REQUIRED,
        Some("restricted-diagnostic"),
    ),
    ArtifactContract::jsonl(
        "evidence/inclusions.jsonl",
        "inclusions.schema.json",
        "builder-visible",
        true,
        INCLUSION_REQUIRED,
        Some("builder-visible-simulation"),
    ),
    ArtifactContract::jsonl(
        "evidence/projection_links.jsonl",
        "projection-links.schema.json",
        "restricted-simulator",
        true,
        PROJECTION_LINK_REQUIRED,
        Some("restricted-diagnostic"),
    ),
    ArtifactContract::jsonl(
        "evidence/account_state.jsonl",
        "account-state.schema.json",
        "restricted-simulator",
        true,
        ACCOUNT_STATE_REQUIRED,
        Some("restricted-diagnostic"),
    ),
    ArtifactContract::jsonl(
        "evidence/openings.jsonl",
        "openings.schema.json",
        "user-private",
        true,
        OPENING_REQUIRED,
        Some("restricted-diagnostic"),
    ),
    ArtifactContract::jsonl(
        "evidence/opened_payload_diagnostics.jsonl",
        "opened-payload-diagnostics.schema.json",
        "user-private",
        true,
        OPENED_PAYLOAD_REQUIRED,
        Some("restricted-diagnostic"),
    ),
];

impl ArtifactContract {
    const fn json(
        path: &'static str,
        schema: &'static str,
        privacy_class: &'static str,
        full_only: bool,
        required: &'static [&'static str],
    ) -> Self {
        Self {
            path,
            schema,
            privacy_class,
            full_only,
            applicability: ArtifactApplicability::All,
            format: ArtifactFormat::Json { required },
        }
    }

    const fn json_for_scenario(
        path: &'static str,
        schema: &'static str,
        privacy_class: &'static str,
        full_only: bool,
        scenario: &'static str,
        required: &'static [&'static str],
    ) -> Self {
        Self {
            path,
            schema,
            privacy_class,
            full_only,
            applicability: ArtifactApplicability::Scenario(scenario),
            format: ArtifactFormat::Json { required },
        }
    }

    const fn jsonl(
        path: &'static str,
        schema: &'static str,
        privacy_class: &'static str,
        full_only: bool,
        required: &'static [&'static str],
        expected_privacy_class: Option<&'static str>,
    ) -> Self {
        Self {
            path,
            schema,
            privacy_class,
            full_only,
            applicability: ArtifactApplicability::All,
            format: ArtifactFormat::Jsonl {
                required,
                expected_privacy_class,
            },
        }
    }

    const fn jsonl_for_scenarios(
        path: &'static str,
        schema: &'static str,
        privacy_class: &'static str,
        full_only: bool,
        scenarios: &'static [&'static str],
        required: &'static [&'static str],
        expected_privacy_class: Option<&'static str>,
    ) -> Self {
        Self {
            path,
            schema,
            privacy_class,
            full_only,
            applicability: ArtifactApplicability::Scenarios(scenarios),
            format: ArtifactFormat::Jsonl {
                required,
                expected_privacy_class,
            },
        }
    }

    const fn csv(
        path: &'static str,
        schema: &'static str,
        privacy_class: &'static str,
        full_only: bool,
        header: &'static str,
    ) -> Self {
        Self {
            path,
            schema,
            privacy_class,
            full_only,
            applicability: ArtifactApplicability::All,
            format: ArtifactFormat::Csv { header },
        }
    }

    fn applies_to(&self, run: &HarnessRunDescriptor) -> bool {
        match self.applicability {
            ArtifactApplicability::All => true,
            ArtifactApplicability::Scenario(scenario) => run.scenario == scenario,
            ArtifactApplicability::Scenarios(scenarios) => {
                scenarios.contains(&run.scenario.as_str())
            }
        }
    }
}

fn artifact_file_validations(run: &HarnessRunDescriptor) -> Vec<ArtifactFileValidation> {
    ARTIFACT_CONTRACTS
        .iter()
        .map(|contract| {
            let mut validation = ArtifactFileValidation {
                path: contract.path.into(),
                schema: contract.schema.into(),
                privacy_class: contract.privacy_class.into(),
                status: ValidationStatus::Pass,
                omitted_reason: None,
            };
            if !contract.applies_to(run) {
                validation.status = ValidationStatus::NotApplicable;
                validation.omitted_reason = Some(format!(
                    "scenario={} does not emit {}",
                    run.scenario, contract.path
                ));
            } else if contract.full_only && run.artifact_mode == "summary" {
                validation.status = ValidationStatus::NotApplicable;
                validation.omitted_reason =
                    Some("artifact_mode=summary omits restricted full evidence".into());
            }
            validation
        })
        .collect()
}

fn validate_artifact_files(
    out_dir: &Path,
    manifest: &HarnessManifest,
    summary: &HarnessSummary,
    records: &LifecycleRecords,
    metrics: &[MetricRecord],
    claims: &PaperClaims,
) -> Vec<ArtifactFileValidation> {
    let context = ArtifactValidationContext {
        run: &manifest.run,
        manifest: Some(manifest),
        summary: Some(summary),
        records: Some(records),
        metrics: Some(metrics),
        claims: Some(claims),
    };
    ARTIFACT_CONTRACTS
        .iter()
        .map(|contract| validate_artifact_file_with_context(out_dir, &context, contract))
        .collect()
}

#[cfg(test)]
fn validate_artifact_file(
    out_dir: &Path,
    run: &HarnessRunDescriptor,
    contract: &ArtifactContract,
) -> ArtifactFileValidation {
    let context = ArtifactValidationContext {
        run,
        manifest: None,
        summary: None,
        records: None,
        metrics: None,
        claims: None,
    };
    validate_artifact_file_with_context(out_dir, &context, contract)
}

struct ArtifactValidationContext<'a> {
    run: &'a HarnessRunDescriptor,
    manifest: Option<&'a HarnessManifest>,
    summary: Option<&'a HarnessSummary>,
    records: Option<&'a LifecycleRecords>,
    metrics: Option<&'a [MetricRecord]>,
    claims: Option<&'a PaperClaims>,
}

fn validate_artifact_file_with_context(
    out_dir: &Path,
    context: &ArtifactValidationContext<'_>,
    contract: &ArtifactContract,
) -> ArtifactFileValidation {
    let mut validation = ArtifactFileValidation {
        path: contract.path.into(),
        schema: contract.schema.into(),
        privacy_class: contract.privacy_class.into(),
        status: ValidationStatus::Pass,
        omitted_reason: None,
    };
    if !contract.applies_to(context.run) {
        validation.status = ValidationStatus::NotApplicable;
        validation.omitted_reason = Some(format!(
            "scenario={} does not emit {}",
            context.run.scenario, contract.path
        ));
        return validation;
    }
    if contract.full_only && context.run.artifact_mode == "summary" {
        validation.status = ValidationStatus::NotApplicable;
        validation.omitted_reason =
            Some("artifact_mode=summary omits restricted full evidence".into());
        return validation;
    }
    let schema_path = out_dir.join("schemas").join(contract.schema);
    if !schema_path.is_file() {
        validation.status = ValidationStatus::Fail;
        validation.omitted_reason = Some(format!("schema {} is missing", contract.schema));
        return validation;
    }
    let path = out_dir.join(contract.path);
    if !path.is_file() {
        validation.status = ValidationStatus::Fail;
        validation.omitted_reason = Some(format!("artifact {} is missing", contract.path));
        return validation;
    }
    if let Err(err) = validate_contract_payload(&path, contract.format) {
        validation.status = ValidationStatus::Fail;
        validation.omitted_reason = Some(err);
        return validation;
    }
    if let Err(err) = validate_external_json_schema(&schema_path, &path, contract.format) {
        validation.status = ValidationStatus::Fail;
        validation.omitted_reason = Some(err);
        return validation;
    }
    if let Err(err) = validate_semantic_artifact_payload(&path, contract.path, context) {
        validation.status = ValidationStatus::Fail;
        validation.omitted_reason = Some(err);
    }
    validation
}

fn validate_contract_payload(path: &Path, format: ArtifactFormat) -> Result<(), String> {
    match format {
        ArtifactFormat::Json { required } => {
            let value: serde_json::Value =
                serde_json::from_reader(File::open(path).map_err(|err| err.to_string())?)
                    .map_err(|err| err.to_string())?;
            validate_required_object(path, 0, &value, required)?;
        }
        ArtifactFormat::Jsonl {
            required,
            expected_privacy_class,
        } => {
            let text = fs::read_to_string(path).map_err(|err| err.to_string())?;
            for (index, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let value: serde_json::Value = serde_json::from_str(line)
                    .map_err(|err| format!("line {}: {err}", index + 1))?;
                validate_required_object(path, index + 1, &value, required)?;
                if let Some(expected) = expected_privacy_class {
                    let got = value.get("privacy_class").and_then(|value| value.as_str());
                    if got != Some(expected) {
                        return Err(format!(
                            "line {}: privacy_class {:?} does not match expected {}",
                            index + 1,
                            got,
                            expected
                        ));
                    }
                }
            }
        }
        ArtifactFormat::Csv { header } => {
            let text = fs::read_to_string(path).map_err(|err| err.to_string())?;
            let got = text.lines().next().unwrap_or_default();
            if got != header {
                return Err(format!(
                    "csv header {got:?} does not match expected {header:?}"
                ));
            }
            validate_csv_rows(path, header, &text)?;
        }
    }
    Ok(())
}

fn validate_semantic_artifact_payload(
    path: &Path,
    artifact_path: &str,
    context: &ArtifactValidationContext<'_>,
) -> Result<(), String> {
    match artifact_path {
        "manifest.json" => {
            let Some(manifest) = context.manifest else {
                return Ok(());
            };
            return compare_expected_text(path, artifact_path, render_json(manifest));
        }
        "summary.json" => {
            let Some(summary) = context.summary else {
                return Ok(());
            };
            return compare_expected_text(path, artifact_path, render_json(summary));
        }
        "claims.json" => {
            let Some(claims) = context.claims else {
                return Ok(());
            };
            return validate_claims_file(path, claims);
        }
        "metrics/metrics.jsonl" => {
            let Some(metrics) = context.metrics else {
                return Ok(());
            };
            return validate_metrics_jsonl_file(path, metrics);
        }
        "metrics/metrics.csv" => {
            let Some(metrics) = context.metrics else {
                return Ok(());
            };
            return validate_metrics_csv_file(path, metrics);
        }
        "calibration/samples.jsonl" => {
            return validate_calibration_samples_file(path);
        }
        _ => {}
    }

    let Some(records) = context.records else {
        return Ok(());
    };
    let run = context.run;
    match artifact_path {
        "steps.jsonl" => {
            let Some(summary) = context.summary else {
                return Ok(());
            };
            compare_expected_text(path, artifact_path, render_steps_jsonl(summary))
        }
        "evidence/users.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&run.users))
        }
        "evidence/live_submission_source.json" => match records.live_submission_source.as_ref() {
            Some(source) => compare_expected_text(path, artifact_path, render_json(source)),
            None => Err("reth-live-submit missing live submission source record".into()),
        },
        "evidence/events.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.events))
        }
        "evidence/workload_events.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.workload_events))
        }
        "evidence/blocks.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.blocks))
        }
        "evidence/pool_metrics.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.pool_metrics))
        }
        "evidence/verifier_queue.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.verifier_queue))
        }
        "evidence/inclusion_candidates.jsonl" => compare_expected_text(
            path,
            artifact_path,
            render_jsonl(&records.inclusion_candidates),
        ),
        "evidence/filtering.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.filtering))
        }
        "evidence/errors.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.errors))
        }
        "evidence/scheduler.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.scheduler))
        }
        "evidence/txs.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.txs))
        }
        "evidence/witnesses.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.witnesses))
        }
        "evidence/replay_inputs.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.replay_inputs))
        }
        "evidence/inclusions.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.inclusions))
        }
        "evidence/projection_links.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.projection_links))
        }
        "evidence/account_state.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.account_state))
        }
        "evidence/openings.jsonl" => {
            compare_expected_text(path, artifact_path, render_jsonl(&records.openings))
        }
        "evidence/opened_payload_diagnostics.jsonl" => compare_expected_text(
            path,
            artifact_path,
            render_jsonl(&records.opened_payload_diagnostics),
        ),
        "plots/counts.csv" => compare_expected_csv(
            path,
            artifact_path,
            render_csv(|buffer| write_plot_inputs_to(buffer, &count_reconciliation(records))),
        ),
        "plots/pool-timeseries.csv" => compare_expected_csv(
            path,
            artifact_path,
            render_csv(|buffer| write_pool_timeseries_plot_to(buffer, records)),
        ),
        "plots/throughput.csv" => compare_expected_csv(
            path,
            artifact_path,
            render_csv(|buffer| write_throughput_plot_to(buffer, run, records)),
        ),
        "plots/queue-timeseries.csv" => compare_expected_csv(
            path,
            artifact_path,
            render_csv(|buffer| write_queue_timeseries_plot_to(buffer, run, records)),
        ),
        "plots/throughput-windows.csv" => compare_expected_csv(
            path,
            artifact_path,
            render_csv(|buffer| write_throughput_windows_plot_to(buffer, run, records)),
        ),
        "plots/latency-summary.csv" => {
            let Some(summary) = context.summary else {
                return Ok(());
            };
            compare_expected_csv(
                path,
                artifact_path,
                render_csv(|buffer| write_latency_summary_plot_to(buffer, summary)),
            )
        }
        "plots/stage-latency-histogram.csv" => {
            let Some(summary) = context.summary else {
                return Ok(());
            };
            compare_expected_csv(
                path,
                artifact_path,
                render_csv(|buffer| write_stage_latency_histogram_plot_to(buffer, summary)),
            )
        }
        "plots/resource-summary.csv" => validate_resource_summary_plot(path, records),
        "plots/rejection-reasons.csv" => compare_expected_csv(
            path,
            artifact_path,
            render_csv(|buffer| write_rejection_reasons_plot_to(buffer, records)),
        ),
        _ => Ok(()),
    }
}

fn validate_calibration_samples_file(path: &Path) -> Result<(), String> {
    let records: Vec<CalibrationSampleRecord> =
        read_artifact_jsonl(path, "calibration/samples.jsonl")?;
    if records.is_empty() {
        return Err("calibration/samples.jsonl has no sample rows".into());
    }

    let kind = records[0].kind.as_str();
    let calibration_filename = match kind {
        "prover" => "proof-calibration.json",
        "verifier" => "verifier-calibration.json",
        other => {
            return Err(format!(
                "calibration/samples.jsonl sample 0 has unsupported kind {other}"
            ));
        }
    };
    let calibration_dir = path
        .parent()
        .ok_or("calibration/samples.jsonl has no parent directory")?;
    let calibration_path = calibration_dir.join(calibration_filename);
    let calibration: CalibrationArtifact =
        read_artifact_json(&calibration_path, calibration_filename)?;

    if calibration.kind != kind {
        return Err(format!(
            "calibration/samples.jsonl kind {kind} does not match {calibration_filename} kind {}",
            calibration.kind
        ));
    }
    if records.len() != calibration.samples {
        return Err(format!(
            "calibration/samples.jsonl row count {} does not match calibration samples {}",
            records.len(),
            calibration.samples
        ));
    }
    if calibration.latency_ns.len() != calibration.samples {
        return Err(format!(
            "{calibration_filename} latency_ns count {} does not match samples {}",
            calibration.latency_ns.len(),
            calibration.samples
        ));
    }
    if calibration.size_bytes.len() != calibration.samples {
        return Err(format!(
            "{calibration_filename} size_bytes count {} does not match samples {}",
            calibration.size_bytes.len(),
            calibration.samples
        ));
    }

    let mut by_sample_index = vec![None; records.len()];
    for record in records {
        if record.kind != calibration.kind {
            return Err(format!(
                "calibration/samples.jsonl sample {} kind {} does not match {}",
                record.sample_index, record.kind, calibration.kind
            ));
        }
        if record.backend != calibration.backend {
            return Err(format!(
                "calibration/samples.jsonl sample {} backend {} does not match {}",
                record.sample_index, record.backend, calibration.backend
            ));
        }
        if record.sample_index >= by_sample_index.len() {
            return Err(format!(
                "calibration/samples.jsonl sample_index {} is out of range for {} rows",
                record.sample_index,
                by_sample_index.len()
            ));
        }
        let sample_index = record.sample_index;
        if by_sample_index[sample_index].replace(record).is_some() {
            return Err(format!(
                "calibration/samples.jsonl contains duplicate sample_index {sample_index}"
            ));
        }
    }

    let proof_corpus_replay = calibration.kind == "verifier"
        && calibration.evidence_kind.as_deref() == Some("proof-corpus-replay");
    if proof_corpus_replay {
        if calibration.verification_invocations != Some(calibration.samples) {
            return Err(format!(
                "{calibration_filename} proof-corpus-replay verification_invocations {:?} does not match samples {}",
                calibration.verification_invocations, calibration.samples
            ));
        }
        match calibration.unique_proof_count {
            Some(count) if count > 0 && count <= calibration.samples => {}
            Some(count) => {
                return Err(format!(
                    "{calibration_filename} proof-corpus-replay unique_proof_count {count} must be in 1..=samples"
                ));
            }
            None => {
                return Err(format!(
                    "{calibration_filename} proof-corpus-replay requires unique_proof_count"
                ));
            }
        }
    }

    let proof_corpus_path = calibration_dir.join("proof-corpus.jsonl");
    let proof_corpus: Vec<ProofCorpusEntry> =
        read_artifact_jsonl(&proof_corpus_path, "calibration/proof-corpus.jsonl")?;
    if proof_corpus_replay {
        if proof_corpus.len() != calibration.unique_proof_count.unwrap_or_default() {
            return Err(format!(
                "calibration/proof-corpus.jsonl row count {} does not match replay unique_proof_count {:?}",
                proof_corpus.len(),
                calibration.unique_proof_count
            ));
        }
    } else if proof_corpus.len() != calibration.samples {
        return Err(format!(
            "calibration/proof-corpus.jsonl row count {} does not match calibration samples {}",
            proof_corpus.len(),
            calibration.samples
        ));
    }
    let proof_corpus_by_sample_index = proof_corpus
        .iter()
        .map(|entry| (entry.sample_index, entry))
        .collect::<HashMap<_, _>>();
    if proof_corpus_by_sample_index.len() != proof_corpus.len() {
        return Err("calibration/proof-corpus.jsonl contains duplicate sample_index rows".into());
    }

    for sample_index in 0..calibration.samples {
        let record = by_sample_index[sample_index].as_ref().ok_or_else(|| {
            format!("calibration/samples.jsonl missing sample_index {sample_index}")
        })?;
        if record.latency_ns != calibration.latency_ns[sample_index] {
            return Err(format!(
                "calibration/samples.jsonl sample {sample_index} latency_ns {} does not match calibration latency_ns {}",
                record.latency_ns, calibration.latency_ns[sample_index]
            ));
        }
        if record.size_bytes != calibration.size_bytes[sample_index] {
            return Err(format!(
                "calibration/samples.jsonl sample {sample_index} size_bytes {} does not match calibration size_bytes {}",
                record.size_bytes, calibration.size_bytes[sample_index]
            ));
        }

        let proof_entry = if proof_corpus_replay {
            proof_corpus_by_sample_index
                .get(&record.proof_corpus_sample_index)
                .copied()
                .ok_or_else(|| {
                    format!(
                        "calibration/samples.jsonl sample {sample_index} references missing proof corpus sample_index {}",
                        record.proof_corpus_sample_index
                    )
                })?
        } else {
            &proof_corpus[sample_index]
        };
        if record.proof_corpus_sample_index != proof_entry.sample_index {
            return Err(format!(
                "calibration/samples.jsonl sample {sample_index} proof_corpus_sample_index {} does not match proof corpus sample_index {}",
                record.proof_corpus_sample_index, proof_entry.sample_index
            ));
        }
        if record.manifest_hash != proof_entry.manifest_hash {
            return Err(format!(
                "calibration/samples.jsonl sample {sample_index} manifest_hash does not match proof corpus"
            ));
        }
        if record.public_input_hash != proof_entry.public_input_hash {
            return Err(format!(
                "calibration/samples.jsonl sample {sample_index} public_input_hash does not match proof corpus"
            ));
        }
        if record.proof_size_bytes != proof_entry.proof_size_bytes {
            return Err(format!(
                "calibration/samples.jsonl sample {sample_index} proof_size_bytes {} does not match proof corpus {}",
                record.proof_size_bytes, proof_entry.proof_size_bytes
            ));
        }
        if record.size_bytes != proof_entry.proof_size_bytes {
            return Err(format!(
                "calibration/samples.jsonl sample {sample_index} size_bytes {} does not match proof corpus proof_size_bytes {}",
                record.size_bytes, proof_entry.proof_size_bytes
            ));
        }
    }

    Ok(())
}

fn read_artifact_json<T: serde::de::DeserializeOwned>(
    path: &Path,
    label: &str,
) -> Result<T, String> {
    serde_json::from_reader(File::open(path).map_err(|err| format!("{label}: {err}"))?)
        .map_err(|err| format!("{label}: {err}"))
}

fn read_artifact_jsonl<T: serde::de::DeserializeOwned>(
    path: &Path,
    label: &str,
) -> Result<Vec<T>, String> {
    let text = fs::read_to_string(path).map_err(|err| format!("{label}: {err}"))?;
    let mut values = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        values.push(
            serde_json::from_str(line).map_err(|err| {
                format!("{label}: failed to parse JSONL line {}: {err}", index + 1)
            })?,
        );
    }
    Ok(values)
}

fn render_json(value: &impl Serialize) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|err| err.to_string())
}

fn render_jsonl<T: Serialize>(values: &[T]) -> Result<String, String> {
    let mut buffer = Vec::new();
    for value in values {
        serde_json::to_writer(&mut buffer, value).map_err(|err| err.to_string())?;
        buffer.write_all(b"\n").map_err(|err| err.to_string())?;
    }
    String::from_utf8(buffer).map_err(|err| err.to_string())
}

fn render_steps_jsonl(summary: &HarnessSummary) -> Result<String, String> {
    let mut buffer = Vec::new();
    for report in &summary.reports {
        for step in &report.steps {
            serde_json::to_writer(&mut buffer, step).map_err(|err| err.to_string())?;
            buffer.write_all(b"\n").map_err(|err| err.to_string())?;
        }
    }
    String::from_utf8(buffer).map_err(|err| err.to_string())
}

fn compare_expected_text(
    path: &Path,
    artifact_path: &str,
    expected: Result<String, String>,
) -> Result<(), String> {
    let expected = expected?;
    let observed = fs::read_to_string(path).map_err(|err| err.to_string())?;
    if observed == expected {
        return Ok(());
    }
    Err(format!(
        "{artifact_path} does not match validated in-memory artifact: {}",
        first_text_diff(&observed, &expected)
    ))
}

fn validate_claims_file(path: &Path, expected: &PaperClaims) -> Result<(), String> {
    let observed: PaperClaims =
        serde_json::from_reader(File::open(path).map_err(|err| err.to_string())?)
            .map_err(|err| err.to_string())?;
    if &observed == expected {
        Ok(())
    } else {
        Err("claims.json does not match validated in-memory claims".into())
    }
}

fn validate_metrics_jsonl_file(path: &Path, expected: &[MetricRecord]) -> Result<(), String> {
    compare_expected_text(path, "metrics/metrics.jsonl", render_jsonl(expected))
}

fn validate_metrics_csv_file(path: &Path, expected: &[MetricRecord]) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|err| err.to_string())?;
    let mut observed = Vec::new();
    for (row_index, line) in text.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let row_number = row_index + 1;
        let cells = parse_csv_line(line)
            .map_err(|err| format!("metrics/metrics.csv row {row_number}: {err}"))?;
        if cells.len() != 5 {
            return Err(format!(
                "metrics/metrics.csv row {row_number}: got {} columns, expected 5",
                cells.len()
            ));
        }
        let value = cells[3]
            .parse::<f64>()
            .map_err(|_| format!("metrics/metrics.csv row {row_number}: invalid value"))?;
        let dimensions = serde_json::from_str::<BTreeMap<String, String>>(&cells[4])
            .map_err(|err| format!("metrics/metrics.csv row {row_number}: {err}"))?;
        observed.push(MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: cells[0].clone(),
            name: cells[1].clone(),
            unit: cells[2].clone(),
            value,
            dimensions,
        });
    }
    if observed == expected {
        Ok(())
    } else {
        Err(format!(
            "metrics/metrics.csv does not match validated in-memory metrics: {}",
            first_metric_diff(&observed, expected)
        ))
    }
}

fn first_metric_diff(observed: &[MetricRecord], expected: &[MetricRecord]) -> String {
    for (index, (observed, expected)) in observed.iter().zip(expected.iter()).enumerate() {
        if observed != expected {
            return format!(
                "row {} got {:?}, expected {:?}",
                index + 1,
                observed,
                expected
            );
        }
    }
    if observed.len() != expected.len() {
        return format!("got {} rows, expected {}", observed.len(), expected.len());
    }
    "unknown metric drift".into()
}

fn render_csv<F>(write: F) -> Result<String, String>
where
    F: FnOnce(&mut Vec<u8>) -> HarnessResult<()>,
{
    let mut buffer = Vec::new();
    write(&mut buffer).map_err(|err| err.to_string())?;
    String::from_utf8(buffer).map_err(|err| err.to_string())
}

fn compare_expected_csv(
    path: &Path,
    artifact_path: &str,
    expected: Result<String, String>,
) -> Result<(), String> {
    let expected = expected?;
    let observed = fs::read_to_string(path).map_err(|err| err.to_string())?;
    if observed == expected {
        return Ok(());
    }
    Err(format!(
        "{artifact_path} does not match lifecycle-derived CSV: {}",
        first_csv_diff(&observed, &expected)
    ))
}

fn first_text_diff(observed: &str, expected: &str) -> String {
    let mut observed_lines = observed.lines();
    let mut expected_lines = expected.lines();
    for line_number in 1usize.. {
        match (observed_lines.next(), expected_lines.next()) {
            (Some(observed), Some(expected)) if observed == expected => {}
            (Some(observed), Some(expected)) => {
                return format!("line {line_number} got {observed:?}, expected {expected:?}");
            }
            (Some(observed), None) => {
                return format!("extra line {line_number} got {observed:?}");
            }
            (None, Some(expected)) => {
                return format!("missing line {line_number}, expected {expected:?}");
            }
            (None, None) => break,
        }
    }
    "trailing newline mismatch".into()
}

fn first_csv_diff(observed: &str, expected: &str) -> String {
    let mut observed_lines = observed.lines();
    let mut expected_lines = expected.lines();
    for line_number in 1usize.. {
        match (observed_lines.next(), expected_lines.next()) {
            (Some(observed), Some(expected)) if observed == expected => {}
            (Some(observed), Some(expected)) => {
                return format!("row {line_number} got {observed:?}, expected {expected:?}");
            }
            (Some(observed), None) => {
                return format!("extra row {line_number} got {observed:?}");
            }
            (None, Some(expected)) => {
                return format!("missing row {line_number}, expected {expected:?}");
            }
            (None, None) => break,
        }
    }
    "trailing newline mismatch".into()
}

fn validate_resource_summary_plot(path: &Path, records: &LifecycleRecords) -> Result<(), String> {
    let text = fs::read_to_string(path).map_err(|err| err.to_string())?;
    let mut observed = BTreeMap::<String, (String, f64)>::new();
    for (row_index, line) in text.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let row_number = row_index + 1;
        let cells = parse_csv_line(line)
            .map_err(|err| format!("plots/resource-summary.csv row {row_number}: {err}"))?;
        if cells.len() != 3 {
            return Err(format!(
                "plots/resource-summary.csv row {row_number}: got {} columns, expected 3",
                cells.len()
            ));
        }
        let value = cells[2].parse::<f64>().map_err(|_| {
            format!(
                "plots/resource-summary.csv row {row_number}: value {:?} is not numeric",
                cells[2]
            )
        })?;
        if observed
            .insert(cells[0].clone(), (cells[1].clone(), value))
            .is_some()
        {
            return Err(format!(
                "plots/resource-summary.csv has duplicate row for {}",
                cells[0]
            ));
        }
    }

    let mut expected_names = HashSet::new();
    for (name, unit, value) in resource_summary_values(records) {
        if is_volatile_resource_summary_row(&name) {
            continue;
        }
        expected_names.insert(name.clone());
        match observed.get(&name) {
            Some((observed_unit, observed_value))
                if observed_unit == &unit && *observed_value == value => {}
            Some((observed_unit, observed_value)) => {
                return Err(format!(
                    "plots/resource-summary.csv row {name} got ({observed_unit}, {observed_value}), expected ({unit}, {value})"
                ));
            }
            None => {
                return Err(format!(
                    "plots/resource-summary.csv missing lifecycle-derived row {name}"
                ));
            }
        }
    }
    for name in observed.keys() {
        if !expected_names.contains(name) && !is_volatile_resource_summary_row(name) {
            return Err(format!(
                "plots/resource-summary.csv has unknown non-volatile row {name}"
            ));
        }
    }
    Ok(())
}

fn is_volatile_resource_summary_row(name: &str) -> bool {
    matches!(
        name,
        "process_rss_current_bytes" | "process_rss_high_water_bytes"
    )
}

#[derive(Debug, Clone, Copy)]
enum CsvCellKind {
    String,
    UnsignedInteger,
    Number,
    JsonObject,
}

const METRICS_CSV_KINDS: &[CsvCellKind] = &[
    CsvCellKind::String,
    CsvCellKind::String,
    CsvCellKind::String,
    CsvCellKind::Number,
    CsvCellKind::JsonObject,
];
const COUNTS_CSV_KINDS: &[CsvCellKind] = &[CsvCellKind::String, CsvCellKind::UnsignedInteger];
const POOL_TIMESERIES_CSV_KINDS: &[CsvCellKind] = &[
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
];
const THROUGHPUT_CSV_KINDS: &[CsvCellKind] = &[
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::Number,
    CsvCellKind::Number,
];
const QUEUE_TIMESERIES_CSV_KINDS: &[CsvCellKind] = &[
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::String,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::Number,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::Number,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
];
const THROUGHPUT_WINDOWS_CSV_KINDS: &[CsvCellKind] = &[
    CsvCellKind::String,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::Number,
    CsvCellKind::Number,
    CsvCellKind::Number,
];
const LATENCY_SUMMARY_CSV_KINDS: &[CsvCellKind] = &[
    CsvCellKind::String,
    CsvCellKind::String,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::Number,
    CsvCellKind::Number,
    CsvCellKind::Number,
    CsvCellKind::Number,
    CsvCellKind::Number,
    CsvCellKind::Number,
    CsvCellKind::Number,
    CsvCellKind::Number,
];
const STAGE_LATENCY_HISTOGRAM_CSV_KINDS: &[CsvCellKind] = &[
    CsvCellKind::String,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
    CsvCellKind::UnsignedInteger,
];
const RESOURCE_SUMMARY_CSV_KINDS: &[CsvCellKind] = &[
    CsvCellKind::String,
    CsvCellKind::String,
    CsvCellKind::Number,
];
const REJECTION_REASONS_CSV_KINDS: &[CsvCellKind] = &[
    CsvCellKind::String,
    CsvCellKind::String,
    CsvCellKind::String,
    CsvCellKind::UnsignedInteger,
];

fn validate_csv_rows(path: &Path, header: &str, text: &str) -> Result<(), String> {
    let Some(kinds) = csv_cell_kinds(header) else {
        return Ok(());
    };
    for (row_index, line) in text.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let row_number = row_index + 1;
        let cells = parse_csv_line(line).map_err(|err| {
            format!(
                "{} row {row_number}: invalid CSV syntax: {err}",
                path.display()
            )
        })?;
        if cells.len() != kinds.len() {
            return Err(format!(
                "{} row {row_number}: got {} columns, expected {}",
                path.display(),
                cells.len(),
                kinds.len()
            ));
        }
        for (column_index, (cell, kind)) in cells.iter().zip(kinds.iter()).enumerate() {
            validate_csv_cell(cell, *kind).map_err(|err| {
                format!(
                    "{} row {row_number} column {}: {err}",
                    path.display(),
                    column_index + 1
                )
            })?;
        }
    }
    Ok(())
}

fn csv_cell_kinds(header: &str) -> Option<&'static [CsvCellKind]> {
    match header {
        "run_id,name,unit,value,dimensions" => Some(METRICS_CSV_KINDS),
        PLOT_COUNTS_HEADER => Some(COUNTS_CSV_KINDS),
        PLOT_POOL_TIMESERIES_HEADER => Some(POOL_TIMESERIES_CSV_KINDS),
        PLOT_THROUGHPUT_HEADER => Some(THROUGHPUT_CSV_KINDS),
        PLOT_QUEUE_TIMESERIES_HEADER => Some(QUEUE_TIMESERIES_CSV_KINDS),
        PLOT_THROUGHPUT_WINDOWS_HEADER => Some(THROUGHPUT_WINDOWS_CSV_KINDS),
        PLOT_LATENCY_SUMMARY_HEADER => Some(LATENCY_SUMMARY_CSV_KINDS),
        PLOT_STAGE_LATENCY_HISTOGRAM_HEADER => Some(STAGE_LATENCY_HISTOGRAM_CSV_KINDS),
        PLOT_RESOURCE_SUMMARY_HEADER => Some(RESOURCE_SUMMARY_CSV_KINDS),
        PLOT_REJECTION_REASONS_HEADER => Some(REJECTION_REASONS_CSV_KINDS),
        _ => None,
    }
}

fn validate_csv_cell(cell: &str, kind: CsvCellKind) -> Result<(), String> {
    match kind {
        CsvCellKind::String => Ok(()),
        CsvCellKind::UnsignedInteger => cell
            .parse::<u128>()
            .map(|_| ())
            .map_err(|_| format!("{cell:?} is not an unsigned integer")),
        CsvCellKind::Number => cell
            .parse::<f64>()
            .ok()
            .filter(|value| value.is_finite())
            .map(|_| ())
            .ok_or_else(|| format!("{cell:?} is not a finite number")),
        CsvCellKind::JsonObject => serde_json::from_str::<serde_json::Value>(cell)
            .map_err(|err| format!("{cell:?} is not valid JSON: {err}"))
            .and_then(|value| {
                if value.is_object() {
                    Ok(())
                } else {
                    Err(format!("{cell:?} is not a JSON object"))
                }
            }),
    }
}

fn parse_csv_line(line: &str) -> Result<Vec<String>, String> {
    let mut cells = Vec::new();
    let mut current = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;
    let mut quoted_cell = false;
    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                current.push('"');
                chars.next();
            }
            '"' if in_quotes => {
                in_quotes = false;
            }
            '"' if current.is_empty() && !quoted_cell => {
                in_quotes = true;
                quoted_cell = true;
            }
            ',' if !in_quotes => {
                cells.push(std::mem::take(&mut current));
                quoted_cell = false;
            }
            _ if quoted_cell && !in_quotes => {
                return Err("unexpected character after closing quote".into());
            }
            _ => current.push(ch),
        }
    }
    if in_quotes {
        return Err("unterminated quoted field".into());
    }
    cells.push(current);
    Ok(cells)
}

fn validate_external_json_schema(
    schema_path: &Path,
    artifact_path: &Path,
    format: ArtifactFormat,
) -> Result<(), String> {
    let (format_label, csv_header) = match format {
        ArtifactFormat::Json { .. } => ("json", ""),
        ArtifactFormat::Jsonl { .. } => ("jsonl", ""),
        ArtifactFormat::Csv { header } => ("csv", header),
    };
    let python =
        std::env::var("GHOSTPOOL_HARNESS_JSONSCHEMA_PYTHON").unwrap_or_else(|_| "python3".into());
    let output = Command::new(&python)
        .arg("-c")
        .arg(EXTERNAL_JSON_SCHEMA_VALIDATOR)
        .arg(schema_path)
        .arg(artifact_path)
        .arg(format_label)
        .arg(csv_header)
        .output()
        .map_err(|err| {
            format!("external draft-2020-12 schema validator failed to start via {python}: {err}")
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if !stderr.trim().is_empty() {
            stderr.trim()
        } else {
            stdout.trim()
        };
        return Err(format!(
            "external draft-2020-12 schema validation failed for {} against {}: {}",
            artifact_path.display(),
            schema_path.display(),
            detail
        ));
    }
    Ok(())
}

fn validate_required_object(
    path: &Path,
    line: usize,
    value: &serde_json::Value,
    required: &[&str],
) -> Result<(), String> {
    let Some(object) = value.as_object() else {
        return Err(if line == 0 {
            format!("{} is not a JSON object", path.display())
        } else {
            format!("line {line}: not a JSON object")
        });
    };
    for field in required {
        if !object.contains_key(*field) {
            return Err(if line == 0 {
                format!("{} missing required field {field}", path.display())
            } else {
                format!("line {line}: missing required field {field}")
            });
        }
    }
    Ok(())
}

fn write_schema_files(out_dir: &Path) -> HarnessResult<()> {
    let schemas = out_dir.join("schemas");
    for contract in ARTIFACT_CONTRACTS {
        write_json(
            schemas.join(contract.schema),
            &checked_in_schema_document(contract)?,
        )?;
    }
    Ok(())
}

fn checked_in_schema_document(contract: &ArtifactContract) -> HarnessResult<serde_json::Value> {
    let text = checked_in_schema_text(contract.schema).ok_or_else(|| {
        HarnessError::InvalidConfig(format!(
            "checked-in schema {} is missing from harness catalog",
            contract.schema
        ))
    })?;
    Ok(serde_json::from_str(text)?)
}

fn checked_in_schema_text(schema: &str) -> Option<&'static str> {
    match schema {
        "account-state.schema.json" => Some(include_str!("../schemas/account-state.schema.json")),
        "blocks.schema.json" => Some(include_str!("../schemas/blocks.schema.json")),
        "claims.schema.json" => Some(include_str!("../schemas/claims.schema.json")),
        "errors.schema.json" => Some(include_str!("../schemas/errors.schema.json")),
        "events.schema.json" => Some(include_str!("../schemas/events.schema.json")),
        "filtering.schema.json" => Some(include_str!("../schemas/filtering.schema.json")),
        "inclusion-candidates.schema.json" => {
            Some(include_str!("../schemas/inclusion-candidates.schema.json"))
        }
        "inclusions.schema.json" => Some(include_str!("../schemas/inclusions.schema.json")),
        "live-submission-source.schema.json" => Some(include_str!(
            "../schemas/live-submission-source.schema.json"
        )),
        "manifest.schema.json" => Some(include_str!("../schemas/manifest.schema.json")),
        "metrics-csv.schema.json" => Some(include_str!("../schemas/metrics-csv.schema.json")),
        "metrics.schema.json" => Some(include_str!("../schemas/metrics.schema.json")),
        "opened-payload-diagnostics.schema.json" => Some(include_str!(
            "../schemas/opened-payload-diagnostics.schema.json"
        )),
        "openings.schema.json" => Some(include_str!("../schemas/openings.schema.json")),
        "plot-counts.schema.json" => Some(include_str!("../schemas/plot-counts.schema.json")),
        "plot-latency-summary.schema.json" => {
            Some(include_str!("../schemas/plot-latency-summary.schema.json"))
        }
        "plot-pool-timeseries.schema.json" => {
            Some(include_str!("../schemas/plot-pool-timeseries.schema.json"))
        }
        "plot-queue-timeseries.schema.json" => {
            Some(include_str!("../schemas/plot-queue-timeseries.schema.json"))
        }
        "plot-rejection-reasons.schema.json" => Some(include_str!(
            "../schemas/plot-rejection-reasons.schema.json"
        )),
        "plot-resource-summary.schema.json" => {
            Some(include_str!("../schemas/plot-resource-summary.schema.json"))
        }
        "plot-stage-latency-histogram.schema.json" => Some(include_str!(
            "../schemas/plot-stage-latency-histogram.schema.json"
        )),
        "plot-throughput.schema.json" => {
            Some(include_str!("../schemas/plot-throughput.schema.json"))
        }
        "plot-throughput-windows.schema.json" => Some(include_str!(
            "../schemas/plot-throughput-windows.schema.json"
        )),
        "pool-metrics.schema.json" => Some(include_str!("../schemas/pool-metrics.schema.json")),
        "proof-calibration.schema.json" => {
            Some(include_str!("../schemas/proof-calibration.schema.json"))
        }
        "proof-corpus.schema.json" => Some(include_str!("../schemas/proof-corpus.schema.json")),
        "calibration-samples.schema.json" => {
            Some(include_str!("../schemas/calibration-samples.schema.json"))
        }
        "projection-links.schema.json" => {
            Some(include_str!("../schemas/projection-links.schema.json"))
        }
        "replay-inputs.schema.json" => Some(include_str!("../schemas/replay-inputs.schema.json")),
        "scheduler.schema.json" => Some(include_str!("../schemas/scheduler.schema.json")),
        "steps.schema.json" => Some(include_str!("../schemas/steps.schema.json")),
        "summary.schema.json" => Some(include_str!("../schemas/summary.schema.json")),
        "txs.schema.json" => Some(include_str!("../schemas/txs.schema.json")),
        "users.schema.json" => Some(include_str!("../schemas/users.schema.json")),
        "validation.schema.json" => Some(include_str!("../schemas/validation.schema.json")),
        "verifier-queue.schema.json" => Some(include_str!("../schemas/verifier-queue.schema.json")),
        "verifier-calibration.schema.json" => {
            Some(include_str!("../schemas/verifier-calibration.schema.json"))
        }
        "workload-events.schema.json" => {
            Some(include_str!("../schemas/workload-events.schema.json"))
        }
        "witnesses.schema.json" => Some(include_str!("../schemas/witnesses.schema.json")),
        _ => None,
    }
}

#[cfg(test)]
fn artifact_contract_paths() -> Vec<&'static str> {
    ARTIFACT_CONTRACTS
        .iter()
        .map(|contract| contract.path)
        .collect()
}

#[cfg(test)]
fn artifact_contract_schemas() -> Vec<&'static str> {
    ARTIFACT_CONTRACTS
        .iter()
        .map(|contract| contract.schema)
        .collect()
}

#[cfg(test)]
fn schema_document(contract: &ArtifactContract) -> serde_json::Value {
    match contract.format {
        ArtifactFormat::Json { required } | ArtifactFormat::Jsonl { required, .. } => {
            let additional_properties = !matches!(
                contract.path,
                "evidence/live_submission_source.json" | "steps.jsonl" | "evidence/users.jsonl"
            );
            let mut document = serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": format!("GhostPool harness {}", contract.path),
                "type": "object",
                "required": required,
                "additionalProperties": additional_properties
            });
            if let Some(properties) = schema_properties(contract.path) {
                document["properties"] = properties;
            }
            document
        }
        ArtifactFormat::Csv { header } => {
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "title": format!("GhostPool harness {}", contract.path),
                "type": "string",
                "x-csv-header": header
            })
        }
    }
}

#[cfg(test)]
fn schema_properties(path: &str) -> Option<serde_json::Value> {
    let string = || serde_json::json!({ "type": "string" });
    let nonempty_string = || serde_json::json!({ "minLength": 1, "type": "string" });
    let string_or_null = || serde_json::json!({ "type": ["string", "null"] });
    let proof_corpus_sampling_or_null = || {
        serde_json::json!({
            "anyOf": [
                {
                    "pattern": "^deterministic-seeded-round-robin:(?:0|[1-9][0-9]*)$",
                    "type": "string"
                },
                { "type": "null" }
            ]
        })
    };
    let string_enum_or_null = |values: &[&str]| {
        serde_json::json!({
            "anyOf": [
                { "enum": values, "type": "string" },
                { "type": "null" }
            ]
        })
    };
    let integer = || serde_json::json!({ "minimum": 0, "type": "integer" });
    let positive_integer = || serde_json::json!({ "minimum": 1, "type": "integer" });
    let integer_or_null = || serde_json::json!({ "minimum": 0, "type": ["integer", "null"] });
    let positive_integer_or_null =
        || serde_json::json!({ "minimum": 1, "type": ["integer", "null"] });
    let boolean = || serde_json::json!({ "type": "boolean" });
    let string_array = || serde_json::json!({ "items": { "type": "string" }, "type": "array" });
    let nonempty_string_array =
        || serde_json::json!({ "items": nonempty_string(), "type": "array" });
    let positive_decimal_string_or_null = || {
        serde_json::json!({
            "anyOf": [
                {
                    "pattern": "^(?:0*[1-9][0-9]*|0*\\.[0-9]*[1-9][0-9]*|[0-9]+\\.[0-9]*[1-9][0-9]*)$",
                    "type": "string"
                },
                { "type": "null" }
            ]
        })
    };
    let hex_string = || serde_json::json!({ "pattern": "^0x[0-9a-fA-F]+$", "type": "string" });
    let hex_string_or_null = || {
        serde_json::json!({
            "anyOf": [hex_string(), { "type": "null" }]
        })
    };
    let byte_array = || {
        serde_json::json!({
            "items": {
                "maximum": 255,
                "minimum": 0,
                "type": "integer"
            },
            "type": "array"
        })
    };
    let byte_array_or_hex_string_or_null = || {
        serde_json::json!({
            "anyOf": [
                byte_array(),
                hex_string(),
                { "type": "null" }
            ]
        })
    };
    let address_string =
        || serde_json::json!({ "pattern": "^0x[0-9a-fA-F]{40}$", "type": "string" });
    let anchor = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "base_fee_per_gas": hex_string(),
                "block_hash": hex_string(),
                "block_number": integer(),
                "state_root": hex_string()
            },
            "required": ["block_hash", "block_number", "state_root", "base_fee_per_gas"],
            "type": "object"
        })
    };
    let duration = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "nanos": integer(),
                "secs": integer()
            },
            "required": ["secs", "nanos"],
            "type": "object"
        })
    };
    let privacy_profile = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "local_prover": boolean(),
                "remote_witness_disclosure": boolean(),
                "witness_disclosure": string()
            },
            "required": [
                "local_prover",
                "remote_witness_disclosure",
                "witness_disclosure"
            ],
            "type": "object"
        })
    };
    let prover_report = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "backend_kind": {
                    "enum": PROOF_BACKEND_KINDS,
                    "type": "string"
                },
                "manifest_hash": hex_string(),
                "privacy_profile": privacy_profile(),
                "proof_mode": {
                    "enum": PROOF_MODES,
                    "type": "string"
                },
                "proof_size_bytes": integer(),
                "protocol_hash": hex_string(),
                "proving_time": duration(),
                "public_input_hash": hex_string(),
                "warnings": string_array()
            },
            "required": [
                "backend_kind",
                "proof_mode",
                "manifest_hash",
                "protocol_hash",
                "public_input_hash",
                "proof_size_bytes",
                "proving_time",
                "privacy_profile",
                "warnings"
            ],
            "type": "object"
        })
    };
    let witness_report = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "address_disclosed": boolean(),
                "chain_id": integer(),
                "disclosure": string(),
                "exact_block_hash": hex_string(),
                "nonce_disclosed": boolean(),
                "provider_kind": {
                    "enum": WITNESS_PROVIDER_KINDS,
                    "type": "string"
                },
                "remote_endpoint_used": boolean()
            },
            "required": [
                "provider_kind",
                "exact_block_hash",
                "chain_id",
                "address_disclosed",
                "nonce_disclosed",
                "remote_endpoint_used",
                "disclosure"
            ],
            "type": "object"
        })
    };
    let confirmed_artifact = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "admission_domain_id": hex_string(),
                "chain_id": integer(),
                "commitment_suite_id": byte_array(),
                "gamma_sec1": byte_array_or_hex_string_or_null(),
                "nullifier_h2c_suite_id": byte_array(),
                "nullifier_index": hex_string(),
                "plaintext_certificate_hash": hex_string_or_null(),
                "protocol_version": integer(),
                "source_kind": string(),
                "source_tx_hash": hex_string_or_null(),
                "tx_commit": hex_string_or_null()
            },
            "required": [
                "protocol_version",
                "chain_id",
                "admission_domain_id",
                "commitment_suite_id",
                "nullifier_h2c_suite_id",
                "nullifier_index",
                "source_kind",
                "source_tx_hash",
                "tx_commit",
                "gamma_sec1",
                "plaintext_certificate_hash"
            ],
            "type": "object"
        })
    };
    let recorded_block_event = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "base_fee_per_gas": hex_string(),
                "block_hash": hex_string(),
                "block_number": integer(),
                "confirmed_artifacts": {
                    "items": confirmed_artifact(),
                    "type": "array"
                },
                "confirmed_nullifier_count": integer(),
                "confirmed_nullifiers": {
                    "items": hex_string(),
                    "type": "array"
                },
                "parent_hash": hex_string(),
                "state_root": hex_string(),
                "timestamp": integer()
            },
            "required": [
                "block_number",
                "block_hash",
                "parent_hash",
                "state_root",
                "timestamp",
                "base_fee_per_gas",
                "confirmed_nullifier_count",
                "confirmed_nullifiers",
                "confirmed_artifacts"
            ],
            "type": "object"
        })
    };
    let leaf_proof = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "data": byte_array(),
                "size_hint": integer()
            },
            "required": ["data", "size_hint"],
            "type": "object"
        })
    };
    let leaf_public_inputs = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "anchor": anchor(),
                "chain_id": integer(),
                "ciphertext_commitment": hex_string(),
                "nullifier": hex_string(),
                "payload_commitment": hex_string(),
                "protocol_hash": hex_string(),
                "protocol_version": integer(),
                "public_meta_commitment": hex_string(),
                "tx_commit": hex_string()
            },
            "required": [
                "nullifier",
                "payload_commitment",
                "ciphertext_commitment",
                "public_meta_commitment",
                "tx_commit",
                "anchor",
                "chain_id",
                "protocol_hash",
                "protocol_version"
            ],
            "type": "object"
        })
    };
    let encryption_header = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "key_id_or_epoch": byte_array(),
                "key_provider_id": hex_string(),
                "public_encryption_transcript": byte_array(),
                "scheme_id": integer()
            },
            "required": [
                "scheme_id",
                "key_provider_id",
                "key_id_or_epoch",
                "public_encryption_transcript"
            ],
            "type": "object"
        })
    };
    let public_meta = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "gas_limit": integer(),
                "max_fee_per_gas": hex_string(),
                "max_priority_fee_per_gas": hex_string()
            },
            "required": [
                "gas_limit",
                "max_fee_per_gas",
                "max_priority_fee_per_gas"
            ],
            "type": "object"
        })
    };
    let tx_envelope = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "anchor": anchor(),
                "chain_id": integer(),
                "ciphertext": byte_array(),
                "ciphertext_commitment": hex_string(),
                "encryption_header": encryption_header(),
                "leaf_proof": leaf_proof(),
                "nullifier": hex_string(),
                "payload_commitment": hex_string(),
                "protocol_version": integer(),
                "public_meta": public_meta(),
                "tx_commit": hex_string()
            },
            "required": [
                "ciphertext",
                "encryption_header",
                "payload_commitment",
                "ciphertext_commitment",
                "nullifier",
                "leaf_proof",
                "public_meta",
                "tx_commit",
                "anchor",
                "chain_id",
                "protocol_version"
            ],
            "type": "object"
        })
    };
    let account_proof = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "account_rlp": {
                    "anyOf": [
                        byte_array(),
                        { "type": "null" }
                    ]
                },
                "proof_nodes": {
                    "items": hex_string(),
                    "type": "array"
                }
            },
            "required": ["account_rlp", "proof_nodes"],
            "type": "object"
        })
    };
    let calibration_artifact = |kind: &str| {
        serde_json::json!({
            "artifact_hash": hex_string(),
            "backend": {
                "enum": CALIBRATION_BACKENDS,
                "type": "string"
            },
            "concurrency": positive_integer(),
            "kind": { "const": kind, "type": "string" },
            "latency_ns": {
                "items": integer(),
                "minItems": 1,
                "type": "array"
            },
            "limitation": nonempty_string(),
            "evidence_kind": string_or_null(),
            "mode": {
                "enum": CALIBRATION_MODES,
                "type": "string"
            },
            "proof_corpus_sampling": string_or_null(),
            "proof_corpus_source": string_or_null(),
            "samples": positive_integer(),
            "size_bytes": {
                "items": integer(),
                "minItems": 1,
                "type": "array"
            },
            "unique_proof_count": positive_integer_or_null(),
            "verification_invocations": positive_integer_or_null()
        })
    };
    let stream_config = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "anchor_confirmations": integer(),
                "arrival_model": string_enum_or_null(ARRIVAL_MODELS),
                "arrival_rate_tps": positive_decimal_string_or_null(),
                "base_fee_policy": {
                    "enum": STREAM_BASE_FEE_POLICIES,
                    "type": "string"
                },
                "block_time_ms": positive_integer(),
                "block_time_secs": positive_integer(),
                "blocks": positive_integer(),
                "builder_capacity": integer(),
                "clock": {
                    "enum": STREAM_CLOCK_MODES,
                    "type": "string"
                },
                "inclusion_policy": {
                    "enum": STREAM_INCLUSION_POLICIES,
                    "type": "string"
                },
                "max_in_flight_per_user": positive_integer(),
                "max_pool_size": positive_integer_or_null(),
                "opening_policy": {
                    "enum": STREAM_OPENING_POLICIES,
                    "type": "string"
                },
                "seed": integer(),
                "state_projection": {
                    "enum": STREAM_STATE_PROJECTIONS,
                    "type": "string"
                },
                "txs_per_block": integer(),
                "verify_workers": positive_integer_or_null(),
                "workload_mix": {
                    "anyOf": [
                        {
                            "enum": WORKLOAD_MIX_LABELS,
                            "type": "string"
                        },
                        {
                            "pattern": "^confirmed-nullifier-reorg-readmit:batch-[1-9][0-9]*:horizon-[1-9][0-9]*:depth-[1-9][0-9]*(?::confirmation-plaintext-dleq)?$",
                            "type": "string"
                        },
                        {
                            "pattern": "^invalid-opening\\+duplicate-nullifier(?:(?:\\+malformed-ciphertext\\+invalid-proof\\+honest-underpriced\\+forged-underpriced\\+stale-anchor))?:rounds-[1-9][0-9]*:controls-[1-9][0-9]*$",
                            "type": "string"
                        },
                        { "type": "null" }
                    ]
                }
            },
            "required": [
                "blocks",
                "txs_per_block",
                "builder_capacity",
                "max_in_flight_per_user",
                "inclusion_policy",
                "clock",
                "block_time_secs",
                "block_time_ms",
                "state_projection",
                "opening_policy",
                "anchor_confirmations",
                "base_fee_policy",
                "seed"
            ],
            "type": "object"
        })
    };
    let backend_capabilities = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "chain_events": boolean(),
                "confirmed_nullifier_events": boolean(),
                "exact_block_witnesses": boolean(),
                "live_submission_transport": boolean(),
                "local_projection_appender": boolean()
            },
            "required": [
                "chain_events",
                "exact_block_witnesses",
                "live_submission_transport",
                "local_projection_appender",
                "confirmed_nullifier_events"
            ],
            "type": "object"
        })
    };
    let manifest_claim = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "claim": string(),
                "evidence_label": string(),
                "limitation": string()
            },
            "required": ["claim", "evidence_label", "limitation"],
            "type": "object"
        })
    };
    let manifest_host = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "cpu_model": string(),
                "os": string(),
                "rustc": string()
            },
            "required": ["rustc", "os", "cpu_model"],
            "type": "object"
        })
    };
    let manifest_user = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "address": address_string(),
                "label": string(),
                "nonce_plan": string(),
                "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
                "tx_source": string()
            },
            "required": [
                "privacy_class",
                "label",
                "address",
                "tx_source",
                "nonce_plan"
            ],
            "type": "object"
        })
    };
    let manifest_run = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "artifact_mode": { "enum": ["full", "summary"], "type": "string" },
                "admission_domain_id": hex_string(),
                "backend_capabilities": backend_capabilities(),
                "calibration_model": string_enum_or_null(CALIBRATION_MODELS),
                "calibration_source": string_or_null(),
                "chain_backend": { "enum": CHAIN_BACKEND_LABELS, "type": "string" },
                "chain_backend_kind": { "enum": CHAIN_BACKEND_LABELS, "type": "string" },
                "chain_id": integer(),
                "commitment_suite_id": byte_array(),
                "confirmation_source": {
                    "enum": CONFIRMATION_SOURCE_LABELS,
                    "type": "string"
                },
                "encryption_binding_suite_id": byte_array(),
                "event_source": string(),
                "nullifier_h2c_suite_id": byte_array(),
                "opening_source": { "enum": OPENING_SOURCE_LABELS, "type": "string" },
                "profile": { "enum": ["evidence", "evaluation"], "type": "string" },
                "proof_backend": { "enum": PROOF_BACKEND_LABELS, "type": "string" },
                "proof_backend_kind": {
                    "enum": PROOF_BACKEND_KINDS,
                    "type": "string"
                },
                "proof_corpus_binding": string_enum_or_null(PROOF_CORPUS_BINDINGS),
                "proof_corpus_hash": string_or_null(),
                "proof_corpus_manifest_hash": hex_string_or_null(),
                "proof_corpus_sampling": proof_corpus_sampling_or_null(),
                "proof_corpus_size": integer_or_null(),
                "proof_manifest_hash": hex_string(),
                "proof_mode": {
                    "enum": PROOF_MODES,
                    "type": "string"
                },
                "prover_mode": { "enum": ["fixture", "calibrated", "real"], "type": "string" },
                "protocol_version": integer(),
                "run_id": string(),
                "scenario": string(),
                "stream_config": {
                    "anyOf": [
                        stream_config(),
                        { "type": "null" }
                    ]
                },
                "tx_source": string(),
                "users": { "items": manifest_user(), "type": "array" },
                "verifier_mode": { "enum": ["fixture", "calibrated", "real"], "type": "string" },
                "workload": string()
            },
            "required": [
                "run_id",
                "scenario",
                "profile",
                "artifact_mode",
                "workload",
                "chain_backend",
                "chain_backend_kind",
                "backend_capabilities",
                "event_source",
                "tx_source",
                "prover_mode",
                "verifier_mode",
                "proof_backend",
                "opening_source",
                "confirmation_source",
                "chain_id",
                "protocol_version",
                "admission_domain_id",
                "proof_manifest_hash",
                "proof_backend_kind",
                "proof_mode",
                "commitment_suite_id",
                "nullifier_h2c_suite_id",
                "encryption_binding_suite_id",
                "users"
            ],
            "type": "object"
        })
    };
    let step_measurement_properties = || {
        serde_json::json!({
            "elapsed_ns": integer(),
            "ended_at_unix_ms": integer(),
            "label": string(),
            "started_at_unix_ms": integer(),
            "status": { "enum": STEP_STATUSES, "type": "string" },
            "step_id": string()
        })
    };
    let step_measurement_schema = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": step_measurement_properties(),
            "required": ["step_id", "label", "elapsed_ns", "status"],
            "type": "object"
        })
    };
    let scenario_report = || {
        serde_json::json!({
            "additionalProperties": true,
            "properties": {
                "scenario": string(),
                "status": { "enum": SUMMARY_REPORT_STATUSES, "type": "string" },
                "steps": {
                    "items": step_measurement_schema(),
                    "type": "array"
                },
                "workload": string()
            },
            "required": ["scenario", "workload", "status", "steps"],
            "type": "object"
        })
    };

    match path {
        "manifest.json" => Some(serde_json::json!({
            "claims": { "items": manifest_claim(), "type": "array" },
            "code_revision": string(),
            "command_line": string_array(),
            "dirty_worktree": boolean(),
            "feature_flags": string_array(),
            "generated_at_unix_ms": integer(),
            "host": manifest_host(),
            "package": string(),
            "run": manifest_run(),
            "schema_version": integer(),
            "target": string()
        })),
        "summary.json" => Some(serde_json::json!({
            "reports": { "items": scenario_report(), "type": "array" },
            "runs": integer(),
            "successful_runs": integer()
        })),
        "claims.json" => Some(serde_json::json!({
            "artifact_mode": { "enum": ["full", "summary"], "type": "string" },
            "backend": { "enum": CHAIN_BACKEND_LABELS, "type": "string" },
            "builder_surface": {
                "enum": BUILDER_SURFACE_LABELS,
                "type": "string"
            },
            "calibration_model": string_enum_or_null(CALIBRATION_MODELS),
            "calibration_source": string_or_null(),
            "chain_evidence_label": {
                "enum": CHAIN_EVIDENCE_LABELS,
                "type": "string"
            },
            "client_path_coverage": {
                "enum": CLIENT_PATH_COVERAGE_LABELS,
                "type": "string"
            },
            "event_source": string(),
            "limitations": nonempty_string_array(),
            "local_synthetic_projection": {
                "enum": LOCAL_SYNTHETIC_PROJECTION_LABELS,
                "type": "string"
            },
            "profile": { "enum": ["evidence", "evaluation"], "type": "string" },
            "proof_backend": { "enum": PROOF_BACKEND_LABELS, "type": "string" },
            "proof_corpus_binding": string_enum_or_null(PROOF_CORPUS_BINDINGS),
            "proof_corpus_hash": string_or_null(),
            "proof_corpus_manifest_hash": hex_string_or_null(),
            "proof_corpus_sampling": proof_corpus_sampling_or_null(),
            "proof_corpus_size": integer_or_null(),
            "prover_mode": { "enum": ["fixture", "calibrated", "real"], "type": "string" },
            "scenario": string(),
            "unsupported_claims": nonempty_string_array(),
            "verifier_mode": { "enum": ["fixture", "calibrated", "real"], "type": "string" },
            "zk_evidence_label": { "enum": ZK_EVIDENCE_LABELS, "type": "string" }
        })),
        "validation.json" => Some(serde_json::json!({
            "command_line": string_array(),
            "count_reconciliation": {
                "additionalProperties": true,
                "properties": {
                    "candidate_records": integer(),
                    "confirmed_artifacts": integer(),
                    "errors": integer(),
                    "filtering_records": integer(),
                    "inclusions": integer(),
                    "prepared": integer(),
                    "selected_candidates": integer(),
                    "submitted": integer()
                },
                "required": [
                    "prepared",
                    "submitted",
                    "candidate_records",
                    "selected_candidates",
                    "inclusions",
                    "confirmed_artifacts",
                    "filtering_records",
                    "errors"
                ],
                "type": "object"
            },
            "deterministic_replay_hash": hex_string(),
            "dirty_worktree": boolean(),
            "files": {
                "maxItems": ARTIFACT_CONTRACTS.len(),
                "minItems": ARTIFACT_CONTRACTS.len(),
                "items": {
                    "additionalProperties": true,
                    "properties": {
                        "omitted_reason": { "type": ["string", "null"] },
                        "path": {
                            "enum": artifact_contract_paths(),
                            "type": "string"
                        },
                        "privacy_class": {
                            "enum": ARTIFACT_PRIVACY_CLASSES,
                            "type": "string"
                        },
                        "schema": {
                            "enum": artifact_contract_schemas(),
                            "type": "string"
                        },
                        "status": {
                            "enum": VALIDATION_FILE_STATUSES,
                            "type": "string"
                        }
                    },
                    "required": ["path", "schema", "privacy_class", "status", "omitted_reason"],
                    "type": "object"
                },
                "type": "array"
            },
            "gates": {
                "allOf": VALIDATION_GATE_NAMES
                    .iter()
                    .map(|gate| {
                        serde_json::json!({
                            "contains": {
                                "properties": {
                                    "gate": { "const": gate, "type": "string" }
                                },
                                "required": ["gate"],
                                "type": "object"
                            },
                            "maxContains": 1,
                            "minContains": 1
                        })
                    })
                    .collect::<Vec<_>>(),
                "items": {
                    "additionalProperties": true,
                    "properties": {
                        "details": nonempty_string(),
                        "gate": {
                            "enum": VALIDATION_GATE_NAMES,
                            "type": "string"
                        },
                        "status": {
                            "enum": VALIDATION_REPORT_STATUSES,
                            "type": "string"
                        }
                    },
                    "required": ["gate", "status", "details"],
                    "type": "object"
                },
                "maxItems": VALIDATION_GATE_NAMES.len(),
                "minItems": VALIDATION_GATE_NAMES.len(),
                "type": "array"
            },
            "paper_usable": boolean(),
            "schema_version": integer(),
            "status": { "enum": VALIDATION_REPORT_STATUSES, "type": "string" }
        })),
        "metrics/metrics.jsonl" => Some(serde_json::json!({
            "dimensions": {
                "additionalProperties": { "type": "string" },
                "type": "object"
            },
            "name": string(),
            "privacy_class": { "const": METRIC_PRIVACY_CLASS, "type": "string" },
            "run_id": string(),
            "unit": { "enum": METRIC_UNITS, "type": "string" },
            "value": { "type": "number" }
        })),
        "steps.jsonl" => Some(step_measurement_properties()),
        "calibration/proof-calibration.json" => Some(calibration_artifact("prover")),
        "calibration/verifier-calibration.json" => Some(calibration_artifact("verifier")),
        "calibration/proof-corpus.jsonl" => Some(serde_json::json!({
            "manifest_hash": hex_string(),
            "proof": leaf_proof(),
            "proof_size_bytes": integer(),
            "public_input_hash": hex_string(),
            "public_inputs": leaf_public_inputs(),
            "sample_index": integer(),
            "schema_version": integer()
        })),
        "calibration/samples.jsonl" => Some(serde_json::json!({
            "backend": {
                "enum": CALIBRATION_BACKENDS,
                "type": "string"
            },
            "kind": {
                "enum": ["prover", "verifier"],
                "type": "string"
            },
            "latency_ns": integer(),
            "manifest_hash": hex_string(),
            "proof_corpus_sample_index": integer(),
            "proof_size_bytes": integer(),
            "public_input_hash": hex_string(),
            "sample_index": integer(),
            "schema_version": integer(),
            "size_bytes": integer()
        })),
        "evidence/users.jsonl" => Some(serde_json::json!({
            "address": address_string(),
            "label": string(),
            "nonce_plan": string(),
            "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
            "tx_source": string()
        })),
        "evidence/live_submission_source.json" => Some(serde_json::json!({
            "capture_end_block": integer(),
            "capture_end_block_hash": hex_string(),
            "capture_duration_ms": integer(),
            "capture_start_block": integer(),
            "capture_start_block_hash": hex_string(),
            "captured_at_unix_ms": positive_integer(),
            "chain_id": integer(),
            "confirmation_observer": { "const": "confirmed-nullifier-event", "type": "string" },
            "confirmed_nullifier_events": { "const": true, "type": "boolean" },
            "event_source": { "const": "reth-live", "type": "string" },
            "exact_block_witnesses": { "const": true, "type": "boolean" },
            "inclusion_observer": { "const": "reth-canonical-chain", "type": "string" },
            "live_submission_transport": { "const": true, "type": "boolean" },
            "operator_notes": string_or_null(),
            "privacy_class": { "const": "aggregate", "type": "string" },
            "reth_database_fingerprint": nonempty_string(),
            "reth_node_label": nonempty_string(),
            "sidecar_run_id": nonempty_string(),
            "source_command_hash": hex_string(),
            "operator_transcript_hash": hex_string(),
            "source_commit": nonempty_string(),
            "evidence_records_hash": hex_string(),
            "source_kind": { "const": "operator-reth-live-submit", "type": "string" },
            "submission_endpoint_fingerprint": nonempty_string(),
            "submission_transport": { "const": "live-sidecar", "type": "string" },
            "tx_source": nonempty_string(),
            "witness_provider_label": nonempty_string(),
            "witness_rpc_fingerprint": nonempty_string()
        })),
        "evidence/events.jsonl" => Some(serde_json::json!({
            "base_fee_per_gas": hex_string(),
            "block_hash": hex_string(),
            "block_number": integer(),
            "confirmed_artifacts": {
                "items": confirmed_artifact(),
                "type": "array"
            },
            "confirmed_nullifier_count": integer(),
            "confirmed_nullifiers": {
                "items": hex_string(),
                "type": "array"
            },
            "cursor": string(),
            "event_kind": { "enum": ["new-block", "reorg"], "type": "string" },
            "observed_at_unix_ms": integer(),
            "parent_hash": hex_string(),
            "reorg_added": {
                "items": recorded_block_event(),
                "type": "array"
            },
            "reorg_removed": {
                "items": recorded_block_event(),
                "type": "array"
            },
            "reorg_split_block": integer_or_null(),
            "source": string(),
            "state_root": hex_string(),
            "timestamp": integer()
        })),
        "evidence/workload_events.jsonl" => Some(serde_json::json!({
            "at_ms": integer(),
            "block_number": integer_or_null(),
            "consumed": boolean(),
            "consumed_transition": {
                "enum": WORKLOAD_TRANSITIONS,
                "type": "string"
            },
            "event_kind": {
                "enum": WORKLOAD_EVENT_KINDS,
                "type": "string"
            },
            "label": string(),
            "privacy_class": { "const": "stream-metrics", "type": "string" },
            "scenario": string(),
            "sequence": integer(),
            "slot": integer_or_null(),
            "tx_index": integer_or_null(),
            "user_index": integer_or_null(),
            "workload": string()
        })),
        "evidence/blocks.jsonl" => Some(serde_json::json!({
            "base_fee_per_gas": hex_string(),
            "block_hash": hex_string(),
            "block_number": integer(),
            "candidate_count": integer(),
            "confirmed_count": integer(),
            "included_count": integer(),
            "opened_count": integer(),
            "parent_hash": hex_string(),
            "pool_size_after": integer(),
            "prepared_count": integer(),
            "privacy_class": { "const": "stream-metrics", "type": "string" },
            "projection_mode": {
                "enum": [
                    "nonce-only",
                    "retention-reorg-no-projection",
                    "adversarial-no-projection"
                ],
                "type": "string"
            },
            "scheduled_count": integer(),
            "state_root": hex_string(),
            "submitted_count": integer(),
            "timestamp": integer()
        })),
        "evidence/pool_metrics.jsonl" => Some(serde_json::json!({
            "block_number": integer(),
            "candidate_count": integer(),
            "confirmed_applied_count": integer(),
            "expired_count": integer(),
            "opened_valid_count": integer(),
            "privacy_class": { "const": "stream-metrics", "type": "string" },
            "rejected_count": integer(),
            "replacement_count": integer(),
            "verifier_queue": {
                "additionalProperties": true,
                "properties": {
                    "active_current": integer(),
                    "completed": integer(),
                    "evidence_kind": {
                        "enum": VERIFIER_QUEUE_EVIDENCE_KINDS,
                        "type": "string"
                    },
                    "last_queue_wait_ns": integer(),
                    "last_service_ns": integer(),
                    "max_active": integer(),
                    "max_queued": integer(),
                    "queued_current": integer(),
                    "submitted": integer(),
                    "total_queue_wait_ns": integer(),
                    "total_service_ns": integer(),
                    "workers": integer()
                },
                "required": [
                    "evidence_kind",
                    "workers",
                    "submitted",
                    "completed",
                    "queued_current",
                    "active_current",
                    "max_queued",
                    "max_active",
                    "total_queue_wait_ns",
                    "total_service_ns",
                    "last_queue_wait_ns",
                    "last_service_ns"
                ],
                "type": "object"
            },
            "verified_count": integer()
        })),
        "evidence/verifier_queue.jsonl" => Some(serde_json::json!({
            "active_at_start": integer(),
            "block_number": integer(),
            "evidence_kind": {
                "enum": VERIFIER_QUEUE_EVIDENCE_KINDS,
                "type": "string"
            },
            "privacy_class": { "const": "stream-metrics", "type": "string" },
            "queue_wait_ns": integer(),
            "queued_at_arrival": integer(),
            "sequence": integer(),
            "service_ns": integer(),
            "workers": integer()
        })),
        "evidence/inclusion_candidates.jsonl" => Some(serde_json::json!({
            "anchor_block_hash": hex_string(),
            "anchor_block_number": integer(),
            "block_number": integer(),
            "candidate_sequence": integer(),
            "candidate_status": {
                "enum": CANDIDATE_STATUSES,
                "type": "string"
            },
            "ciphertext_commitment": hex_string(),
            "filter_reason": string_enum_or_null(CANDIDATE_DEFERRAL_REASONS),
            "gas_limit": integer(),
            "max_fee_per_gas": hex_string(),
            "max_priority_fee_per_gas": hex_string(),
            "nullifier": hex_string(),
            "payload_commitment": hex_string(),
            "privacy_class": { "const": "builder-visible-simulation", "type": "string" },
            "tx_commit": hex_string()
        })),
        "evidence/inclusions.jsonl" => Some(serde_json::json!({
            "block_hash": hex_string(),
            "block_number": integer(),
            "ciphertext_commitment": hex_string(),
            "confirmation_artifact_hash": hex_string(),
            "inclusion_policy": {
                "enum": INCLUSION_POLICIES,
                "type": "string"
            },
            "nullifier": hex_string(),
            "privacy_class": { "const": "builder-visible-simulation", "type": "string" },
            "tx_commit": hex_string()
        })),
        "evidence/filtering.jsonl" => Some(serde_json::json!({
            "candidate_count_after": integer(),
            "candidate_count_before": integer(),
            "confirmation_block_hash": hex_string(),
            "confirmation_block_number": integer(),
            "confirmed_artifacts": {
                "items": confirmed_artifact(),
                "type": "array"
            },
            "pool_size_after": integer(),
            "pool_size_before": integer(),
            "privacy_class": { "const": "stream-metrics", "type": "string" },
            "source": {
                "enum": FILTERING_SOURCES,
                "type": "string"
            }
        })),
        "evidence/errors.jsonl" => Some(serde_json::json!({
            "block_number": integer(),
            "phase": { "enum": ERROR_PHASES, "type": "string" },
            "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
            "reason": string(),
            "slot": integer(),
            "status": { "enum": ERROR_STATUSES, "type": "string" },
            "user_label": { "type": ["string", "null"] }
        })),
        "evidence/scheduler.jsonl" => Some(serde_json::json!({
            "address": address_string(),
            "anchor_block_hash": hex_string(),
            "anchor_block_number": integer(),
            "anchor_nonce": integer(),
            "block_number": integer(),
            "decision": { "enum": ["selected", "skipped"], "type": "string" },
            "pending_count": integer(),
            "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
            "reason": {
                "enum": [
                    "selected",
                    "stale-anchor-nonce",
                    "pending-anchor-nonce",
                    "pending-limit",
                    "block-capacity"
                ],
                "type": "string"
            },
            "slot": integer(),
            "user_label": string()
        })),
        "evidence/txs.jsonl" => Some(serde_json::json!({
            "anchor": anchor(),
            "ciphertext_commitment": hex_string(),
            "ciphertext_hash": hex_string(),
            "ciphertext_len": integer(),
            "encryption_label": string(),
            "encryption_randomness": string(),
            "nonce": integer(),
            "nullifier": hex_string(),
            "payload_commitment": hex_string(),
            "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
            "sender": address_string(),
            "signed_tx_len": integer(),
            "stage": { "enum": TX_LIFECYCLE_STAGES, "type": "string" },
            "status": { "enum": TX_LIFECYCLE_STATUSES, "type": "string" },
            "tx_commit": hex_string(),
            "tx_source": string(),
            "user_label": string()
        })),
        "evidence/witnesses.jsonl" => Some(serde_json::json!({
            "nullifier": hex_string(),
            "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
            "prover_report": prover_report(),
            "user_label": string(),
            "witness_report": witness_report()
        })),
        "evidence/replay_inputs.jsonl" => Some(serde_json::json!({
            "account_proof": account_proof(),
            "anchor": anchor(),
            "expected_envelope": {
                "additionalProperties": true,
                "properties": {
                    "ciphertext_commitment": hex_string(),
                    "ciphertext_hash": hex_string(),
                    "ciphertext_len": integer(),
                    "encryption_epoch": string(),
                    "encryption_label": string(),
                    "encryption_randomness": string(),
                    "encryption_seed": integer(),
                    "nullifier": hex_string(),
                    "payload_commitment": hex_string(),
                    "tx_commit": hex_string()
                },
                "required": [
                    "nullifier",
                    "tx_commit",
                    "payload_commitment",
                    "ciphertext_commitment",
                    "ciphertext_len",
                    "ciphertext_hash",
                    "encryption_label",
                    "encryption_randomness",
                    "encryption_epoch",
                    "encryption_seed"
                ],
                "type": "object"
            },
            "nonce": integer(),
            "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
            "recorded_envelope": tx_envelope(),
            "sender": address_string(),
            "signed_tx": hex_string(),
            "signed_tx_hash": hex_string(),
            "signed_tx_len": integer(),
            "tx_source": string(),
            "user_label": string(),
            "witness_report": witness_report()
        })),
        "evidence/projection_links.jsonl" => Some(serde_json::json!({
            "block_number": integer(),
            "ciphertext_commitment": hex_string(),
            "nullifier": hex_string(),
            "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
            "projection_record_id": hex_string(),
            "projection_status": { "const": "confirmed-applied", "type": "string" },
            "tx_commit": hex_string()
        })),
        "evidence/account_state.jsonl" => Some(serde_json::json!({
            "address": address_string(),
            "block_number": integer(),
            "next_balance": hex_string(),
            "next_nonce": integer(),
            "previous_balance": hex_string(),
            "previous_nonce": integer(),
            "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
            "projection_mode": { "const": "nonce-only", "type": "string" },
            "reason": { "const": "included-candidate", "type": "string" }
        })),
        "evidence/openings.jsonl" => Some(serde_json::json!({
            "nullifier": hex_string(),
            "payload_len": integer_or_null(),
            "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
            "result": {
                "enum": OPENING_RESULTS,
                "type": "string"
            },
            "scheme_id": integer(),
            "transcript_hash": hex_string(),
            "tx_commit": hex_string(),
            "user_label": string()
        })),
        "evidence/opened_payload_diagnostics.jsonl" => Some(serde_json::json!({
            "admitted_block_number": integer(),
            "anchor": anchor(),
            "nullifier": hex_string(),
            "opened_block_number": integer(),
            "payload_hash": hex_string(),
            "payload_len": integer(),
            "phase": string(),
            "privacy_class": { "const": "restricted-diagnostic", "type": "string" },
            "tx_commit": hex_string()
        })),
        _ => None,
    }
}

fn write_metrics_csv(path: impl AsRef<Path>, metrics: &[MetricRecord]) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    file.write_all(b"run_id,name,unit,value,dimensions\n")?;
    for metric in metrics {
        writeln!(
            file,
            "{},{},{},{},{}",
            csv_escape(&metric.run_id),
            csv_escape(&metric.name),
            csv_escape(&metric.unit),
            metric.value,
            csv_escape(&serde_json::to_string(&metric.dimensions)?)
        )?;
    }
    Ok(())
}

fn write_plot_inputs(path: impl AsRef<Path>, counts: &CountReconciliation) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    write_plot_inputs_to(&mut file, counts)
}

fn write_plot_inputs_to(file: &mut impl Write, counts: &CountReconciliation) -> HarnessResult<()> {
    writeln!(file, "{PLOT_COUNTS_HEADER}")?;
    for (name, value) in [
        ("prepared", counts.prepared),
        ("submitted", counts.submitted),
        ("selected_candidates", counts.selected_candidates),
        ("inclusions", counts.inclusions),
        ("confirmed_artifacts", counts.confirmed_artifacts),
        ("errors", counts.errors),
    ] {
        writeln!(file, "{name},{value}")?;
    }
    Ok(())
}

fn write_pool_timeseries_plot(
    path: impl AsRef<Path>,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    write_pool_timeseries_plot_to(&mut file, records)
}

fn write_pool_timeseries_plot_to(
    file: &mut impl Write,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    writeln!(file, "{PLOT_POOL_TIMESERIES_HEADER}")?;
    let pool_by_block = records
        .pool_metrics
        .iter()
        .map(|record| (record.block_number, record))
        .collect::<BTreeMap<_, _>>();
    for block in &records.blocks {
        let pool = pool_by_block.get(&block.block_number);
        writeln!(
            file,
            "{},{},{},{},{},{},{},{},{}",
            block.block_number,
            pool.map(|record| record.verified_count)
                .unwrap_or(block.pool_size_after),
            pool.map(|record| record.candidate_count)
                .unwrap_or(block.candidate_count),
            block.submitted_count,
            block.included_count,
            block.confirmed_count,
            pool.map(|record| record.rejected_count).unwrap_or_default(),
            pool.map(|record| record.expired_count).unwrap_or_default(),
            pool.map(|record| record.replacement_count)
                .unwrap_or_default()
        )?;
    }
    Ok(())
}

fn write_throughput_plot(
    path: impl AsRef<Path>,
    run: &HarnessRunDescriptor,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    write_throughput_plot_to(&mut file, run, records)
}

fn write_throughput_plot_to(
    file: &mut impl Write,
    run: &HarnessRunDescriptor,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    writeln!(file, "{PLOT_THROUGHPUT_HEADER}")?;
    let block_time_ms = run
        .stream_config
        .as_ref()
        .map(|config| config.block_time_ms)
        .unwrap_or_default();
    let block_seconds = block_time_ms as f64 / 1_000.0;
    for block in &records.blocks {
        let submitted_tps = rate_per_second(block.submitted_count, block_seconds);
        let included_tps = rate_per_second(block.included_count, block_seconds);
        writeln!(
            file,
            "{},{},{},{},{},{},{}",
            block.block_number,
            block.submitted_count,
            block.included_count,
            block.confirmed_count,
            block_time_ms,
            submitted_tps,
            included_tps
        )?;
    }
    Ok(())
}

fn write_queue_timeseries_plot(
    path: impl AsRef<Path>,
    run: &HarnessRunDescriptor,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    write_queue_timeseries_plot_to(&mut file, run, records)
}

fn write_queue_timeseries_plot_to(
    file: &mut impl Write,
    run: &HarnessRunDescriptor,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    writeln!(file, "{PLOT_QUEUE_TIMESERIES_HEADER}")?;
    let pool_by_block = records
        .pool_metrics
        .iter()
        .map(|record| (record.block_number, record))
        .collect::<BTreeMap<_, _>>();
    let workers = run
        .stream_config
        .as_ref()
        .and_then(|config| config.verify_workers)
        .unwrap_or_default();
    for block in &records.blocks {
        let pool = pool_by_block.get(&block.block_number);
        let queue_depth = if workers > 0 {
            block.submitted_count.saturating_sub(workers)
        } else {
            0
        };
        let saturation = if workers > 0 {
            (block.submitted_count as f64 / workers as f64).min(1.0)
        } else {
            0.0
        };
        let queue = pool.and_then(|record| record.verifier_queue.as_ref());
        writeln!(
            file,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            block.block_number,
            block.scheduled_count,
            block.prepared_count,
            block.submitted_count,
            block.included_count,
            pool.map(|record| record.verified_count)
                .unwrap_or(block.pool_size_after),
            pool.map(|record| record.candidate_count)
                .unwrap_or(block.candidate_count),
            workers,
            csv_escape(
                queue
                    .map(|snapshot| snapshot.evidence_kind.as_str())
                    .unwrap_or("none")
            ),
            queue_depth,
            saturation,
            queue.map(|snapshot| snapshot.submitted).unwrap_or_default(),
            queue.map(|snapshot| snapshot.completed).unwrap_or_default(),
            queue
                .map(|snapshot| snapshot.queued_current)
                .unwrap_or_default(),
            queue
                .map(|snapshot| snapshot.active_current)
                .unwrap_or_default(),
            queue
                .map(|snapshot| snapshot.max_queued)
                .unwrap_or_default(),
            queue
                .map(|snapshot| snapshot.max_active)
                .unwrap_or_default(),
            queue.map(verifier_worker_saturation).unwrap_or_default(),
            queue
                .map(|snapshot| snapshot.total_queue_wait_ns)
                .unwrap_or_default(),
            queue
                .map(|snapshot| snapshot.total_service_ns)
                .unwrap_or_default()
        )?;
    }
    Ok(())
}

fn write_throughput_windows_plot(
    path: impl AsRef<Path>,
    run: &HarnessRunDescriptor,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    write_throughput_windows_plot_to(&mut file, run, records)
}

fn write_throughput_windows_plot_to(
    file: &mut impl Write,
    run: &HarnessRunDescriptor,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    writeln!(file, "{PLOT_THROUGHPUT_WINDOWS_HEADER}")?;
    let Some(config) = run.stream_config.as_ref() else {
        return Ok(());
    };
    let block_time_ms = config.block_time_ms;
    let windows = [1usize, 2, 4, 8];
    for window in windows {
        if window == 0 || records.blocks.len() < window {
            continue;
        }
        for slice in records.blocks.windows(window) {
            let start = slice
                .first()
                .map(|block| block.block_number)
                .unwrap_or_default();
            let end = slice
                .last()
                .map(|block| block.block_number)
                .unwrap_or_default();
            write_throughput_window_row(
                file,
                &format!("rolling-{window}"),
                start,
                end,
                block_time_ms,
                slice,
            )?;
        }
    }
    if let (Some(first), Some(last)) = (records.blocks.first(), records.blocks.last()) {
        write_throughput_window_row(
            file,
            "all",
            first.block_number,
            last.block_number,
            block_time_ms,
            &records.blocks,
        )?;
    }
    Ok(())
}

fn write_throughput_window_row(
    file: &mut impl Write,
    label: &str,
    start_block: u64,
    end_block: u64,
    block_time_ms: u64,
    blocks: &[BlockLifecycleRecord],
) -> HarnessResult<()> {
    let submitted = blocks
        .iter()
        .map(|block| block.submitted_count)
        .sum::<usize>();
    let included = blocks
        .iter()
        .map(|block| block.included_count)
        .sum::<usize>();
    let confirmed = blocks
        .iter()
        .map(|block| block.confirmed_count)
        .sum::<usize>();
    let duration_ms = block_time_ms.saturating_mul(blocks.len() as u64);
    let duration_seconds = duration_ms as f64 / 1_000.0;
    writeln!(
        file,
        "{},{},{},{},{},{},{},{},{},{},{}",
        csv_escape(label),
        start_block,
        end_block,
        blocks.len(),
        duration_ms,
        submitted,
        included,
        confirmed,
        rate_per_second(submitted, duration_seconds),
        rate_per_second(included, duration_seconds),
        rate_per_second(confirmed, duration_seconds)
    )?;
    Ok(())
}

fn write_latency_summary_plot(
    path: impl AsRef<Path>,
    summary: &HarnessSummary,
) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    write_latency_summary_plot_to(&mut file, summary)
}

fn write_latency_summary_plot_to(
    file: &mut impl Write,
    summary: &HarnessSummary,
) -> HarnessResult<()> {
    writeln!(file, "{PLOT_LATENCY_SUMMARY_HEADER}")?;
    let mut groups = BTreeMap::<String, Vec<f64>>::new();
    for step in summary.reports.iter().flat_map(|report| &report.steps) {
        groups
            .entry("all_steps".into())
            .or_default()
            .push(step.elapsed_ns as f64);
        groups
            .entry(step_stage(&step.step_id).into())
            .or_default()
            .push(step.elapsed_ns as f64);
    }
    for (name, mut values) in groups {
        values.sort_by(|a, b| a.total_cmp(b));
        write_latency_row(file, &name, "ns", &values)?;
    }
    Ok(())
}

fn write_stage_latency_histogram_plot(
    path: impl AsRef<Path>,
    summary: &HarnessSummary,
) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    write_stage_latency_histogram_plot_to(&mut file, summary)
}

fn write_stage_latency_histogram_plot_to(
    file: &mut impl Write,
    summary: &HarnessSummary,
) -> HarnessResult<()> {
    const BUCKETS: &[u128] = &[
        1_000,
        10_000,
        100_000,
        1_000_000,
        10_000_000,
        100_000_000,
        1_000_000_000,
        10_000_000_000,
        u128::MAX,
    ];

    writeln!(file, "{PLOT_STAGE_LATENCY_HISTOGRAM_HEADER}")?;
    let mut groups = BTreeMap::<String, Vec<u128>>::new();
    for step in summary.reports.iter().flat_map(|report| &report.steps) {
        groups
            .entry("all_steps".into())
            .or_default()
            .push(step.elapsed_ns);
        groups
            .entry(step_stage(&step.step_id).into())
            .or_default()
            .push(step.elapsed_ns);
    }
    for (stage, values) in groups {
        let mut lower = 0u128;
        for upper in BUCKETS {
            let count = values
                .iter()
                .filter(|value| **value >= lower && **value <= *upper)
                .count();
            writeln!(file, "{},{},{},{}", csv_escape(&stage), lower, upper, count)?;
            lower = upper.saturating_add(1);
        }
    }
    Ok(())
}

fn write_resource_summary_plot(
    path: impl AsRef<Path>,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    write_resource_summary_plot_to(&mut file, records)
}

fn write_resource_summary_plot_to(
    file: &mut impl Write,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    writeln!(file, "{PLOT_RESOURCE_SUMMARY_HEADER}")?;
    for (name, unit, value) in resource_summary_values(records) {
        writeln!(
            file,
            "{},{},{}",
            csv_escape(&name),
            csv_escape(&unit),
            value
        )?;
    }
    Ok(())
}

fn write_rejection_reasons_plot(
    path: impl AsRef<Path>,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    let mut file = BufWriter::new(File::create(path)?);
    write_rejection_reasons_plot_to(&mut file, records)
}

fn write_rejection_reasons_plot_to(
    file: &mut impl Write,
    records: &LifecycleRecords,
) -> HarnessResult<()> {
    writeln!(file, "{PLOT_REJECTION_REASONS_HEADER}")?;
    for ((phase, status, reason_class), count) in rejection_reason_counts(records) {
        writeln!(
            file,
            "{},{},{},{}",
            csv_escape(&phase),
            csv_escape(&status),
            csv_escape(&reason_class),
            count
        )?;
    }
    Ok(())
}

fn rejection_reason_counts(
    records: &LifecycleRecords,
) -> BTreeMap<(String, String, String), usize> {
    let mut counts = BTreeMap::new();
    for record in &records.errors {
        *counts
            .entry((
                record.phase.clone(),
                record.status.clone(),
                rejection_reason_class(&record.reason).into(),
            ))
            .or_insert(0) += 1;
    }
    counts
}

fn rejection_reason_class(reason: &str) -> &'static str {
    let reason = reason.to_ascii_lowercase();
    if reason.contains("opened-invalid-payload-commitment") {
        "invalid-opening"
    } else if reason.contains("replacement rejected") {
        "duplicate-nullifier-or-replacement"
    } else if reason.contains("invalid ciphertext commitment") {
        "malformed-ciphertext"
    } else if reason.contains("public fee cap below anchor base fee") {
        "forged-underpriced"
    } else if reason.contains("fee cap below base fee") {
        "honest-underpriced"
    } else if reason.contains("proof verification failed") {
        "invalid-proof"
    } else if reason.contains("stale or non-canonical leaf anchor") {
        "stale-anchor"
    } else if reason.contains("nullifier") && reason.contains("confirmed") {
        "confirmed-nullifier"
    } else {
        "other"
    }
}

fn write_latency_row(
    file: &mut impl Write,
    name: &str,
    unit: &str,
    sorted_values: &[f64],
) -> HarnessResult<()> {
    if sorted_values.is_empty() {
        return Ok(());
    }
    let summary = latency_summary("", sorted_values);
    let value = |suffix: &str| {
        summary
            .iter()
            .find(|(name, _)| name == suffix)
            .map(|(_, value)| *value)
            .unwrap_or_default()
    };
    writeln!(
        file,
        "{},{},{},{},{},{},{},{},{},{},{}",
        csv_escape(name),
        csv_escape(unit),
        value("_count"),
        value("_min"),
        value("_p50"),
        value("_p90"),
        value("_p95"),
        value("_p99"),
        value("_max"),
        value("_mean"),
        value("_stddev")
    )?;
    Ok(())
}

fn resource_summary_values(records: &LifecycleRecords) -> Vec<(String, String, f64)> {
    let signed_tx_bytes_total =
        prepared_signed_tx_byte_values(records).iter().sum::<f64>() as usize;
    let ciphertext_bytes_total =
        prepared_ciphertext_byte_values(records).iter().sum::<f64>() as usize;
    let proof_bytes_total = proof_byte_values(records).iter().sum::<f64>() as usize;
    let prepared_count = prepared_ok_count(records);
    let observed_payload_bytes_total =
        signed_tx_bytes_total + ciphertext_bytes_total + proof_bytes_total;
    let mean_observed_payload_bytes = if prepared_count > 0 {
        observed_payload_bytes_total as f64 / prepared_count as f64
    } else {
        0.0
    };
    let peak_verified_pool_size = records
        .pool_metrics
        .iter()
        .map(|record| record.verified_count)
        .max()
        .unwrap_or_default();
    let peak_candidate_count = records
        .pool_metrics
        .iter()
        .map(|record| record.candidate_count)
        .max()
        .unwrap_or_default();
    let mut rows = vec![
        (
            "prepared_signed_tx_bytes_total".into(),
            "bytes".into(),
            signed_tx_bytes_total as f64,
        ),
        (
            "prepared_ciphertext_bytes_total".into(),
            "bytes".into(),
            ciphertext_bytes_total as f64,
        ),
        (
            "proof_bytes_total".into(),
            "bytes".into(),
            proof_bytes_total as f64,
        ),
        (
            "observed_payload_bytes_total".into(),
            "bytes".into(),
            observed_payload_bytes_total as f64,
        ),
        (
            "observed_payload_bytes_mean".into(),
            "bytes".into(),
            mean_observed_payload_bytes,
        ),
        (
            "peak_verified_pool_size".into(),
            "count".into(),
            peak_verified_pool_size as f64,
        ),
        (
            "peak_candidate_count".into(),
            "count".into(),
            peak_candidate_count as f64,
        ),
        (
            "estimated_peak_pool_payload_bytes".into(),
            "bytes".into(),
            peak_verified_pool_size as f64 * mean_observed_payload_bytes,
        ),
    ];
    if let Some(memory) = process_memory_sample() {
        rows.push((
            "process_rss_current_bytes".into(),
            "bytes".into(),
            memory.current_rss_bytes as f64,
        ));
        rows.push((
            "process_rss_high_water_bytes".into(),
            "bytes".into(),
            memory.high_water_rss_bytes as f64,
        ));
    }
    rows
}

#[derive(Debug, Clone, Copy)]
struct ProcessMemorySample {
    current_rss_bytes: u64,
    high_water_rss_bytes: u64,
}

fn process_memory_sample() -> Option<ProcessMemorySample> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let mut current = None;
    let mut high_water = None;
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("VmRSS:") {
            current = parse_proc_status_kib(value);
        } else if let Some(value) = line.strip_prefix("VmHWM:") {
            high_water = parse_proc_status_kib(value);
        }
    }
    Some(ProcessMemorySample {
        current_rss_bytes: current? * 1024,
        high_water_rss_bytes: high_water.unwrap_or(current?) * 1024,
    })
}

fn parse_proc_status_kib(value: &str) -> Option<u64> {
    value
        .split_whitespace()
        .next()
        .and_then(|raw| raw.parse::<u64>().ok())
}

fn rate_per_second(count: usize, seconds: f64) -> f64 {
    if seconds > 0.0 {
        count as f64 / seconds
    } else {
        0.0
    }
}

fn verifier_worker_saturation(snapshot: &VerifierQueueSnapshot) -> f64 {
    if snapshot.workers == 0 {
        0.0
    } else {
        (snapshot.max_active as f64 / snapshot.workers as f64).min(1.0)
    }
}

fn step_stage(step_id: &str) -> &str {
    step_id.split('-').next().unwrap_or(step_id)
}

fn csv_escape(value: &str) -> String {
    if value.contains([',', '"', '\n']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

fn observed_claims(run: &HarnessRunDescriptor, records: &LifecycleRecords) -> Vec<ClaimBoundary> {
    let prepared = prepared_ok_count(records) > 0;
    let submitted = submitted_ok_count(records) > 0;
    let opened = records
        .openings
        .iter()
        .any(|record| record.result == "opened-valid");
    let opened_payload_diagnostic = records
        .opened_payload_diagnostics
        .iter()
        .any(|record| record.phase == "before-confirmation");
    let filtered = records.filtering.iter().any(|record| {
        !record.confirmed_artifacts.is_empty() && record.pool_size_after < record.pool_size_before
    });
    let reorg_observed = records
        .events
        .iter()
        .any(|record| record.event_kind == "reorg");
    let encrypted_candidates = !records.inclusion_candidates.is_empty();
    let inclusions = !records.inclusions.is_empty();
    let projected_blocks = !records.blocks.is_empty() && !records.account_state.is_empty();

    vec![
        ClaimBoundary {
            claim: "Client-path encrypted transaction admission".into(),
            evidence_label: if prepared && submitted {
                format!("observed:{}:{}", run.scenario, run.chain_backend)
            } else {
                format!("not-claimed:{}:{}", run.scenario, run.chain_backend)
            },
            limitation: "claim is limited to restricted diagnostic lifecycle stages in txs.jsonl and witnesses.jsonl"
                .into(),
        },
        ClaimBoundary {
            claim: "Encrypted inclusion-candidate builder selection".into(),
            evidence_label: if encrypted_candidates && inclusions {
                format!("observed:{}:encrypted-candidates", run.scenario)
            } else {
                "not-claimed".into()
            },
            limitation:
                "local builder policy consumes only builder-visible simulation artifacts and is not a real builder integration"
                    .into(),
        },
        ClaimBoundary {
            claim: "Local synthetic nonce projection".into(),
            evidence_label: if projected_blocks {
                run.confirmation_source.clone()
            } else {
                "not-claimed".into()
            },
            limitation:
                "local projection is nonce-only synthetic state update, not full EVM execution or exact gas accounting"
                    .into(),
        },
        ClaimBoundary {
            claim: "ECIES opening diagnostic payload".into(),
            evidence_label: if opened && opened_payload_diagnostic {
                "observed-local-ecies-opening-diagnostic".into()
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
            claim: "Local stream reorg handling".into(),
            evidence_label: if reorg_observed {
                run.confirmation_source.clone()
            } else {
                "out-of-scope".into()
            },
            limitation:
                "local reorg experiments use injected synthetic chain events; live backend reorg evidence requires a backend-specific event source"
                    .into(),
        },
        ClaimBoundary {
            claim: "Proof evidence".into(),
            evidence_label: zk_evidence_label(run),
            limitation: match run.calibration_model.as_deref() {
                Some("modeled-queue") => {
                    "modeled-queue is deterministic calibrated verifier-pressure evidence, not wall-clock verifier timing".into()
                }
                Some("proof-corpus-replay") => {
                    "proof-corpus-replay anchors verifier cost with sampled manifest-bound corpus proofs, not per-workload matching proofs".into()
                }
                _ => {
                    "insecure-native and SP1 compressed modes are not admission-grade custom-circuit ZK evidence".into()
                }
            },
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

fn dirty_worktree() -> bool {
    if cfg!(test) || TEST_CLEAN_PROVENANCE.load(Ordering::SeqCst) {
        return false;
    }
    git_output(&["status", "--porcelain"])
        .map(|out| !out.trim().is_empty())
        .unwrap_or(true)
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
    if cfg!(feature = "reth") {
        flags.push("reth".into());
    }
    if cfg!(feature = "sp1") {
        flags.push("sp1".into());
    }
    flags
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_run() -> HarnessRunDescriptor {
        let domain = ghostpool_primitives::DomainBinding::local();
        let manifest = ghostpool_proof_types::ProofBackendManifest::insecure_fixture();
        HarnessRunDescriptor {
            run_id: "artifact-test".into(),
            scenario: "local-stream".into(),
            profile: "evidence".into(),
            artifact_mode: "full".into(),
            workload: "stream-duration:0".into(),
            stream_config: Some(HarnessStreamConfigRecord {
                blocks: 1,
                txs_per_block: 0,
                builder_capacity: 0,
                max_in_flight_per_user: 1,
                inclusion_policy: "fifo".into(),
                clock: "virtual".into(),
                block_time_secs: 12,
                block_time_ms: 12_000,
                state_projection: "nonce-only".into(),
                opening_policy: "none".into(),
                anchor_confirmations: 0,
                base_fee_policy: "constant".into(),
                seed: 0,
                arrival_model: None,
                arrival_rate_tps: None,
                workload_mix: None,
                verify_workers: None,
                max_pool_size: None,
            }),
            chain_backend: "local-synthetic".into(),
            chain_backend_kind: ChainBackendKind::LocalSynthetic,
            backend_capabilities: BackendCapabilities::local_synthetic(),
            event_source: "local-synthetic".into(),
            tx_source: "generated".into(),
            prover_mode: "fixture".into(),
            verifier_mode: "fixture".into(),
            proof_backend: "insecure-native".into(),
            calibration_model: None,
            calibration_source: None,
            proof_corpus_hash: None,
            proof_corpus_manifest_hash: None,
            proof_corpus_size: None,
            proof_corpus_sampling: None,
            proof_corpus_binding: None,
            opening_source: "none".into(),
            confirmation_source: "local-synthetic".into(),
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            admission_domain_id: domain.admission_domain_id,
            proof_manifest_hash: manifest.manifest_hash(),
            proof_backend_kind: manifest.backend_kind,
            proof_mode: manifest.proof_mode,
            commitment_suite_id: manifest.commitment_suite_id,
            nullifier_h2c_suite_id: manifest.nullifier_h2c_suite_id,
            encryption_binding_suite_id: manifest.encryption_binding_suite_id,
            users: Vec::new(),
        }
    }

    fn test_metric(run_id: &str) -> MetricRecord {
        MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: run_id.into(),
            name: "runs".into(),
            unit: "count".into(),
            value: 1.0,
            dimensions: BTreeMap::new(),
        }
    }

    fn test_tx_record(stage: &str, status: &str) -> TxLifecycleRecord {
        TxLifecycleRecord {
            privacy_class: "restricted-diagnostic".into(),
            stage: stage.into(),
            status: status.into(),
            user_label: "user-0".into(),
            tx_source: "generated-eip1559".into(),
            sender: Address::repeat_byte(0x11),
            nonce: 7,
            nullifier: NullifierIndex::from_raw(B256::repeat_byte(0x12)),
            tx_commit: TxCommit::from_raw(B256::repeat_byte(0x13)),
            anchor: ChainAnchor::new(
                B256::repeat_byte(0x14),
                6,
                B256::repeat_byte(0x15),
                U256::from(1),
            ),
            payload_commitment: PayloadCommitment::from_raw(B256::repeat_byte(0x16)),
            ciphertext_commitment: CiphertextCommitment::from_raw(B256::repeat_byte(0x17)),
            signed_tx_len: 123,
            ciphertext_len: 45,
            ciphertext_hash: B256::repeat_byte(0x18),
            encryption_label: "test".into(),
            encryption_randomness: "test".into(),
        }
    }

    fn test_replay_expectation() -> ReplayEnvelopeExpectation {
        let tx = test_tx_record("prepared", "ok");
        ReplayEnvelopeExpectation {
            nullifier: tx.nullifier,
            tx_commit: tx.tx_commit,
            payload_commitment: tx.payload_commitment,
            ciphertext_commitment: tx.ciphertext_commitment,
            ciphertext_len: tx.ciphertext_len,
            ciphertext_hash: tx.ciphertext_hash,
            encryption_label: tx.encryption_label,
            encryption_randomness: tx.encryption_randomness,
            encryption_epoch: "harness-local-epoch-1".into(),
            encryption_seed: 0,
        }
    }

    fn test_witness_report(anchor: ChainAnchor, chain_id: u64) -> WitnessProviderReport {
        WitnessProviderReport {
            provider_kind: ghostpool_client::WitnessProviderKind::JsonRpc,
            exact_block_hash: anchor.block_hash,
            chain_id,
            address_disclosed: true,
            nonce_disclosed: true,
            remote_endpoint_used: true,
            disclosure: "json-rpc test witness".into(),
        }
    }

    fn test_prover_report() -> ProverReport {
        let manifest = ghostpool_proof_types::ProofBackendManifest::insecure_fixture();
        ProverReport {
            backend_kind: manifest.backend_kind.clone(),
            proof_mode: manifest.proof_mode.clone(),
            manifest_hash: manifest.manifest_hash(),
            protocol_hash: manifest.protocol_hash().unwrap(),
            public_input_hash: B256::repeat_byte(0x99),
            proof_size_bytes: 64,
            proving_time: Duration::from_nanos(1),
            privacy_profile: ghostpool_prover::ProverPrivacyProfile {
                local_prover: true,
                remote_witness_disclosure: false,
                witness_disclosure: "local test prover".into(),
            },
            warnings: Vec::new(),
        }
    }

    fn test_leaf_inputs(
        manifest: &ghostpool_proof_types::ProofBackendManifest,
        sample: usize,
    ) -> ghostpool_primitives::LeafPublicInputs {
        let byte = sample.saturating_add(1).min(u8::MAX as usize) as u8;
        ghostpool_primitives::LeafPublicInputs::new(
            NullifierIndex::from_raw(B256::repeat_byte(byte)),
            PayloadCommitment::from_raw(B256::repeat_byte(byte + 1)),
            CiphertextCommitment::from_raw(B256::repeat_byte(byte + 2)),
            ghostpool_primitives::PublicMetaCommitment::from_raw(B256::repeat_byte(byte + 3)),
            TxCommit::from_raw(B256::repeat_byte(byte + 4)),
            ChainAnchor::new(
                B256::repeat_byte(byte + 5),
                sample as u64 + 1,
                B256::repeat_byte(byte + 6),
                U256::from(sample as u64 + 7),
            ),
            1,
            manifest.protocol_hash().unwrap(),
            1,
        )
    }

    fn test_proof_corpus_entry(sample: usize) -> ProofCorpusEntry {
        let manifest = ghostpool_proof_types::ProofBackendManifest::insecure_fixture();
        let inputs = test_leaf_inputs(&manifest, sample);
        let proof = ghostpool_verifier_backends::fixtures::make_insecure_leaf_proof_with_manifest(
            &manifest, &inputs,
        )
        .unwrap();
        ProofCorpusEntry::new(sample, &manifest, proof, inputs).unwrap()
    }

    #[test]
    fn summary_recorder_drops_restricted_rows_but_keeps_aggregates() {
        let recorder = LifecycleRecorder::summary_mode();
        recorder.record_tx(test_tx_record("prepared", "ok"));
        recorder.record_tx(test_tx_record("submitted", "ok"));
        recorder.record_scheduler(SchedulerDecisionRecord {
            privacy_class: "restricted-diagnostic".into(),
            block_number: 7,
            slot: 0,
            user_label: "user-0".into(),
            address: Address::repeat_byte(0x11),
            decision: "selected".into(),
            reason: "selected".into(),
            anchor_block_number: 6,
            anchor_block_hash: B256::repeat_byte(0x14),
            anchor_nonce: 7,
            pending_count: 0,
        });

        let records = recorder.snapshot();
        assert!(records.txs.is_empty());
        assert!(records.scheduler.is_empty());
        assert_eq!(records.aggregates.tx_records, 2);

        let counts = count_reconciliation(&records);
        assert_eq!(counts.prepared, 1);
        assert_eq!(counts.submitted, 1);

        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 1,
            reports: vec![ScenarioReport {
                scenario: "local-stream".into(),
                workload: "stream-duration:1".into(),
                status: "completed".into(),
                steps: Vec::new(),
            }],
        };
        let metrics = build_metrics(&test_run(), &summary, &records);
        assert!(metrics.iter().any(|metric| {
            metric.name == "prepared" && metric.unit == "count" && metric.value == 1.0
        }));
        assert!(metrics.iter().any(|metric| {
            metric.name == "signed_tx_bytes_count" && metric.unit == "bytes" && metric.value == 1.0
        }));
    }

    #[test]
    fn rejection_reason_class_sanitizes_adversarial_errors() {
        assert_eq!(
            rejection_reason_class("opened-invalid-payload-commitment"),
            "invalid-opening"
        );
        assert_eq!(
            rejection_reason_class("public fee cap below anchor base fee: max fee 9 < base fee 10"),
            "forged-underpriced"
        );
        assert_eq!(
            rejection_reason_class("client error: witness rejected: fee cap below base fee"),
            "honest-underpriced"
        );
        assert_eq!(
            rejection_reason_class("proof verification failed: invalid fixture proof"),
            "invalid-proof"
        );
        assert_eq!(
            rejection_reason_class("stale or non-canonical leaf anchor"),
            "stale-anchor"
        );
    }

    #[test]
    fn metrics_records_run_counts() {
        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 1,
            reports: vec![ScenarioReport {
                scenario: "local-stream".into(),
                workload: "stream-duration:1".into(),
                status: "completed".into(),
                steps: vec![StepMeasurement::ok(
                    "prepare-0-0",
                    "prepare",
                    Duration::from_nanos(10),
                )],
            }],
        };
        let mut records = LifecycleRecords::default();
        records.blocks.push(BlockLifecycleRecord {
            privacy_class: "stream-metrics".into(),
            block_number: 1,
            block_hash: B256::ZERO,
            parent_hash: B256::ZERO,
            state_root: B256::ZERO,
            timestamp: 12,
            base_fee_per_gas: U256::from(1),
            scheduled_count: 2,
            prepared_count: 2,
            submitted_count: 2,
            opened_count: 0,
            candidate_count: 2,
            included_count: 1,
            confirmed_count: 1,
            pool_size_after: 1,
            projection_mode: "nonce-only".into(),
        });
        records.pool_metrics.push(PoolMetricsRecord {
            privacy_class: "stream-metrics".into(),
            block_number: 1,
            verified_count: 2,
            candidate_count: 2,
            opened_valid_count: 0,
            confirmed_applied_count: 1,
            rejected_count: 0,
            expired_count: 0,
            replacement_count: 0,
            verifier_queue: Some(VerifierQueueSnapshot {
                evidence_kind: "measured-wall-clock".into(),
                workers: 1,
                submitted: 2,
                completed: 2,
                queued_current: 0,
                active_current: 0,
                max_queued: 1,
                max_active: 1,
                total_queue_wait_ns: 100,
                total_service_ns: 200,
                last_queue_wait_ns: 100,
                last_service_ns: 200,
            }),
        });
        records.verifier_queue.push(VerifierQueueRecord {
            privacy_class: "stream-metrics".into(),
            evidence_kind: "measured-wall-clock".into(),
            block_number: 1,
            sequence: 0,
            workers: 1,
            queued_at_arrival: 1,
            active_at_start: 1,
            queue_wait_ns: 10,
            service_ns: 40,
        });
        records.verifier_queue.push(VerifierQueueRecord {
            privacy_class: "stream-metrics".into(),
            evidence_kind: "measured-wall-clock".into(),
            block_number: 1,
            sequence: 1,
            workers: 1,
            queued_at_arrival: 2,
            active_at_start: 1,
            queue_wait_ns: 30,
            service_ns: 60,
        });

        let mut run = test_run();
        run.stream_config.as_mut().unwrap().verify_workers = Some(1);
        let metrics = build_metrics(&run, &summary, &records);

        assert!(metrics.iter().any(|metric| metric.name == "runs"));
        assert!(metrics.iter().any(|metric| {
            metric.name == "configured_verifier_queue_depth_estimate_max" && metric.value == 1.0
        }));
        assert!(metrics.iter().any(|metric| {
            metric.name == "configured_worker_saturation_estimate_max" && metric.value == 1.0
        }));
        assert!(metrics.iter().any(|metric| {
            metric.name == "verifier_queue_depth_max"
                && metric.value == 1.0
                && metric
                    .dimensions
                    .get("queue_evidence_kind")
                    .is_some_and(|kind| kind == "measured-wall-clock")
        }));
        assert!(metrics.iter().any(|metric| {
            metric.name == "verifier_worker_saturation_max" && metric.value == 1.0
        }));
        assert!(
            metrics
                .iter()
                .any(|metric| { metric.name == "verifier_completed_final" && metric.value == 2.0 })
        );
        assert!(
            metrics.iter().any(|metric| {
                metric.name == "verifier_queue_wait_count" && metric.value == 2.0
            })
        );
        assert!(
            metrics
                .iter()
                .any(|metric| { metric.name == "verifier_queue_wait_max" && metric.value == 30.0 })
        );
        assert!(
            metrics.iter().any(|metric| {
                metric.name == "verifier_service_time_count" && metric.value == 2.0
            })
        );
        assert!(
            metrics.iter().any(|metric| {
                metric.name == "verifier_queue_measurements" && metric.value == 2.0
            })
        );
        assert!(metrics.iter().any(|metric| {
            metric.name == "stage_latency_count"
                && metric
                    .dimensions
                    .get("stage")
                    .is_some_and(|stage| stage == "prepare")
        }));
        assert!(
            metrics
                .iter()
                .any(|metric| metric.name == "peak_verified_pool_size" && metric.value == 2.0)
        );
        assert!(
            metrics
                .iter()
                .all(|metric| metric.privacy_class == "aggregate")
        );
    }

    #[test]
    fn claims_fixture_proof_cost_is_not_zk_evidence() {
        let claims = structured_claims(&test_run(), &LifecycleRecords::default());

        assert_eq!(claims.zk_evidence_label, "fixture-or-reference-only");
        assert!(
            claims
                .unsupported_claims
                .iter()
                .any(|claim| claim == "production-admission ZK proof cost")
        );
    }

    #[test]
    fn claims_sp1_compressed_limits_admission_and_zk_privacy_claims() {
        let mut run = test_run();
        run.proof_backend = "sp1-compressed".into();
        run.proof_backend_kind = ProofBackendKind::Sp1;
        run.proof_mode = ProofMode::Sp1Compressed;
        run.prover_mode = "real".into();

        let claims = structured_claims(&run, &LifecycleRecords::default());

        assert_eq!(claims.zk_evidence_label, "sp1-compressed");
        assert!(
            claims
                .unsupported_claims
                .iter()
                .any(|claim| claim == "zero-knowledge privacy from compressed SP1 proof evidence")
        );
        assert!(
            claims
                .limitations
                .iter()
                .any(|limitation| limitation.contains("not admission-grade"))
        );
    }

    #[test]
    fn count_gate_allows_retention_synthetic_batch_artifacts_only_for_retention() {
        let counts = CountReconciliation {
            prepared: 1,
            submitted: 1,
            candidate_records: 1,
            selected_candidates: 1,
            inclusions: 1,
            confirmed_artifacts: 3,
            filtering_records: 1,
            errors: 0,
        };

        let mut run = test_run();
        assert!(!count_gate_ok(&run, &counts));
        run.scenario = "retention".into();
        assert!(count_gate_ok(&run, &counts));
    }

    #[test]
    fn count_gate_allows_reth_live_prepare_only_without_submission() {
        let mut run = test_run();
        run.scenario = "reth-live-prepare".into();
        let counts = CountReconciliation {
            prepared: 1,
            submitted: 0,
            candidate_records: 0,
            selected_candidates: 0,
            inclusions: 0,
            confirmed_artifacts: 0,
            filtering_records: 0,
            errors: 0,
        };

        assert!(count_gate_ok(&run, &counts));

        let mut with_submission = counts.clone();
        with_submission.submitted = 1;
        assert!(!count_gate_ok(&run, &with_submission));
    }

    #[test]
    fn boundary_audit_accepts_empty_builder_surface() {
        let violations = boundary_audit(&LifecycleRecords::default());

        assert!(violations.is_empty());
    }

    #[test]
    fn validation_accepts_calibration_without_stream_seed() {
        let mut run = test_run();
        run.scenario = "verifier-calibration".into();
        run.workload = "calibration".into();
        run.stream_config = None;
        let records = LifecycleRecords::default();
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: manifest.run.run_id.clone(),
            name: "runs".into(),
            unit: "count".into(),
            value: 1.0,
            dimensions: BTreeMap::new(),
        }];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let reproducibility = report
            .gates
            .iter()
            .find(|gate| gate.gate == "reproducibility")
            .unwrap();

        assert_eq!(reproducibility.status, ValidationStatus::Pass);
        assert!(report.paper_usable);
    }

    #[test]
    fn validation_rejects_dirty_worktree_as_paper_usable_provenance() {
        let mut run = test_run();
        run.scenario = "verifier-calibration".into();
        run.workload = "calibration".into();
        run.stream_config = None;
        let records = LifecycleRecords::default();
        let mut manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        manifest.dirty_worktree = true;
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: manifest.run.run_id.clone(),
            name: "runs".into(),
            unit: "count".into(),
            value: 1.0,
            dimensions: BTreeMap::new(),
        }];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let provenance = report
            .gates
            .iter()
            .find(|gate| gate.gate == "provenance")
            .unwrap();

        assert_eq!(provenance.status, ValidationStatus::Fail);
        assert!(provenance.details.contains("dirty worktree"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_rejects_reth_live_without_observed_events() {
        let mut run = test_run();
        run.scenario = "reth-live".into();
        run.workload = "reth-live:canonical-header-observation:blocks-1".into();
        run.stream_config = None;
        run.chain_backend = "reth".into();
        run.chain_backend_kind = ChainBackendKind::Reth;
        run.backend_capabilities = BackendCapabilities {
            chain_events: true,
            exact_block_witnesses: false,
            live_submission_transport: false,
            local_projection_appender: false,
            confirmed_nullifier_events: false,
        };
        run.event_source = "reth-live".into();
        run.confirmation_source = "reth-canonical-header-observation".into();
        let records = LifecycleRecords::default();
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let report = validate_bundle(
            &manifest,
            &records,
            &[test_metric(&manifest.run.run_id)],
            &claims,
            Vec::new(),
        );
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("reth-live bundle has no observed canonical Reth events")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_accepts_reth_live_prepare_only_bundle() {
        let mut run = test_run();
        run.scenario = "reth-live-prepare".into();
        run.workload =
            "reth-live:canonical-header-observation+exact-witness-prepare:blocks-1".into();
        run.stream_config = None;
        run.chain_backend = "reth".into();
        run.chain_backend_kind = ChainBackendKind::Reth;
        run.backend_capabilities = BackendCapabilities {
            chain_events: true,
            exact_block_witnesses: true,
            live_submission_transport: false,
            local_projection_appender: false,
            confirmed_nullifier_events: false,
        };
        run.event_source = "reth-live".into();
        run.tx_source = "generated".into();
        run.confirmation_source = "reth-canonical-header-observation".into();

        let mut tx = test_tx_record("prepared", "ok");
        tx.user_label = "reth-live-user-0".into();
        tx.tx_source = "reth-live-generated-eip1559".into();
        run.users.push(HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: tx.user_label.clone(),
            address: tx.sender,
            tx_source: tx.tx_source.clone(),
            nonce_plan: format!("operator-nonce:{}", tx.nonce),
        });

        let mut records = LifecycleRecords::default();
        records.events.push(ChainEventRecord {
            event_kind: "new-block".into(),
            source: "reth".into(),
            cursor: "event-0".into(),
            observed_at_unix_ms: 1,
            block_number: tx.anchor.block_number,
            block_hash: tx.anchor.block_hash,
            parent_hash: B256::repeat_byte(0x10),
            state_root: tx.anchor.state_root,
            timestamp: 1,
            base_fee_per_gas: tx.anchor.base_fee_per_gas,
            confirmed_nullifier_count: 0,
            confirmed_nullifiers: Vec::new(),
            confirmed_artifacts: Vec::new(),
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        });
        records.txs.push(tx.clone());
        records.witnesses.push(WitnessLifecycleRecord {
            privacy_class: "restricted-diagnostic".into(),
            user_label: tx.user_label.clone(),
            nullifier: tx.nullifier,
            witness_report: test_witness_report(tx.anchor, run.chain_id),
            prover_report: test_prover_report(),
        });
        records
            .replay_inputs
            .push(ReplayInputRecord::from_account_proof(
                &tx.user_label,
                &tx.tx_source,
                tx.sender,
                tx.nonce,
                tx.anchor,
                &vec![0xAB; tx.signed_tx_len],
                AccountProofWitness {
                    account_rlp: Some(vec![0x80]),
                    proof_nodes: vec![alloy_primitives::Bytes::from_static(b"proof")],
                },
                test_witness_report(tx.anchor, run.chain_id),
                test_replay_expectation(),
            ));
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let report = validate_bundle(
            &manifest,
            &records,
            &[test_metric(&manifest.run.run_id)],
            &claims,
            Vec::new(),
        );

        assert_eq!(report.status, "pass");
        assert!(report.paper_usable);
        assert_eq!(report.count_reconciliation.prepared, 1);
        assert_eq!(report.count_reconciliation.submitted, 0);
    }

    #[test]
    fn validation_accepts_reth_live_submit_bundle_with_operator_lifecycle_evidence() {
        let mut run = test_run();
        run.scenario = "reth-live-submit".into();
        run.workload = "reth-live:operator-submit-include-confirm:test".into();
        run.stream_config = None;
        run.chain_backend = "reth".into();
        run.chain_backend_kind = ChainBackendKind::Reth;
        run.backend_capabilities = BackendCapabilities {
            chain_events: true,
            exact_block_witnesses: true,
            live_submission_transport: true,
            local_projection_appender: false,
            confirmed_nullifier_events: true,
        };
        run.event_source = "reth-live".into();
        run.tx_source = "reth-live-generated-eip1559".into();
        run.confirmation_source = "reth-live-submit".into();

        let mut prepared = test_tx_record("prepared", "ok");
        prepared.user_label = "reth-live-user-0".into();
        prepared.tx_source = run.tx_source.clone();
        let mut submitted = prepared.clone();
        submitted.stage = "submitted".into();
        run.users.push(HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: prepared.user_label.clone(),
            address: prepared.sender,
            tx_source: prepared.tx_source.clone(),
            nonce_plan: format!("operator-nonce:{}", prepared.nonce),
        });

        let domain = ghostpool_primitives::DomainBinding::new(run.chain_id);
        let confirmed_artifact = ConfirmedNullifierArtifact::encrypted_envelope(
            &domain,
            run.commitment_suite_id.clone(),
            run.nullifier_h2c_suite_id.clone(),
            prepared.nullifier,
            Some(B256::repeat_byte(0x55)),
            Some(prepared.tx_commit),
        );
        let block_number = prepared.anchor.block_number + 1;
        let block_hash = B256::repeat_byte(0x56);
        let mut records = LifecycleRecords::default();
        records.events.push(ChainEventRecord {
            event_kind: "new-block".into(),
            source: "reth".into(),
            cursor: "event-0".into(),
            observed_at_unix_ms: 1,
            block_number,
            block_hash,
            parent_hash: prepared.anchor.block_hash,
            state_root: B256::repeat_byte(0x57),
            timestamp: 2,
            base_fee_per_gas: prepared.anchor.base_fee_per_gas,
            confirmed_nullifier_count: 1,
            confirmed_nullifiers: vec![prepared.nullifier],
            confirmed_artifacts: vec![confirmed_artifact.clone()],
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        });
        records.txs.push(prepared.clone());
        records.txs.push(submitted);
        records.witnesses.push(WitnessLifecycleRecord {
            privacy_class: "restricted-diagnostic".into(),
            user_label: prepared.user_label.clone(),
            nullifier: prepared.nullifier,
            witness_report: test_witness_report(prepared.anchor, run.chain_id),
            prover_report: test_prover_report(),
        });
        records
            .replay_inputs
            .push(ReplayInputRecord::from_account_proof(
                &prepared.user_label,
                &prepared.tx_source,
                prepared.sender,
                prepared.nonce,
                prepared.anchor,
                &vec![0xAB; prepared.signed_tx_len],
                AccountProofWitness {
                    account_rlp: Some(vec![0x80]),
                    proof_nodes: vec![alloy_primitives::Bytes::from_static(b"proof")],
                },
                test_witness_report(prepared.anchor, run.chain_id),
                test_replay_expectation(),
            ));
        records.inclusion_candidates.push(InclusionCandidateRecord {
            privacy_class: "builder-visible-simulation".into(),
            block_number,
            nullifier: prepared.nullifier,
            tx_commit: prepared.tx_commit,
            ciphertext_commitment: prepared.ciphertext_commitment,
            payload_commitment: prepared.payload_commitment,
            anchor_block_number: prepared.anchor.block_number,
            anchor_block_hash: prepared.anchor.block_hash,
            gas_limit: 21_000,
            max_fee_per_gas: U256::from(1),
            max_priority_fee_per_gas: U256::from(1),
            candidate_sequence: 0,
            candidate_status: "selected".into(),
            filter_reason: None,
        });
        records.inclusions.push(InclusionRecord {
            privacy_class: "builder-visible-simulation".into(),
            block_number,
            block_hash,
            nullifier: prepared.nullifier,
            tx_commit: prepared.tx_commit,
            ciphertext_commitment: prepared.ciphertext_commitment,
            inclusion_policy: "reth-live-submit".into(),
            confirmation_artifact_hash: confirmed_artifact.artifact_hash(),
        });
        records.filtering.push(FilteringRecord {
            privacy_class: "stream-metrics".into(),
            source: "reth-live-submit".into(),
            confirmation_block_number: block_number,
            confirmation_block_hash: block_hash,
            confirmed_artifacts: vec![confirmed_artifact],
            candidate_count_before: 1,
            candidate_count_after: 0,
            pool_size_before: 1,
            pool_size_after: 0,
        });
        records.live_submission_source = Some(RethLiveSubmitSourceRecord {
            privacy_class: "aggregate".into(),
            source_kind: "operator-reth-live-submit".into(),
            chain_id: run.chain_id,
            event_source: run.event_source.clone(),
            tx_source: run.tx_source.clone(),
            sidecar_run_id: "operator-e10-live-submit-test".into(),
            source_commit: "test-sidecar-commit".into(),
            source_command_hash: B256::repeat_byte(0x60),
            operator_transcript_hash: B256::repeat_byte(0x61),
            evidence_records_hash: B256::ZERO,
            reth_database_fingerprint: "reth-db:test-fingerprint".into(),
            witness_rpc_fingerprint: "witness-rpc:test-fingerprint".into(),
            submission_endpoint_fingerprint: "submission:test-fingerprint".into(),
            capture_start_block: block_number,
            capture_start_block_hash: block_hash,
            capture_end_block: block_number,
            capture_end_block_hash: block_hash,
            captured_at_unix_ms: 1,
            capture_duration_ms: 1,
            reth_node_label: "test-reth-node".into(),
            witness_provider_label: "test-json-rpc-witness".into(),
            submission_transport: "live-sidecar".into(),
            inclusion_observer: "reth-canonical-chain".into(),
            confirmation_observer: "confirmed-nullifier-event".into(),
            exact_block_witnesses: true,
            live_submission_transport: true,
            confirmed_nullifier_events: true,
            operator_notes: None,
        });
        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 1,
            reports: vec![ScenarioReport {
                scenario: "reth-live-submit".into(),
                workload: run.workload.clone(),
                status: "completed".into(),
                steps: RETH_LIVE_SUBMIT_STEP_IDS
                    .iter()
                    .enumerate()
                    .map(|(index, step)| StepMeasurement {
                        step_id: (*step).into(),
                        label: (*step).into(),
                        started_at_unix_ms: Some(index as u128 + 1),
                        ended_at_unix_ms: Some(index as u128 + 2),
                        elapsed_ns: 1,
                        status: "ok".into(),
                    })
                    .collect(),
            }],
        };
        let evidence_records_hash =
            reth_live_submit_evidence_records_hash(&run.users, &summary.reports[0].steps, &records);
        records
            .live_submission_source
            .as_mut()
            .unwrap()
            .evidence_records_hash = evidence_records_hash;
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let metrics = build_metrics(&manifest.run, &summary, &records);
        let claims = structured_claims(&manifest.run, &records);
        let report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &records,
            &metrics,
            &claims,
            Vec::new(),
        );

        assert_eq!(report.status, "pass");
        assert!(report.paper_usable);
        assert_eq!(report.count_reconciliation.submitted, 1);
        assert_eq!(claims.chain_evidence_label, "reth-live-submit");

        let mut drifted_source_records = records.clone();
        drifted_source_records
            .live_submission_source
            .as_mut()
            .unwrap()
            .capture_end_block += 1;
        let drifted_metrics = build_metrics(&manifest.run, &summary, &drifted_source_records);
        let drifted_claims = structured_claims(&manifest.run, &drifted_source_records);
        let drifted_report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &drifted_source_records,
            &drifted_metrics,
            &drifted_claims,
            Vec::new(),
        );
        let consistency = drifted_report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();
        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("capture end"));

        let mut sparse_source_records = records.clone();
        let mut sparse_end = sparse_source_records.events[0].clone();
        sparse_end.block_number += 2;
        sparse_end.block_hash = B256::with_last_byte(3);
        sparse_source_records.events.push(sparse_end);
        {
            let source = sparse_source_records
                .live_submission_source
                .as_mut()
                .unwrap();
            source.capture_end_block += 2;
            source.capture_end_block_hash = B256::with_last_byte(3);
        }
        let sparse_metrics = build_metrics(&manifest.run, &summary, &sparse_source_records);
        let sparse_claims = structured_claims(&manifest.run, &sparse_source_records);
        let sparse_report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &sparse_source_records,
            &sparse_metrics,
            &sparse_claims,
            Vec::new(),
        );
        let sparse_consistency = sparse_report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();
        assert_eq!(sparse_consistency.status, ValidationStatus::Fail);
        assert!(
            sparse_consistency
                .details
                .contains("capture range is not contiguous")
        );

        let mut unconfirmed_capture_end_records = records.clone();
        unconfirmed_capture_end_records.events[0].confirmed_nullifier_count = 0;
        unconfirmed_capture_end_records.events[0]
            .confirmed_nullifiers
            .clear();
        unconfirmed_capture_end_records.events[0]
            .confirmed_artifacts
            .clear();
        let unconfirmed_capture_end_metrics =
            build_metrics(&manifest.run, &summary, &unconfirmed_capture_end_records);
        let unconfirmed_capture_end_claims =
            structured_claims(&manifest.run, &unconfirmed_capture_end_records);
        let unconfirmed_capture_end_report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &unconfirmed_capture_end_records,
            &unconfirmed_capture_end_metrics,
            &unconfirmed_capture_end_claims,
            Vec::new(),
        );
        let unconfirmed_capture_end_consistency = unconfirmed_capture_end_report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();
        assert_eq!(
            unconfirmed_capture_end_consistency.status,
            ValidationStatus::Fail
        );
        assert!(
            unconfirmed_capture_end_consistency
                .details
                .contains("capture end block must be a confirmed-nullifier Reth event")
        );

        let mut zero_hash_source_records = records.clone();
        zero_hash_source_records
            .live_submission_source
            .as_mut()
            .unwrap()
            .source_command_hash = B256::ZERO;
        let zero_hash_metrics = build_metrics(&manifest.run, &summary, &zero_hash_source_records);
        let zero_hash_claims = structured_claims(&manifest.run, &zero_hash_source_records);
        let zero_hash_report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &zero_hash_source_records,
            &zero_hash_metrics,
            &zero_hash_claims,
            Vec::new(),
        );
        let consistency = zero_hash_report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();
        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("must be nonzero"));

        let mut hash_drift_records = records.clone();
        hash_drift_records
            .live_submission_source
            .as_mut()
            .unwrap()
            .evidence_records_hash = B256::repeat_byte(0x7e);
        let hash_drift_metrics = build_metrics(&manifest.run, &summary, &hash_drift_records);
        let hash_drift_claims = structured_claims(&manifest.run, &hash_drift_records);
        let hash_drift_report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &hash_drift_records,
            &hash_drift_metrics,
            &hash_drift_claims,
            Vec::new(),
        );
        let consistency = hash_drift_report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();
        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("evidence_records_hash"));

        let mut zero_latency_summary = summary.clone();
        zero_latency_summary.reports[0].steps[0].elapsed_ns = 0;
        let zero_latency_metrics = build_metrics(&manifest.run, &zero_latency_summary, &records);
        let zero_latency_claims = structured_claims(&manifest.run, &records);
        let zero_latency_report = validate_bundle_with_summary(
            &manifest,
            Some(&zero_latency_summary),
            &records,
            &zero_latency_metrics,
            &zero_latency_claims,
            Vec::new(),
        );
        let consistency = zero_latency_report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();
        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("positive elapsed_ns"));

        let mut missing_timestamp_summary = summary.clone();
        missing_timestamp_summary.reports[0].steps[0].started_at_unix_ms = None;
        let missing_timestamp_metrics =
            build_metrics(&manifest.run, &missing_timestamp_summary, &records);
        let missing_timestamp_claims = structured_claims(&manifest.run, &records);
        let missing_timestamp_report = validate_bundle_with_summary(
            &manifest,
            Some(&missing_timestamp_summary),
            &records,
            &missing_timestamp_metrics,
            &missing_timestamp_claims,
            Vec::new(),
        );
        let consistency = missing_timestamp_report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();
        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("started_at_unix_ms"));

        let mut out_of_order_timestamp_summary = summary.clone();
        out_of_order_timestamp_summary.reports[0].steps[0].started_at_unix_ms = Some(10);
        out_of_order_timestamp_summary.reports[0].steps[0].ended_at_unix_ms = Some(11);
        out_of_order_timestamp_summary.reports[0].steps[1].started_at_unix_ms = Some(5);
        out_of_order_timestamp_summary.reports[0].steps[1].ended_at_unix_ms = Some(6);
        let out_of_order_timestamp_metrics =
            build_metrics(&manifest.run, &out_of_order_timestamp_summary, &records);
        let out_of_order_timestamp_claims = structured_claims(&manifest.run, &records);
        let out_of_order_timestamp_report = validate_bundle_with_summary(
            &manifest,
            Some(&out_of_order_timestamp_summary),
            &records,
            &out_of_order_timestamp_metrics,
            &out_of_order_timestamp_claims,
            Vec::new(),
        );
        let consistency = out_of_order_timestamp_report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();
        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("starts before the previous required step")
        );

        let mut missing_source_records = records;
        missing_source_records.live_submission_source = None;
        let missing_metrics = build_metrics(&manifest.run, &summary, &missing_source_records);
        let missing_claims = structured_claims(&manifest.run, &missing_source_records);
        let missing_report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &missing_source_records,
            &missing_metrics,
            &missing_claims,
            Vec::new(),
        );
        let consistency = missing_report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();
        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("evidence/live_submission_source.json")
        );
    }

    #[test]
    fn validation_consistency_gate_rejects_claim_manifest_drift() {
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let mut claims = structured_claims(&manifest.run, &records);
        claims.scenario = "wrong-scenario".into();
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("claims.scenario"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_structured_claim_label_drift() {
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let mut claims = structured_claims(&manifest.run, &records);
        claims.zk_evidence_label = "sp1-compressed".into();
        claims.unsupported_claims.clear();
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("structured claims do not match observed run/evidence labels")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_manifest_backend_label_drift() {
        let records = LifecycleRecords::default();
        let mut run = test_run();
        run.chain_backend = "pretend-chain".into();
        run.chain_backend_kind = ChainBackendKind::Reth;
        run.proof_backend = "mystery-prover".into();
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("unknown chain_backend pretend-chain")
        );
        assert!(consistency.details.contains(
            "manifest.run.chain_backend pretend-chain does not match chain_backend_kind reth"
        ));
        assert!(
            consistency
                .details
                .contains("unknown proof_backend mystery-prover")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_manifest_source_label_drift() {
        let records = LifecycleRecords::default();
        let mut run = test_run();
        run.opening_source = "mystery-opening".into();
        run.confirmation_source = "mystery-confirmation".into();
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("unknown opening_source mystery-opening")
        );
        assert!(
            consistency
                .details
                .contains("unknown confirmation_source mystery-confirmation")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_metric_label_drift() {
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![
            MetricRecord {
                privacy_class: "aggregate".into(),
                run_id: manifest.run.run_id.clone(),
                name: "custom_throughput".into(),
                unit: "transactions".into(),
                value: 1.0,
                dimensions: BTreeMap::new(),
            },
            MetricRecord {
                privacy_class: "restricted-diagnostic".into(),
                run_id: manifest.run.run_id.clone(),
                name: "custom_count".into(),
                unit: "count".into(),
                value: 1.0,
                dimensions: BTreeMap::new(),
            },
        ];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("metric custom_throughput has unknown unit transactions")
        );
        assert!(consistency.details.contains(
            "metric custom_count has privacy_class restricted-diagnostic, expected aggregate"
        ));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_summary_manifest_drift() {
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];
        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 1,
            reports: vec![ScenarioReport {
                scenario: "mempool-scale".into(),
                workload: manifest.run.workload.clone(),
                status: "completed".into(),
                steps: Vec::new(),
            }],
        };

        let report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &records,
            &metrics,
            &claims,
            Vec::new(),
        );
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("summary.reports[0].scenario"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_summary_step_status_drift() {
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let claims = structured_claims(&manifest.run, &records);
        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 0,
            reports: vec![ScenarioReport {
                scenario: manifest.run.scenario.clone(),
                workload: manifest.run.workload.clone(),
                status: "done".into(),
                steps: vec![StepMeasurement {
                    step_id: "prepare-0-0".into(),
                    label: "prepare".into(),
                    started_at_unix_ms: None,
                    ended_at_unix_ms: None,
                    elapsed_ns: 1,
                    status: "maybe".into(),
                }],
            }],
        };
        let metrics = build_metrics(&manifest.run, &summary, &records);

        let report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &records,
            &metrics,
            &claims,
            Vec::new(),
        );
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("summary.reports[0].status done is not a known summary report status")
        );
        assert!(
            consistency
                .details
                .contains("summary.reports[0].steps[0].status maybe is not a known step status")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_manifest_user_drift() {
        let records = LifecycleRecords::default();
        let mut run = test_run();
        run.users.push(HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: "user-0".into(),
            address: Address::repeat_byte(0x11),
            tx_source: "generated-eip1559".into(),
            nonce_plan: "anchor-account-state".into(),
        });
        run.users.push(HarnessUserManifest {
            privacy_class: "aggregate".into(),
            label: "user-0".into(),
            address: Address::repeat_byte(0x11),
            tx_source: "".into(),
            nonce_plan: "".into(),
        });
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("duplicate manifest user label user-0")
        );
        assert!(consistency.details.contains("has privacy_class aggregate"));
        assert!(consistency.details.contains("empty tx_source"));
        assert!(consistency.details.contains("empty nonce_plan"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_user_evidence_without_manifest_user() {
        let mut records = LifecycleRecords::default();
        records.txs.push(test_tx_record("prepared", "ok"));
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("user-scoped lifecycle evidence exists but manifest.run.users is empty")
        );
        assert!(
            consistency
                .details
                .contains("tx record references user user-0")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_invalid_tx_lifecycle_labels() {
        let mut run = test_run();
        run.users.push(HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: "user-0".into(),
            address: Address::repeat_byte(0x11),
            tx_source: "generated-eip1559".into(),
            nonce_plan: "anchor-account-state".into(),
        });
        let mut records = LifecycleRecords::default();
        records.txs.push(test_tx_record("broadcast", "ok"));
        records
            .txs
            .push(test_tx_record("prepared", "expected-failure"));
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("unknown tx lifecycle stage broadcast")
        );
        assert!(
            consistency
                .details
                .contains("invalid tx lifecycle status expected-failure for stage prepared")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_tx_source_manifest_drift() {
        let mut run = test_run();
        run.users.push(HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: "user-0".into(),
            address: Address::repeat_byte(0x11),
            tx_source: "generated-eip1559".into(),
            nonce_plan: "anchor-account-state".into(),
        });
        let mut tx = test_tx_record("prepared", "negative-control");
        tx.tx_source = "external-signer".into();
        let mut records = LifecycleRecords::default();
        records.txs.push(tx);
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("tx record for user-0 tx_source external-signer")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_witness_prover_report_drift() {
        let mut run = test_run();
        run.users.push(HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: "user-0".into(),
            address: Address::repeat_byte(0x11),
            tx_source: "generated-eip1559".into(),
            nonce_plan: "anchor-account-state".into(),
        });
        let tx = test_tx_record("prepared", "ok");
        let mut prover_report = test_prover_report();
        prover_report.backend_kind = ProofBackendKind::Native;
        prover_report.manifest_hash = B256::repeat_byte(0xAA);
        prover_report.privacy_profile.local_prover = false;
        prover_report.privacy_profile.remote_witness_disclosure = true;
        let mut witness_report = test_witness_report(tx.anchor, run.chain_id);
        witness_report.remote_endpoint_used = false;

        let mut records = LifecycleRecords::default();
        records.txs.push(tx.clone());
        records.witnesses.push(WitnessLifecycleRecord {
            privacy_class: "restricted-diagnostic".into(),
            user_label: tx.user_label.clone(),
            nullifier: tx.nullifier,
            witness_report,
            prover_report,
        });
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("prover backend Native does not match manifest Fixture")
        );
        assert!(consistency.details.contains("prover manifest_hash"));
        assert!(
            consistency
                .details
                .contains("prover report discloses remote witness material")
        );
        assert!(consistency.details.contains("JSON-RPC witness"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_calibration_label_drift() {
        let mut run = test_run();
        run.calibration_model = Some("proof-corpus-replay".into());
        run.calibration_source = Some("target/eval/proof-corpus.jsonl".into());
        run.proof_corpus_hash = Some("not-a-hash".into());
        run.proof_corpus_size = Some(0);
        run.proof_corpus_sampling = Some("random".into());
        run.proof_corpus_binding = Some("loose".into());
        let records = LifecycleRecords::default();
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains(
            "calibration_model proof-corpus-replay is set but neither prover_mode nor verifier_mode is calibrated"
        ));
        assert!(
            consistency
                .details
                .contains("proof_corpus_hash not-a-hash is not a valid B256")
        );
        assert!(
            consistency
                .details
                .contains("proof-corpus-replay requires nonzero proof_corpus_size")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_opening_diagnostic_drift() {
        let mut run = test_run();
        run.users.push(HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: "user-0".into(),
            address: Address::repeat_byte(0x11),
            tx_source: "generated-eip1559".into(),
            nonce_plan: "anchor-account-state".into(),
        });
        let tx = test_tx_record("prepared", "negative-control");
        let mut records = LifecycleRecords::default();
        records.openings.push(OpeningLifecycleRecord {
            privacy_class: "restricted-diagnostic".into(),
            user_label: "user-0".into(),
            nullifier: tx.nullifier,
            tx_commit: tx.tx_commit,
            scheme_id: 1,
            transcript_hash: B256::repeat_byte(0x31),
            result: "opened-invalid-ciphertext".into(),
            payload_len: Some(1),
        });
        records
            .opened_payload_diagnostics
            .push(OpenedPayloadDiagnosticRecord {
                privacy_class: "restricted-diagnostic".into(),
                phase: "before-confirmation".into(),
                nullifier: tx.nullifier,
                tx_commit: tx.tx_commit,
                payload_len: 1,
                payload_hash: B256::repeat_byte(0x32),
                anchor: tx.anchor,
                admitted_block_number: tx.anchor.block_number,
                opened_block_number: tx.anchor.block_number - 1,
            });
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("non-valid opening result opened-invalid-ciphertext")
        );
        assert!(
            consistency
                .details
                .contains("has no matching opened-valid opening record")
        );
        assert!(
            consistency
                .details
                .contains("opened at block 5 before admission block 6")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_error_artifact_drift() {
        let mut run = test_run();
        run.users.push(HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: "user-0".into(),
            address: Address::repeat_byte(0x11),
            tx_source: "generated-eip1559".into(),
            nonce_plan: "anchor-account-state".into(),
        });
        let mut records = LifecycleRecords::default();
        records.errors.push(ErrorRecord {
            privacy_class: "restricted-diagnostic".into(),
            block_number: 8,
            slot: 2,
            phase: "prove".into(),
            status: "mystery".into(),
            user_label: Some("missing-user".into()),
            reason: String::new(),
        });
        records.errors.push(ErrorRecord::new(
            9,
            3,
            "submit",
            "invariant-failure",
            Some("user-0".into()),
            "pool admission returned an unexpected error",
        ));
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("unknown error phase prove"));
        assert!(consistency.details.contains("unknown error status mystery"));
        assert!(consistency.details.contains("empty reason"));
        assert!(
            consistency
                .details
                .contains("error record references user missing-user")
        );
        assert!(consistency.details.contains("invariant failure in submit"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_count_metric_drift() {
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 1,
            reports: vec![ScenarioReport {
                scenario: manifest.run.scenario.clone(),
                workload: manifest.run.workload.clone(),
                status: "completed".into(),
                steps: Vec::new(),
            }],
        };
        let claims = structured_claims(&manifest.run, &records);
        let mut metrics = build_metrics(&manifest.run, &summary, &records);
        metrics
            .iter_mut()
            .find(|metric| metric.name == "prepared")
            .unwrap()
            .value = 1.0;

        let report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &records,
            &metrics,
            &claims,
            Vec::new(),
        );
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("metric prepared value 1 does not match evidence count 0")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_derived_metric_drift() {
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 1,
            reports: vec![ScenarioReport {
                scenario: manifest.run.scenario.clone(),
                workload: manifest.run.workload.clone(),
                status: "completed".into(),
                steps: Vec::new(),
            }],
        };
        let claims = structured_claims(&manifest.run, &records);
        let mut metrics = build_metrics(&manifest.run, &summary, &records);
        metrics
            .iter_mut()
            .find(|metric| metric.name == "throughput_window_block_seconds")
            .unwrap()
            .value = 13.0;

        let report = validate_bundle_with_summary(
            &manifest,
            Some(&summary),
            &records,
            &metrics,
            &claims,
            Vec::new(),
        );
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains(
            "metric throughput_window_block_seconds value 13 does not match derived evidence value 12"
        ));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_selected_candidate_without_matching_inclusion() {
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x11));
        let tx_commit = TxCommit::from_raw(B256::repeat_byte(0x22));
        let ciphertext_commitment = CiphertextCommitment::from_raw(B256::repeat_byte(0x33));
        let mut records = LifecycleRecords::default();
        records.inclusion_candidates.push(InclusionCandidateRecord {
            privacy_class: "builder-visible-simulation".into(),
            block_number: 7,
            nullifier,
            tx_commit,
            ciphertext_commitment,
            payload_commitment: PayloadCommitment::from_raw(B256::repeat_byte(0x44)),
            anchor_block_number: 6,
            anchor_block_hash: B256::repeat_byte(0x55),
            gas_limit: 50_000,
            max_fee_per_gas: U256::from(100),
            max_priority_fee_per_gas: U256::from(2),
            candidate_sequence: 0,
            candidate_status: "selected".into(),
            filter_reason: None,
        });
        records.inclusions.push(InclusionRecord {
            privacy_class: "builder-visible-simulation".into(),
            block_number: 7,
            block_hash: B256::repeat_byte(0x66),
            nullifier,
            tx_commit: TxCommit::from_raw(B256::repeat_byte(0x77)),
            ciphertext_commitment,
            inclusion_policy: "fifo".into(),
            confirmation_artifact_hash: B256::repeat_byte(0x88),
        });
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("selected candidate"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_consumed_stage_event_without_lifecycle_record() {
        let mut records = LifecycleRecords::default();
        records.workload_events.push(WorkloadEventRecord {
            privacy_class: "stream-metrics".into(),
            scenario: "local-stream".into(),
            workload: "events:deterministic-interval:valid-fresh:txs=1:blocks=1".into(),
            event_kind: "proof-ready".into(),
            sequence: 0,
            at_ms: 0,
            slot: Some(0),
            label: "proof-ready-0".into(),
            user_index: Some(0),
            tx_index: Some(0),
            block_number: None,
            consumed: true,
            consumed_transition: "event-proof-preparation".into(),
        });
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("workload proof preparations"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_workload_transition_drift() {
        let mut records = LifecycleRecords::default();
        records.workload_events.push(WorkloadEventRecord {
            privacy_class: "stream-metrics".into(),
            scenario: "local-stream".into(),
            workload: "events:deterministic-interval:valid-fresh:txs=1:blocks=1".into(),
            event_kind: "proof-ready".into(),
            sequence: 0,
            at_ms: 0,
            slot: Some(0),
            label: "proof-ready-0".into(),
            user_index: Some(0),
            tx_index: Some(0),
            block_number: None,
            consumed: true,
            consumed_transition: "event-verifier-admission".into(),
        });
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("workload event 0 transition event-verifier-admission does not match event_kind proof-ready")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_consumed_replay_input_without_lifecycle_record() {
        let mut records = LifecycleRecords::default();
        records.workload_events.push(WorkloadEventRecord {
            privacy_class: "stream-metrics".into(),
            scenario: "local-stream".into(),
            workload: "events:trace:valid-fresh:txs=1:blocks=1".into(),
            event_kind: "replay-input".into(),
            sequence: 0,
            at_ms: 0,
            slot: Some(0),
            label: "replay-input-0".into(),
            user_index: Some(0),
            tx_index: Some(0),
            block_number: None,
            consumed: true,
            consumed_transition: "event-replay-input".into(),
        });
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("workload replay inputs"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_replay_input_without_prepared_tx() {
        let run = test_run();
        let chain_id = run.chain_id;
        let anchor = ChainAnchor {
            block_hash: B256::from([0x11; 32]),
            block_number: 7,
            state_root: B256::from([0x22; 32]),
            base_fee_per_gas: U256::from(1),
        };
        let mut records = LifecycleRecords::default();
        records
            .replay_inputs
            .push(ReplayInputRecord::from_account_proof(
                "user-0",
                "generated",
                Address::from([0x44; 20]),
                3,
                anchor,
                &[0x01, 0x02],
                AccountProofWitness {
                    account_rlp: Some(vec![0x80]),
                    proof_nodes: vec![alloy_primitives::Bytes::from_static(b"proof")],
                },
                WitnessProviderReport {
                    provider_kind: ghostpool_client::WitnessProviderKind::LocalSynthetic,
                    exact_block_hash: anchor.block_hash,
                    chain_id,
                    address_disclosed: false,
                    nonce_disclosed: false,
                    remote_endpoint_used: false,
                    disclosure: "local synthetic test witness".into(),
                },
                test_replay_expectation(),
            ));
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("has no matching prepared tx record")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_replay_encryption_drift() {
        let run = test_run();
        let chain_id = run.chain_id;
        let tx = test_tx_record("prepared", "negative-control");
        let mut expected = test_replay_expectation();
        expected.encryption_randomness = "different-randomness".into();

        let mut records = LifecycleRecords::default();
        records.txs.push(tx.clone());
        records
            .replay_inputs
            .push(ReplayInputRecord::from_account_proof(
                &tx.user_label,
                &tx.tx_source,
                tx.sender,
                tx.nonce,
                tx.anchor,
                &vec![0xAB; tx.signed_tx_len],
                AccountProofWitness {
                    account_rlp: Some(vec![0x80]),
                    proof_nodes: vec![alloy_primitives::Bytes::from_static(b"proof")],
                },
                WitnessProviderReport {
                    provider_kind: ghostpool_client::WitnessProviderKind::LocalSynthetic,
                    exact_block_hash: tx.anchor.block_hash,
                    chain_id,
                    address_disclosed: false,
                    nonce_disclosed: false,
                    remote_endpoint_used: false,
                    disclosure: "local synthetic test witness".into(),
                },
                expected,
            ));
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("has no matching prepared tx record")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_recorded_replay_without_source_event_anchor() {
        let mut run = test_run();
        run.scenario = "recorded-replay".into();
        run.chain_backend = "recorded".into();
        run.chain_backend_kind = ChainBackendKind::Recorded;
        run.backend_capabilities = BackendCapabilities {
            chain_events: true,
            exact_block_witnesses: true,
            live_submission_transport: false,
            local_projection_appender: false,
            confirmed_nullifier_events: false,
        };
        run.event_source = "recorded-chain-events".into();
        run.tx_source = "recorded-replay-inputs".into();
        let chain_id = run.chain_id;
        let tx = test_tx_record("prepared", "source-not-submitted");

        let mut records = LifecycleRecords::default();
        records.txs.push(tx.clone());
        records
            .replay_inputs
            .push(ReplayInputRecord::from_account_proof(
                &tx.user_label,
                &tx.tx_source,
                tx.sender,
                tx.nonce,
                tx.anchor,
                &vec![0xAB; tx.signed_tx_len],
                AccountProofWitness {
                    account_rlp: Some(vec![0x80]),
                    proof_nodes: vec![alloy_primitives::Bytes::from_static(b"proof")],
                },
                WitnessProviderReport {
                    provider_kind: ghostpool_client::WitnessProviderKind::LocalSynthetic,
                    exact_block_hash: tx.anchor.block_hash,
                    chain_id,
                    address_disclosed: false,
                    nonce_disclosed: false,
                    remote_endpoint_used: false,
                    disclosure: "local synthetic test witness".into(),
                },
                test_replay_expectation(),
            ));
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("recorded-replay bundle has no recorded source chain events")
        );
        assert!(
            consistency
                .details
                .contains("has no matching recorded chain event")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_recorded_replay_without_workload_trace() {
        let mut run = test_run();
        run.scenario = "recorded-replay".into();
        run.chain_backend = "recorded".into();
        run.chain_backend_kind = ChainBackendKind::Recorded;
        run.backend_capabilities = BackendCapabilities {
            chain_events: true,
            exact_block_witnesses: true,
            live_submission_transport: false,
            local_projection_appender: false,
            confirmed_nullifier_events: false,
        };
        run.event_source = "recorded-chain-events".into();
        run.tx_source = "recorded-replay-inputs".into();
        run.users.push(HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: "user-0".into(),
            address: Address::repeat_byte(0x11),
            tx_source: "generated-eip1559".into(),
            nonce_plan: "anchor-account-state".into(),
        });
        let tx = test_tx_record("prepared", "ok");
        let chain_id = run.chain_id;

        let mut records = LifecycleRecords::default();
        records.events.push(ChainEventRecord {
            event_kind: "new-block".into(),
            source: "local-synthetic".into(),
            cursor: "event-0".into(),
            observed_at_unix_ms: 1,
            block_number: tx.anchor.block_number,
            block_hash: tx.anchor.block_hash,
            parent_hash: B256::repeat_byte(0x10),
            state_root: tx.anchor.state_root,
            timestamp: 1,
            base_fee_per_gas: tx.anchor.base_fee_per_gas,
            confirmed_nullifier_count: 0,
            confirmed_nullifiers: Vec::new(),
            confirmed_artifacts: Vec::new(),
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        });
        records.txs.push(tx.clone());
        records
            .replay_inputs
            .push(ReplayInputRecord::from_account_proof(
                &tx.user_label,
                &tx.tx_source,
                tx.sender,
                tx.nonce,
                tx.anchor,
                &vec![0xAB; tx.signed_tx_len],
                AccountProofWitness {
                    account_rlp: Some(vec![0x80]),
                    proof_nodes: vec![alloy_primitives::Bytes::from_static(b"proof")],
                },
                WitnessProviderReport {
                    provider_kind: ghostpool_client::WitnessProviderKind::LocalSynthetic,
                    exact_block_hash: tx.anchor.block_hash,
                    chain_id,
                    address_disclosed: false,
                    nonce_disclosed: false,
                    remote_endpoint_used: false,
                    disclosure: "local synthetic test witness".into(),
                },
                test_replay_expectation(),
            ));
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("recorded-replay bundle has no interleaved workload trace")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_scheduler_manifest_drift() {
        let mut run = test_run();
        run.users.push(HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: "user-0".into(),
            address: Address::repeat_byte(0x11),
            tx_source: "generated-eip1559".into(),
            nonce_plan: "anchor-account-state".into(),
        });

        let mut records = LifecycleRecords::default();
        let anchor_hash = B256::repeat_byte(0x44);
        records.events.push(ChainEventRecord {
            event_kind: "new-block".into(),
            source: "local-synthetic".into(),
            cursor: "event-0".into(),
            observed_at_unix_ms: 1,
            block_number: 6,
            block_hash: anchor_hash,
            parent_hash: B256::repeat_byte(0x33),
            state_root: B256::repeat_byte(0x55),
            timestamp: 1,
            base_fee_per_gas: U256::ZERO,
            confirmed_nullifier_count: 0,
            confirmed_nullifiers: Vec::new(),
            confirmed_artifacts: Vec::new(),
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        });
        records.blocks.push(BlockLifecycleRecord {
            privacy_class: "stream-metrics".into(),
            block_number: 7,
            block_hash: B256::repeat_byte(0x66),
            parent_hash: anchor_hash,
            state_root: B256::repeat_byte(0x77),
            timestamp: 12,
            base_fee_per_gas: U256::from(1),
            scheduled_count: 1,
            prepared_count: 0,
            submitted_count: 0,
            opened_count: 0,
            candidate_count: 0,
            included_count: 0,
            confirmed_count: 0,
            pool_size_after: 0,
            projection_mode: "nonce-only".into(),
        });
        records.pool_metrics.push(PoolMetricsRecord {
            privacy_class: "stream-metrics".into(),
            block_number: 7,
            verified_count: 0,
            candidate_count: 0,
            opened_valid_count: 0,
            confirmed_applied_count: 0,
            rejected_count: 0,
            expired_count: 0,
            replacement_count: 0,
            verifier_queue: None,
        });
        records.scheduler.push(SchedulerDecisionRecord {
            privacy_class: "restricted-diagnostic".into(),
            block_number: 7,
            slot: 0,
            user_label: "user-0".into(),
            address: Address::repeat_byte(0x22),
            decision: "selected".into(),
            reason: "selected".into(),
            anchor_block_number: 6,
            anchor_block_hash: anchor_hash,
            anchor_nonce: 0,
            pending_count: 0,
        });

        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];
        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("scheduler decision for user-0 address")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_event_artifact_summary_drift() {
        let run = test_run();
        let domain = ghostpool_primitives::DomainBinding::local();
        let artifact = ConfirmedNullifierArtifact::encrypted_envelope(
            &domain,
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            NullifierIndex::from_raw(B256::repeat_byte(0x41)),
            None,
            Some(TxCommit::from_raw(B256::repeat_byte(0x42))),
        );
        let mut records = LifecycleRecords::default();
        records.events.push(ChainEventRecord {
            event_kind: "new-block".into(),
            source: "local-synthetic".into(),
            cursor: "event-drift".into(),
            observed_at_unix_ms: 1,
            block_number: 6,
            block_hash: B256::repeat_byte(0x44),
            parent_hash: B256::repeat_byte(0x33),
            state_root: B256::repeat_byte(0x55),
            timestamp: 1,
            base_fee_per_gas: U256::ZERO,
            confirmed_nullifier_count: 1,
            confirmed_nullifiers: vec![NullifierIndex::from_raw(B256::repeat_byte(0x99))],
            confirmed_artifacts: vec![artifact],
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        });
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("confirmed_nullifiers do not match confirmed_artifacts")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_filtering_event_artifact_drift() {
        let run = test_run();
        let domain = ghostpool_primitives::DomainBinding::local();
        let event_artifact = ConfirmedNullifierArtifact::encrypted_envelope(
            &domain,
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            NullifierIndex::from_raw(B256::repeat_byte(0x51)),
            None,
            Some(TxCommit::from_raw(B256::repeat_byte(0x52))),
        );
        let filtering_artifact = ConfirmedNullifierArtifact::encrypted_envelope(
            &domain,
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            NullifierIndex::from_raw(B256::repeat_byte(0x61)),
            None,
            Some(TxCommit::from_raw(B256::repeat_byte(0x62))),
        );
        let block_hash = B256::repeat_byte(0x44);
        let mut records = LifecycleRecords::default();
        records.events.push(ChainEventRecord {
            event_kind: "new-block".into(),
            source: "local-synthetic".into(),
            cursor: "event-filtering-drift".into(),
            observed_at_unix_ms: 1,
            block_number: 6,
            block_hash,
            parent_hash: B256::repeat_byte(0x33),
            state_root: B256::repeat_byte(0x55),
            timestamp: 1,
            base_fee_per_gas: U256::ZERO,
            confirmed_nullifier_count: 1,
            confirmed_nullifiers: vec![event_artifact.nullifier_index],
            confirmed_artifacts: vec![event_artifact],
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        });
        records.filtering.push(FilteringRecord {
            privacy_class: "stream-metrics".into(),
            source: "local-synthetic".into(),
            confirmation_block_number: 6,
            confirmation_block_hash: block_hash,
            confirmed_artifacts: vec![filtering_artifact],
            candidate_count_before: 1,
            candidate_count_after: 0,
            pool_size_before: 1,
            pool_size_after: 0,
        });
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains(
            "filtering record for block (6, 0x4444444444444444444444444444444444444444444444444444444444444444) confirmed_artifacts do not match recorded chain event"
        ));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_builder_surface_label_drift() {
        let run = test_run();
        let domain = ghostpool_primitives::DomainBinding::local();
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x71));
        let tx_commit = TxCommit::from_raw(B256::repeat_byte(0x72));
        let ciphertext_commitment = CiphertextCommitment::from_raw(B256::repeat_byte(0x73));
        let payload_commitment = PayloadCommitment::from_raw(B256::repeat_byte(0x74));
        let artifact = ConfirmedNullifierArtifact::encrypted_envelope(
            &domain,
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            nullifier,
            None,
            Some(tx_commit),
        );
        let block_hash = B256::repeat_byte(0x77);
        let mut records = LifecycleRecords::default();
        records.events.push(ChainEventRecord {
            event_kind: "new-block".into(),
            source: "local-synthetic".into(),
            cursor: "builder-surface-label-drift".into(),
            observed_at_unix_ms: 1,
            block_number: 9,
            block_hash,
            parent_hash: B256::repeat_byte(0x76),
            state_root: B256::repeat_byte(0x78),
            timestamp: 1,
            base_fee_per_gas: U256::ZERO,
            confirmed_nullifier_count: 1,
            confirmed_nullifiers: vec![nullifier],
            confirmed_artifacts: vec![artifact.clone()],
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        });
        records.filtering.push(FilteringRecord {
            privacy_class: "stream-metrics".into(),
            source: "private-filtering-shortcut".into(),
            confirmation_block_number: 9,
            confirmation_block_hash: block_hash,
            confirmed_artifacts: vec![artifact.clone()],
            candidate_count_before: 0,
            candidate_count_after: 1,
            pool_size_before: 0,
            pool_size_after: 1,
        });
        records.inclusion_candidates.push(InclusionCandidateRecord {
            privacy_class: "builder-visible-simulation".into(),
            block_number: 9,
            nullifier,
            tx_commit,
            ciphertext_commitment,
            payload_commitment,
            anchor_block_number: 8,
            anchor_block_hash: B256::repeat_byte(0x79),
            gas_limit: 21_000,
            max_fee_per_gas: U256::from(2),
            max_priority_fee_per_gas: U256::from(1),
            candidate_sequence: 0,
            candidate_status: "selected".into(),
            filter_reason: Some("builder-capacity".into()),
        });
        records.inclusions.push(InclusionRecord {
            privacy_class: "builder-visible-simulation".into(),
            block_number: 9,
            block_hash,
            nullifier,
            tx_commit,
            ciphertext_commitment,
            inclusion_policy: "private-payload-inspection".into(),
            confirmation_artifact_hash: artifact.artifact_hash(),
        });
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("unknown source"));
        assert!(consistency.details.contains("candidate_count_after"));
        assert!(consistency.details.contains("pool_size_after"));
        assert!(
            consistency
                .details
                .contains("carries filter_reason builder-capacity")
        );
        assert!(
            consistency
                .details
                .contains("unknown inclusion_policy private-payload-inspection")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_inclusion_confirmation_hash_drift() {
        let run = test_run();
        let domain = ghostpool_primitives::DomainBinding::local();
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x51));
        let tx_commit = TxCommit::from_raw(B256::repeat_byte(0x52));
        let ciphertext_commitment = CiphertextCommitment::from_raw(B256::repeat_byte(0x53));
        let payload_commitment = PayloadCommitment::from_raw(B256::repeat_byte(0x54));
        let artifact = ConfirmedNullifierArtifact::encrypted_envelope(
            &domain,
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            nullifier,
            None,
            Some(tx_commit),
        );
        let block_hash = B256::repeat_byte(0x44);
        let mut records = LifecycleRecords::default();
        records.events.push(ChainEventRecord {
            event_kind: "new-block".into(),
            source: "local-synthetic".into(),
            cursor: "event-inclusion-drift".into(),
            observed_at_unix_ms: 1,
            block_number: 6,
            block_hash,
            parent_hash: B256::repeat_byte(0x33),
            state_root: B256::repeat_byte(0x55),
            timestamp: 1,
            base_fee_per_gas: U256::ZERO,
            confirmed_nullifier_count: 1,
            confirmed_nullifiers: vec![artifact.nullifier_index],
            confirmed_artifacts: vec![artifact.clone()],
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        });
        records.inclusion_candidates.push(InclusionCandidateRecord {
            privacy_class: "builder-visible-simulation".into(),
            block_number: 6,
            nullifier,
            tx_commit,
            ciphertext_commitment,
            payload_commitment,
            anchor_block_number: 5,
            anchor_block_hash: B256::repeat_byte(0x33),
            gas_limit: 21_000,
            max_fee_per_gas: U256::from(1),
            max_priority_fee_per_gas: U256::ZERO,
            candidate_sequence: 0,
            candidate_status: "selected".into(),
            filter_reason: None,
        });
        records.inclusions.push(InclusionRecord {
            privacy_class: "builder-visible-simulation".into(),
            block_number: 6,
            block_hash,
            nullifier,
            tx_commit,
            ciphertext_commitment,
            inclusion_policy: "fifo".into(),
            confirmation_artifact_hash: B256::repeat_byte(0x88),
        });
        records.filtering.push(FilteringRecord {
            privacy_class: "stream-metrics".into(),
            source: "local-synthetic".into(),
            confirmation_block_number: 6,
            confirmation_block_hash: block_hash,
            confirmed_artifacts: vec![artifact],
            candidate_count_before: 1,
            candidate_count_after: 0,
            pool_size_before: 1,
            pool_size_after: 0,
        });
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("confirmation_artifact_hash"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_projection_link_without_inclusion() {
        let run = test_run();
        let tx = test_tx_record("prepared", "negative-control");
        let mut records = LifecycleRecords::default();
        records.projection_links.push(ProjectionLinkRecord {
            privacy_class: "restricted-diagnostic".into(),
            block_number: 6,
            nullifier: tx.nullifier,
            tx_commit: tx.tx_commit,
            ciphertext_commitment: tx.ciphertext_commitment,
            projection_record_id: B256::repeat_byte(0x66),
            projection_status: "confirmed-applied".into(),
        });
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("projection link"));
        assert!(consistency.details.contains("has no matching inclusion"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_account_state_nonce_projection_drift() {
        let run = test_run();
        let mut records = LifecycleRecords::default();
        records.events.push(ChainEventRecord {
            event_kind: "new-block".into(),
            source: "local-synthetic".into(),
            cursor: "event-account-state".into(),
            observed_at_unix_ms: 1,
            block_number: 6,
            block_hash: B256::repeat_byte(0x44),
            parent_hash: B256::repeat_byte(0x33),
            state_root: B256::repeat_byte(0x55),
            timestamp: 1,
            base_fee_per_gas: U256::ZERO,
            confirmed_nullifier_count: 0,
            confirmed_nullifiers: Vec::new(),
            confirmed_artifacts: Vec::new(),
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        });
        records.account_state.push(AccountStateRecord {
            privacy_class: "restricted-diagnostic".into(),
            block_number: 6,
            address: Address::repeat_byte(0x11),
            previous_nonce: 2,
            next_nonce: 2,
            previous_balance: U256::from(100),
            next_balance: U256::from(100),
            projection_mode: "nonce-only".into(),
            reason: "included-candidate".into(),
        });
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains("next_nonce"));
        assert!(consistency.details.contains("nonce-only expected 3"));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_verifier_queue_snapshot_drift() {
        let run = test_run();
        let mut records = LifecycleRecords::default();
        records.pool_metrics.push(PoolMetricsRecord {
            privacy_class: "stream-metrics".into(),
            block_number: 6,
            verified_count: 2,
            candidate_count: 2,
            opened_valid_count: 0,
            confirmed_applied_count: 0,
            rejected_count: 0,
            expired_count: 0,
            replacement_count: 0,
            verifier_queue: Some(VerifierQueueSnapshot {
                evidence_kind: "measured-wall-clock".into(),
                workers: 1,
                submitted: 2,
                completed: 2,
                queued_current: 0,
                active_current: 0,
                max_queued: 2,
                max_active: 1,
                total_queue_wait_ns: 99,
                total_service_ns: 100,
                last_queue_wait_ns: 30,
                last_service_ns: 60,
            }),
        });
        records.verifier_queue.push(VerifierQueueRecord {
            privacy_class: "stream-metrics".into(),
            evidence_kind: "measured-wall-clock".into(),
            block_number: 6,
            sequence: 0,
            workers: 1,
            queued_at_arrival: 1,
            active_at_start: 1,
            queue_wait_ns: 10,
            service_ns: 40,
        });
        records.verifier_queue.push(VerifierQueueRecord {
            privacy_class: "stream-metrics".into(),
            evidence_kind: "measured-wall-clock".into(),
            block_number: 6,
            sequence: 1,
            workers: 1,
            queued_at_arrival: 2,
            active_at_start: 1,
            queue_wait_ns: 30,
            service_ns: 60,
        });
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(consistency.details.contains(
            "verifier queue total_queue_wait_ns 99 does not match raw measurement sum 40"
        ));
        assert!(!report.paper_usable);
    }

    #[test]
    fn validation_consistency_gate_rejects_stream_config_label_drift() {
        let mut run = test_run();
        let config = run.stream_config.as_mut().unwrap();
        config.inclusion_policy = "payload-aware-builder".into();
        config.clock = "wall-clock".into();
        config.state_projection = "full-evm".into();
        config.block_time_ms = 1_000;
        config.block_time_secs = 2;
        config.arrival_model = Some("chaotic".into());
        config.arrival_rate_tps = Some("-1.0".into());
        let records = LifecycleRecords::default();
        let manifest =
            HarnessManifest::from_descriptor(vec!["ghostpool-harness".into()], run, &records);
        let claims = structured_claims(&manifest.run, &records);
        let metrics = vec![test_metric(&manifest.run.run_id)];

        let report = validate_bundle(&manifest, &records, &metrics, &claims, Vec::new());
        let consistency = report
            .gates
            .iter()
            .find(|gate| gate.gate == "consistency")
            .unwrap();

        assert_eq!(consistency.status, ValidationStatus::Fail);
        assert!(
            consistency
                .details
                .contains("unknown stream_config.inclusion_policy payload-aware-builder")
        );
        assert!(
            consistency
                .details
                .contains("unknown stream_config.clock wall-clock")
        );
        assert!(
            consistency
                .details
                .contains("unknown stream_config.state_projection full-evm")
        );
        assert!(
            consistency
                .details
                .contains("stream_config.arrival_model chaotic")
        );
        assert!(
            consistency
                .details
                .contains("stream_config.block_time_secs 2 does not match")
        );
        assert!(!report.paper_usable);
    }

    #[test]
    fn artifact_contract_registry_has_unique_paths_and_schemas() {
        let mut paths = HashSet::new();
        let mut schemas = HashSet::new();

        for contract in ARTIFACT_CONTRACTS {
            assert!(paths.insert(contract.path), "duplicate artifact path");
            assert!(schemas.insert(contract.schema), "duplicate schema path");
            match contract.format {
                ArtifactFormat::Json { required } | ArtifactFormat::Jsonl { required, .. } => {
                    assert!(
                        !required.is_empty(),
                        "{} should declare required fields",
                        contract.path
                    );
                }
                ArtifactFormat::Csv { header } => {
                    assert!(
                        !header.is_empty(),
                        "{} should declare an expected CSV header",
                        contract.path
                    );
                }
            }
        }

        assert!(paths.contains("steps.jsonl"));
        assert!(paths.contains("evidence/pool_metrics.jsonl"));
        assert!(paths.contains("evidence/replay_inputs.jsonl"));
        assert!(paths.contains("evidence/opened_payload_diagnostics.jsonl"));
        assert!(schemas.len() >= 20);
    }

    #[test]
    fn proof_corpus_contract_applies_to_prover_and_verifier_calibration() {
        for scenario in ["prover-calibration", "verifier-calibration"] {
            let mut run = test_run();
            run.scenario = scenario.into();

            let proof_corpus = artifact_file_validations(&run)
                .into_iter()
                .find(|file| file.path == "calibration/proof-corpus.jsonl")
                .expect("proof corpus contract");
            assert_eq!(proof_corpus.status, ValidationStatus::Pass);

            let sample_records = artifact_file_validations(&run)
                .into_iter()
                .find(|file| file.path == "calibration/samples.jsonl")
                .expect("calibration samples contract");
            assert_eq!(sample_records.status, ValidationStatus::Pass);
        }

        let run = test_run();
        for path in [
            "calibration/proof-corpus.jsonl",
            "calibration/samples.jsonl",
        ] {
            let artifact = artifact_file_validations(&run)
                .into_iter()
                .find(|file| file.path == path)
                .expect("calibration contract");
            assert_eq!(artifact.status, ValidationStatus::NotApplicable);
        }
    }

    #[test]
    fn calibration_samples_validation_binds_aggregate_and_proof_corpus() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("calibration")).unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        write_schema_files(dir.path()).unwrap();

        let proof_entry = test_proof_corpus_entry(0);
        let latency_ns = 123_456;
        let size_bytes = proof_entry.proof_size_bytes;
        let artifact = CalibrationArtifact {
            kind: "prover".into(),
            mode: "fixture".into(),
            backend: "insecure-native".into(),
            samples: 1,
            concurrency: 1,
            latency_ns: vec![latency_ns],
            size_bytes: vec![size_bytes],
            artifact_hash: B256::repeat_byte(0x42),
            limitation: "test fixture calibration".into(),
            evidence_kind: None,
            proof_corpus_source: None,
            unique_proof_count: None,
            verification_invocations: None,
            proof_corpus_sampling: None,
        };
        let sample_record = CalibrationSampleRecord::new(
            "prover",
            "insecure-native",
            0,
            latency_ns,
            size_bytes,
            &proof_entry,
        );
        write_json(
            dir.path()
                .join("calibration")
                .join("proof-calibration.json"),
            &artifact,
        )
        .unwrap();
        write_jsonl(
            dir.path().join("calibration").join("proof-corpus.jsonl"),
            std::slice::from_ref(&proof_entry),
        )
        .unwrap();
        write_jsonl(
            dir.path().join("calibration").join("samples.jsonl"),
            std::slice::from_ref(&sample_record),
        )
        .unwrap();

        let mut run = test_run();
        run.scenario = "prover-calibration".into();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "calibration/samples.jsonl")
            .unwrap();
        let valid = validate_artifact_file(dir.path(), &run, contract);
        assert_eq!(valid.status, ValidationStatus::Pass);

        let mut drifted = sample_record;
        drifted.latency_ns += 1;
        write_jsonl(
            dir.path().join("calibration").join("samples.jsonl"),
            &[drifted],
        )
        .unwrap();
        let invalid = validate_artifact_file(dir.path(), &run, contract);
        assert_eq!(invalid.status, ValidationStatus::Fail);
        assert!(
            invalid
                .omitted_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("latency_ns"))
        );
    }

    #[test]
    fn checked_in_schemas_match_artifact_contract_registry() {
        for contract in ARTIFACT_CONTRACTS {
            let checked_in = checked_in_schema_document(contract).unwrap();
            assert_eq!(
                checked_in,
                schema_document(contract),
                "checked-in schema {} drifted from artifact contract",
                contract.schema
            );
        }
    }

    #[test]
    fn core_checked_in_schemas_are_type_rich() {
        let manifest_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "manifest.json")
            .unwrap();
        let manifest_schema = checked_in_schema_document(manifest_contract).unwrap();
        assert_eq!(
            manifest_schema["properties"]["dirty_worktree"]["type"],
            "boolean"
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["profile"]["enum"],
            serde_json::json!(["evidence", "evaluation"])
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["stream_config"]["anyOf"][0]["properties"]
                ["verify_workers"]["minimum"],
            1
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["stream_config"]["anyOf"][0]["properties"]
                ["inclusion_policy"]["enum"],
            serde_json::json!(STREAM_INCLUSION_POLICIES)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["stream_config"]["anyOf"][0]["properties"]
                ["clock"]["enum"],
            serde_json::json!(STREAM_CLOCK_MODES)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["stream_config"]["anyOf"][0]["properties"]
                ["state_projection"]["enum"],
            serde_json::json!(STREAM_STATE_PROJECTIONS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["stream_config"]["anyOf"][0]["properties"]
                ["arrival_model"]["anyOf"][0]["enum"],
            serde_json::json!(ARRIVAL_MODELS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["stream_config"]["anyOf"][0]["properties"]
                ["workload_mix"]["anyOf"][0]["enum"],
            serde_json::json!(WORKLOAD_MIX_LABELS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["backend_capabilities"]["properties"]
                ["chain_events"]["type"],
            "boolean"
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["backend_capabilities"]["properties"]
                ["live_submission_transport"]["type"],
            "boolean"
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["chain_backend"]["enum"],
            serde_json::json!(CHAIN_BACKEND_LABELS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["chain_backend_kind"]["enum"],
            serde_json::json!(CHAIN_BACKEND_LABELS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["proof_backend"]["enum"],
            serde_json::json!(PROOF_BACKEND_LABELS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["opening_source"]["enum"],
            serde_json::json!(OPENING_SOURCE_LABELS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["confirmation_source"]["enum"],
            serde_json::json!(CONFIRMATION_SOURCE_LABELS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["proof_manifest_hash"]["pattern"],
            "^0x[0-9a-fA-F]+$"
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["proof_backend_kind"]["enum"],
            serde_json::json!(PROOF_BACKEND_KINDS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["proof_mode"]["enum"],
            serde_json::json!(PROOF_MODES)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["calibration_model"]["anyOf"][0]["enum"],
            serde_json::json!(CALIBRATION_MODELS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["proof_corpus_binding"]["anyOf"][0]
                ["enum"],
            serde_json::json!(PROOF_CORPUS_BINDINGS)
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["proof_corpus_sampling"]["anyOf"][0]
                ["pattern"],
            "^deterministic-seeded-round-robin:(?:0|[1-9][0-9]*)$"
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["users"]["items"]["properties"]["privacy_class"]
                ["const"],
            "restricted-diagnostic"
        );
        assert_eq!(
            manifest_schema["properties"]["run"]["properties"]["users"]["items"]["properties"]["address"]
                ["pattern"],
            "^0x[0-9a-fA-F]{40}$"
        );

        let summary_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "summary.json")
            .unwrap();
        let summary_schema = checked_in_schema_document(summary_contract).unwrap();
        assert_eq!(
            summary_schema["properties"]["reports"]["items"]["properties"]["status"]["enum"],
            serde_json::json!(SUMMARY_REPORT_STATUSES)
        );
        assert_eq!(
            summary_schema["properties"]["reports"]["items"]["properties"]["steps"]["items"]["properties"]
                ["elapsed_ns"]["minimum"],
            0
        );
        assert_eq!(
            summary_schema["properties"]["reports"]["items"]["properties"]["steps"]["items"]["properties"]
                ["status"]["enum"],
            serde_json::json!(STEP_STATUSES)
        );

        let steps_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "steps.jsonl")
            .unwrap();
        let steps_schema = checked_in_schema_document(steps_contract).unwrap();
        assert_eq!(
            steps_schema["properties"]["status"]["enum"],
            serde_json::json!(STEP_STATUSES)
        );

        let metrics_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "metrics/metrics.jsonl")
            .unwrap();
        let metrics_schema = checked_in_schema_document(metrics_contract).unwrap();
        assert_eq!(
            metrics_schema["properties"]["privacy_class"]["const"],
            METRIC_PRIVACY_CLASS
        );
        assert_eq!(
            metrics_schema["properties"]["unit"]["enum"],
            serde_json::json!(METRIC_UNITS)
        );

        let validation_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "validation.json")
            .unwrap();
        let validation_schema = checked_in_schema_document(validation_contract).unwrap();
        assert_eq!(
            validation_schema["properties"]["paper_usable"]["type"],
            "boolean"
        );
        assert_eq!(
            validation_schema["properties"]["status"]["enum"],
            serde_json::json!(VALIDATION_REPORT_STATUSES)
        );
        assert_eq!(
            validation_schema["properties"]["files"]["minItems"],
            serde_json::json!(ARTIFACT_CONTRACTS.len())
        );
        assert_eq!(
            validation_schema["properties"]["files"]["maxItems"],
            serde_json::json!(ARTIFACT_CONTRACTS.len())
        );
        assert_eq!(
            validation_schema["properties"]["files"]["items"]["properties"]["path"]["enum"],
            serde_json::json!(artifact_contract_paths())
        );
        assert_eq!(
            validation_schema["properties"]["files"]["items"]["properties"]["schema"]["enum"],
            serde_json::json!(artifact_contract_schemas())
        );
        assert_eq!(
            validation_schema["properties"]["files"]["items"]["properties"]["privacy_class"]["enum"],
            serde_json::json!(ARTIFACT_PRIVACY_CLASSES)
        );
        assert_eq!(
            validation_schema["properties"]["files"]["items"]["properties"]["status"]["enum"],
            serde_json::json!(VALIDATION_FILE_STATUSES)
        );
        assert_eq!(
            validation_schema["properties"]["gates"]["minItems"],
            serde_json::json!(VALIDATION_GATE_NAMES.len())
        );
        assert_eq!(
            validation_schema["properties"]["gates"]["items"]["properties"]["gate"]["enum"],
            serde_json::json!(VALIDATION_GATE_NAMES)
        );
        assert_eq!(
            validation_schema["properties"]["gates"]["items"]["properties"]["status"]["enum"],
            serde_json::json!(VALIDATION_REPORT_STATUSES)
        );
        assert_eq!(
            validation_schema["properties"]["gates"]["allOf"]
                .as_array()
                .unwrap()
                .len(),
            VALIDATION_GATE_NAMES.len()
        );
        assert_eq!(
            validation_schema["properties"]["count_reconciliation"]["properties"]["prepared"]["minimum"],
            0
        );

        let claims_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "claims.json")
            .unwrap();
        let claims_schema = checked_in_schema_document(claims_contract).unwrap();
        assert_eq!(
            claims_schema["properties"]["backend"]["enum"],
            serde_json::json!(CHAIN_BACKEND_LABELS)
        );
        assert_eq!(
            claims_schema["properties"]["proof_backend"]["enum"],
            serde_json::json!(PROOF_BACKEND_LABELS)
        );
        assert_eq!(
            claims_schema["properties"]["calibration_model"]["anyOf"][0]["enum"],
            serde_json::json!(CALIBRATION_MODELS)
        );
        assert_eq!(
            claims_schema["properties"]["proof_corpus_binding"]["anyOf"][0]["enum"],
            serde_json::json!(PROOF_CORPUS_BINDINGS)
        );
        assert_eq!(
            claims_schema["properties"]["proof_corpus_sampling"]["anyOf"][0]["pattern"],
            "^deterministic-seeded-round-robin:(?:0|[1-9][0-9]*)$"
        );
        assert_eq!(
            claims_schema["properties"]["builder_surface"]["enum"],
            serde_json::json!(BUILDER_SURFACE_LABELS)
        );
        assert_eq!(
            claims_schema["properties"]["client_path_coverage"]["enum"],
            serde_json::json!(CLIENT_PATH_COVERAGE_LABELS)
        );
        assert_eq!(
            claims_schema["properties"]["chain_evidence_label"]["enum"],
            serde_json::json!(CHAIN_EVIDENCE_LABELS)
        );
        assert_eq!(
            claims_schema["properties"]["local_synthetic_projection"]["enum"],
            serde_json::json!(LOCAL_SYNTHETIC_PROJECTION_LABELS)
        );
        assert_eq!(
            claims_schema["properties"]["zk_evidence_label"]["enum"],
            serde_json::json!(ZK_EVIDENCE_LABELS)
        );
        assert_eq!(
            claims_schema["properties"]["unsupported_claims"]["items"]["minLength"],
            1
        );
        assert_eq!(
            claims_schema["properties"]["limitations"]["items"]["minLength"],
            1
        );

        let candidates_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/inclusion_candidates.jsonl")
            .unwrap();
        let candidates_schema = checked_in_schema_document(candidates_contract).unwrap();
        assert_eq!(
            candidates_schema["properties"]["privacy_class"]["const"],
            "builder-visible-simulation"
        );
        assert_eq!(
            candidates_schema["properties"]["candidate_status"]["enum"],
            serde_json::json!(CANDIDATE_STATUSES)
        );
        assert_eq!(
            candidates_schema["properties"]["filter_reason"]["anyOf"][0]["enum"],
            serde_json::json!(CANDIDATE_DEFERRAL_REASONS)
        );
        assert_eq!(
            candidates_schema["properties"]["block_number"]["minimum"],
            0
        );

        let inclusions_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/inclusions.jsonl")
            .unwrap();
        let inclusions_schema = checked_in_schema_document(inclusions_contract).unwrap();
        assert_eq!(
            inclusions_schema["properties"]["inclusion_policy"]["enum"],
            serde_json::json!(INCLUSION_POLICIES)
        );

        let filtering_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/filtering.jsonl")
            .unwrap();
        let filtering_schema = checked_in_schema_document(filtering_contract).unwrap();
        assert_eq!(
            filtering_schema["properties"]["source"]["enum"],
            serde_json::json!(FILTERING_SOURCES)
        );

        let block_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/blocks.jsonl")
            .unwrap();
        let block_schema = checked_in_schema_document(block_contract).unwrap();
        assert_eq!(
            block_schema["properties"]["projection_mode"]["enum"],
            serde_json::json!([
                "nonce-only",
                "retention-reorg-no-projection",
                "adversarial-no-projection"
            ])
        );

        let pool_metrics_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/pool_metrics.jsonl")
            .unwrap();
        let pool_metrics_schema = checked_in_schema_document(pool_metrics_contract).unwrap();
        assert_eq!(
            pool_metrics_schema["properties"]["verifier_queue"]["required"][0],
            "evidence_kind"
        );

        let workload_events_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/workload_events.jsonl")
            .unwrap();
        let workload_events_schema = checked_in_schema_document(workload_events_contract).unwrap();
        assert_eq!(
            workload_events_schema["properties"]["privacy_class"]["const"],
            "stream-metrics"
        );
        assert_eq!(
            workload_events_schema["properties"]["consumed"]["type"],
            "boolean"
        );
        assert_eq!(
            workload_events_schema["properties"]["event_kind"]["enum"],
            serde_json::json!(WORKLOAD_EVENT_KINDS)
        );
        assert_eq!(
            workload_events_schema["properties"]["consumed_transition"]["enum"],
            serde_json::json!(WORKLOAD_TRANSITIONS)
        );

        let tx_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/txs.jsonl")
            .unwrap();
        let tx_schema = checked_in_schema_document(tx_contract).unwrap();
        assert_eq!(
            tx_schema["properties"]["privacy_class"]["const"],
            "restricted-diagnostic"
        );
        assert_eq!(
            tx_schema["properties"]["anchor"]["properties"]["block_number"]["type"],
            "integer"
        );
        assert_eq!(
            tx_schema["properties"]["stage"]["enum"],
            serde_json::json!(["prepared", "submitted"])
        );
        assert_eq!(
            tx_schema["properties"]["status"]["enum"],
            serde_json::json!([
                "ok",
                "expected-failure",
                "negative-control",
                "confirmed-rejected",
                "post-reorg-readmit-ok",
                "source-not-submitted"
            ])
        );
        assert!(
            tx_schema["required"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("payload_commitment"))
        );
        assert!(
            tx_schema["required"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("ciphertext_hash"))
        );

        let verifier_queue_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/verifier_queue.jsonl")
            .unwrap();
        let verifier_queue_schema = checked_in_schema_document(verifier_queue_contract).unwrap();
        assert_eq!(
            verifier_queue_schema["properties"]["privacy_class"]["const"],
            "stream-metrics"
        );
        assert_eq!(
            verifier_queue_schema["properties"]["queue_wait_ns"]["minimum"],
            0
        );
        assert_eq!(
            verifier_queue_schema["properties"]["evidence_kind"]["enum"],
            serde_json::json!(VERIFIER_QUEUE_EVIDENCE_KINDS)
        );

        let scheduler_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/scheduler.jsonl")
            .unwrap();
        let scheduler_schema = checked_in_schema_document(scheduler_contract).unwrap();
        assert_eq!(
            scheduler_schema["properties"]["decision"]["enum"],
            serde_json::json!(["selected", "skipped"])
        );
        assert_eq!(
            scheduler_schema["properties"]["reason"]["enum"],
            serde_json::json!([
                "selected",
                "stale-anchor-nonce",
                "pending-anchor-nonce",
                "pending-limit",
                "block-capacity"
            ])
        );

        let filtering_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/filtering.jsonl")
            .unwrap();
        let filtering_schema = checked_in_schema_document(filtering_contract).unwrap();
        assert_eq!(
            filtering_schema["properties"]["confirmed_artifacts"]["items"]["properties"]["nullifier_index"]
                ["pattern"],
            "^0x[0-9a-fA-F]+$"
        );

        let errors_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/errors.jsonl")
            .unwrap();
        let errors_schema = checked_in_schema_document(errors_contract).unwrap();
        assert_eq!(
            errors_schema["properties"]["phase"]["enum"],
            serde_json::json!(["prepare", "submit", "opening", "replay-input"])
        );
        assert_eq!(
            errors_schema["properties"]["status"]["enum"],
            serde_json::json!(["expected-failure", "invariant-failure"])
        );

        let projection_links_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/projection_links.jsonl")
            .unwrap();
        let projection_links_schema =
            checked_in_schema_document(projection_links_contract).unwrap();
        assert_eq!(
            projection_links_schema["properties"]["projection_status"]["const"],
            "confirmed-applied"
        );

        let account_state_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/account_state.jsonl")
            .unwrap();
        let account_state_schema = checked_in_schema_document(account_state_contract).unwrap();
        assert_eq!(
            account_state_schema["properties"]["projection_mode"]["const"],
            "nonce-only"
        );
        assert_eq!(
            account_state_schema["properties"]["reason"]["const"],
            "included-candidate"
        );

        let witnesses_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/witnesses.jsonl")
            .unwrap();
        let witnesses_schema = checked_in_schema_document(witnesses_contract).unwrap();
        assert_eq!(
            witnesses_schema["properties"]["prover_report"]["properties"]["privacy_profile"]["properties"]
                ["remote_witness_disclosure"]["type"],
            "boolean"
        );
        assert_eq!(
            witnesses_schema["properties"]["prover_report"]["properties"]["backend_kind"]["enum"],
            serde_json::json!(PROOF_BACKEND_KINDS)
        );
        assert_eq!(
            witnesses_schema["properties"]["prover_report"]["properties"]["proof_mode"]["enum"],
            serde_json::json!(PROOF_MODES)
        );
        assert_eq!(
            witnesses_schema["properties"]["witness_report"]["properties"]["provider_kind"]["enum"],
            serde_json::json!(WITNESS_PROVIDER_KINDS)
        );

        let replay_inputs_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/replay_inputs.jsonl")
            .unwrap();
        let replay_inputs_schema = checked_in_schema_document(replay_inputs_contract).unwrap();
        assert_eq!(
            replay_inputs_schema["properties"]["account_proof"]["properties"]["proof_nodes"]["items"]
                ["pattern"],
            "^0x[0-9a-fA-F]+$"
        );
        assert_eq!(
            replay_inputs_schema["properties"]["expected_envelope"]["properties"]["tx_commit"]["pattern"],
            "^0x[0-9a-fA-F]+$"
        );
        assert_eq!(
            replay_inputs_schema["properties"]["witness_report"]["properties"]["exact_block_hash"]
                ["pattern"],
            "^0x[0-9a-fA-F]+$"
        );
        assert_eq!(
            replay_inputs_schema["properties"]["witness_report"]["properties"]["provider_kind"]["enum"],
            serde_json::json!(WITNESS_PROVIDER_KINDS)
        );
        assert_eq!(
            replay_inputs_schema["properties"]["recorded_envelope"]["properties"]["public_meta"]["properties"]
                ["max_fee_per_gas"]["pattern"],
            "^0x[0-9a-fA-F]+$"
        );
        assert_eq!(
            replay_inputs_schema["properties"]["recorded_envelope"]["properties"]["leaf_proof"]["properties"]
                ["data"]["items"]["type"],
            "integer"
        );

        let openings_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/openings.jsonl")
            .unwrap();
        let openings_schema = checked_in_schema_document(openings_contract).unwrap();
        assert_eq!(
            openings_schema["properties"]["result"]["enum"],
            serde_json::json!([
                "opened-valid",
                "opened-invalid-payload-commitment",
                "opened-invalid-ciphertext",
                "admitted-pre-decryption",
                "expired-unopened"
            ])
        );

        let opened_payload_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/opened_payload_diagnostics.jsonl")
            .unwrap();
        let opened_payload_schema = checked_in_schema_document(opened_payload_contract).unwrap();
        assert!(
            opened_payload_schema["required"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("payload_hash"))
        );
        assert!(
            opened_payload_schema["required"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("opened_block_number"))
        );

        let proof_corpus_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "calibration/proof-corpus.jsonl")
            .unwrap();
        let proof_corpus_schema = checked_in_schema_document(proof_corpus_contract).unwrap();
        assert_eq!(
            proof_corpus_schema["properties"]["public_inputs"]["properties"]["anchor"]["properties"]
                ["block_hash"]["pattern"],
            "^0x[0-9a-fA-F]+$"
        );

        let calibration_samples_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "calibration/samples.jsonl")
            .unwrap();
        let calibration_samples_schema =
            checked_in_schema_document(calibration_samples_contract).unwrap();
        assert!(
            calibration_samples_schema["required"]
                .as_array()
                .unwrap()
                .contains(&serde_json::json!("proof_corpus_sample_index"))
        );
        assert_eq!(
            calibration_samples_schema["properties"]["backend"]["enum"],
            serde_json::json!(CALIBRATION_BACKENDS)
        );

        let calibration_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "calibration/verifier-calibration.json")
            .unwrap();
        let calibration_schema = checked_in_schema_document(calibration_contract).unwrap();
        assert_eq!(
            calibration_schema["properties"]["kind"]["const"],
            "verifier"
        );
        assert_eq!(
            calibration_schema["properties"]["mode"]["enum"],
            serde_json::json!(CALIBRATION_MODES)
        );
        assert_eq!(
            calibration_schema["properties"]["backend"]["enum"],
            serde_json::json!(CALIBRATION_BACKENDS)
        );
        assert_eq!(calibration_schema["properties"]["samples"]["minimum"], 1);
        assert_eq!(
            calibration_schema["properties"]["concurrency"]["minimum"],
            1
        );
        assert_eq!(
            calibration_schema["properties"]["latency_ns"]["items"]["type"],
            "integer"
        );
        assert_eq!(
            calibration_schema["properties"]["latency_ns"]["minItems"],
            1
        );
        assert_eq!(
            calibration_schema["properties"]["size_bytes"]["minItems"],
            1
        );
        assert_eq!(
            calibration_schema["properties"]["limitation"]["minLength"],
            1
        );
        assert_eq!(
            calibration_schema["properties"]["artifact_hash"]["pattern"],
            "^0x[0-9a-fA-F]+$"
        );

        let proof_calibration_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "calibration/proof-calibration.json")
            .unwrap();
        let proof_calibration_schema =
            checked_in_schema_document(proof_calibration_contract).unwrap();
        assert_eq!(
            proof_calibration_schema["properties"]["kind"]["const"],
            "prover"
        );
        assert_eq!(
            proof_calibration_schema["properties"]["mode"]["enum"],
            serde_json::json!(CALIBRATION_MODES)
        );
        assert_eq!(
            proof_calibration_schema["properties"]["backend"]["enum"],
            serde_json::json!(CALIBRATION_BACKENDS)
        );
        assert_eq!(
            proof_calibration_schema["properties"]["samples"]["minimum"],
            1
        );
        assert_eq!(
            proof_calibration_schema["properties"]["concurrency"]["minimum"],
            1
        );
        assert_eq!(
            proof_calibration_schema["properties"]["latency_ns"]["minItems"],
            1
        );
        assert_eq!(
            proof_calibration_schema["properties"]["size_bytes"]["minItems"],
            1
        );
        assert_eq!(
            proof_calibration_schema["properties"]["limitation"]["minLength"],
            1
        );
    }

    #[test]
    fn summary_mode_marks_full_only_contracts_not_applicable() {
        let mut run = test_run();
        run.artifact_mode = "summary".into();
        let validations = artifact_file_validations(&run);

        for contract in ARTIFACT_CONTRACTS {
            let validation = validations
                .iter()
                .find(|validation| validation.path == contract.path)
                .unwrap();
            if !contract.applies_to(&run) || contract.full_only {
                assert_eq!(validation.status, ValidationStatus::NotApplicable);
                assert!(validation.omitted_reason.is_some());
            } else {
                assert_eq!(validation.status, ValidationStatus::Pass);
                assert!(validation.omitted_reason.is_none());
            }
        }
    }

    #[test]
    fn artifact_file_validation_fails_missing_schema_and_required_fields() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "steps.jsonl")
            .unwrap();
        fs::write(
            dir.path().join("steps.jsonl"),
            "{\"step_id\":\"prepare-0\",\"label\":\"prepare\",\"elapsed_ns\":1}\n",
        )
        .unwrap();

        let run = test_run();
        let missing_schema = validate_artifact_file(dir.path(), &run, contract);
        assert_eq!(missing_schema.status, ValidationStatus::Fail);
        assert!(
            missing_schema
                .omitted_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("schema steps.schema.json is missing"))
        );

        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::write(dir.path().join("schemas").join("steps.schema.json"), "{}").unwrap();

        let missing_field = validate_artifact_file(dir.path(), &run, contract);
        assert_eq!(missing_field.status, ValidationStatus::Fail);
        assert!(
            missing_field
                .omitted_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("missing required field status"))
        );

        fs::write(
            dir.path().join("steps.jsonl"),
            "{\"step_id\":\"prepare-0\",\"label\":\"prepare\",\"elapsed_ns\":1,\"status\":\"ok\"}\n",
        )
        .unwrap();
        let valid = validate_artifact_file(dir.path(), &run, contract);
        assert_eq!(valid.status, ValidationStatus::Pass);
        assert!(valid.omitted_reason.is_none());
    }

    #[test]
    fn write_artifact_bundle_flushes_large_steps_before_final_validation() {
        let dir = tempfile::tempdir().unwrap();
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let steps = (0..3_000)
            .map(|index| {
                StepMeasurement::ok(
                    format!("prepare-{index}"),
                    format!(
                        "large validation flush regression step {index} with enough label bytes"
                    ),
                    Duration::from_nanos(index as u64),
                )
            })
            .collect();
        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 1,
            reports: vec![ScenarioReport {
                scenario: "local-stream".into(),
                workload: "stream-duration:0".into(),
                status: "completed".into(),
                steps,
            }],
        };

        write_artifact_bundle(dir.path(), &manifest, &summary, &records).unwrap();

        let validation: ValidationReport =
            serde_json::from_str(&fs::read_to_string(dir.path().join("validation.json")).unwrap())
                .unwrap();
        let steps_validation = validation
            .files
            .iter()
            .find(|file| file.path == "steps.jsonl")
            .unwrap();
        assert_eq!(steps_validation.status, ValidationStatus::Pass);
        assert!(steps_validation.omitted_reason.is_none());
    }

    #[test]
    fn artifact_file_validation_runs_external_draft_2020_12_schema() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "steps.jsonl")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::write(
            dir.path().join("schemas").join("steps.schema.json"),
            serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "type": "object",
                "required": ["step_id", "label", "elapsed_ns", "status"],
                "properties": {
                    "step_id": { "type": "string" },
                    "label": { "type": "string" },
                    "elapsed_ns": { "type": "integer" },
                    "status": { "const": "ok" }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            dir.path().join("steps.jsonl"),
            "{\"step_id\":\"prepare-0\",\"label\":\"prepare\",\"elapsed_ns\":\"slow\",\"status\":\"ok\"}\n",
        )
        .unwrap();

        let validation = validate_artifact_file(dir.path(), &test_run(), contract);

        assert_eq!(validation.status, ValidationStatus::Fail);
        assert!(validation.omitted_reason.as_deref().is_some_and(|reason| {
            reason.contains("external draft-2020-12 schema validation failed")
        }));
    }

    #[test]
    fn checked_in_type_rich_schema_rejects_wrong_manifest_type() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "manifest.json")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::write(
            dir.path().join("schemas").join(contract.schema),
            checked_in_schema_document(contract).unwrap().to_string(),
        )
        .unwrap();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &LifecycleRecords::default(),
        );
        let mut manifest_value = serde_json::to_value(manifest).unwrap();
        manifest_value["dirty_worktree"] = serde_json::json!("false");
        fs::write(
            dir.path().join("manifest.json"),
            serde_json::to_string(&manifest_value).unwrap(),
        )
        .unwrap();

        let validation = validate_artifact_file(dir.path(), &test_run(), contract);

        assert_eq!(validation.status, ValidationStatus::Fail);
        assert!(validation.omitted_reason.as_deref().is_some_and(|reason| {
            reason.contains("external draft-2020-12 schema validation failed")
                && reason.contains("not of type 'boolean'")
        }));
    }

    #[test]
    fn checked_in_manifest_claims_schema_rejects_backend_label_drift() {
        let dir = tempfile::tempdir().unwrap();
        let manifest_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "manifest.json")
            .unwrap();
        let claims_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "claims.json")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        for contract in [manifest_contract, claims_contract] {
            fs::write(
                dir.path().join("schemas").join(contract.schema),
                checked_in_schema_document(contract).unwrap().to_string(),
            )
            .unwrap();
        }

        let run = test_run();
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            run.clone(),
            &records,
        );
        let mut manifest_value = serde_json::to_value(manifest).unwrap();
        manifest_value["run"]["chain_backend"] = serde_json::json!("pretend-chain");
        manifest_value["run"]["chain_backend_kind"] = serde_json::json!("pretend-kind");
        manifest_value["run"]["proof_backend"] = serde_json::json!("mystery-prover");
        fs::write(
            dir.path().join("manifest.json"),
            serde_json::to_string(&manifest_value).unwrap(),
        )
        .unwrap();

        let mut claims_value = serde_json::to_value(structured_claims(&run, &records)).unwrap();
        claims_value["backend"] = serde_json::json!("pretend-chain");
        claims_value["proof_backend"] = serde_json::json!("mystery-prover");
        fs::write(
            dir.path().join("claims.json"),
            serde_json::to_string(&claims_value).unwrap(),
        )
        .unwrap();

        let manifest_validation = validate_artifact_file(dir.path(), &run, manifest_contract);
        let claims_validation = validate_artifact_file(dir.path(), &run, claims_contract);

        assert_eq!(manifest_validation.status, ValidationStatus::Fail);
        assert!(
            manifest_validation.omitted_reason.as_deref().is_some_and(
                |reason| reason.contains("external draft-2020-12 schema validation failed")
            )
        );
        assert_eq!(claims_validation.status, ValidationStatus::Fail);
        assert!(
            claims_validation.omitted_reason.as_deref().is_some_and(
                |reason| reason.contains("external draft-2020-12 schema validation failed")
            )
        );
    }

    #[test]
    fn checked_in_manifest_schema_rejects_source_label_drift() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "manifest.json")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::write(
            dir.path().join("schemas").join(contract.schema),
            checked_in_schema_document(contract).unwrap().to_string(),
        )
        .unwrap();

        let run = test_run();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            run.clone(),
            &LifecycleRecords::default(),
        );
        let mut manifest_value = serde_json::to_value(manifest).unwrap();
        manifest_value["run"]["opening_source"] = serde_json::json!("mystery-opening");
        manifest_value["run"]["confirmation_source"] = serde_json::json!("mystery-confirmation");
        fs::write(
            dir.path().join("manifest.json"),
            serde_json::to_string(&manifest_value).unwrap(),
        )
        .unwrap();

        let validation = validate_artifact_file(dir.path(), &run, contract);

        assert_eq!(validation.status, ValidationStatus::Fail);
        assert!(validation.omitted_reason.as_deref().is_some_and(|reason| {
            reason.contains("external draft-2020-12 schema validation failed")
        }));
    }

    #[test]
    fn checked_in_claims_schema_rejects_zk_label_drift() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "claims.json")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::write(
            dir.path().join("schemas").join(contract.schema),
            checked_in_schema_document(contract).unwrap().to_string(),
        )
        .unwrap();

        let run = test_run();
        let records = LifecycleRecords::default();
        let mut claims_value = serde_json::to_value(structured_claims(&run, &records)).unwrap();
        claims_value["zk_evidence_label"] = serde_json::json!("trust-me-zk");
        claims_value["limitations"] = serde_json::json!([""]);
        fs::write(
            dir.path().join("claims.json"),
            serde_json::to_string(&claims_value).unwrap(),
        )
        .unwrap();

        let validation = validate_artifact_file(dir.path(), &run, contract);

        assert_eq!(validation.status, ValidationStatus::Fail);
        assert!(validation.omitted_reason.as_deref().is_some_and(|reason| {
            reason.contains("external draft-2020-12 schema validation failed")
        }));
    }

    #[test]
    fn checked_in_calibration_schema_rejects_label_drift() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "calibration/verifier-calibration.json")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::create_dir_all(dir.path().join("calibration")).unwrap();
        fs::write(
            dir.path().join("schemas").join(contract.schema),
            checked_in_schema_document(contract).unwrap().to_string(),
        )
        .unwrap();
        fs::write(
            dir.path()
                .join("calibration")
                .join("verifier-calibration.json"),
            serde_json::json!({
                "kind": "prover",
                "mode": "simulated",
                "backend": "unknown-backend",
                "samples": 0,
                "concurrency": 0,
                "latency_ns": [],
                "size_bytes": [],
                "artifact_hash": "0x1234",
                "limitation": ""
            })
            .to_string(),
        )
        .unwrap();
        let mut run = test_run();
        run.scenario = "verifier-calibration".into();
        run.stream_config = None;

        let validation = validate_artifact_file(dir.path(), &run, contract);

        assert_eq!(validation.status, ValidationStatus::Fail);
        assert!(validation.omitted_reason.as_deref().is_some_and(|reason| {
            reason.contains("external draft-2020-12 schema validation failed")
        }));
    }

    #[test]
    fn checked_in_validation_schema_rejects_report_label_drift() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "validation.json")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::write(
            dir.path().join("schemas").join(contract.schema),
            checked_in_schema_document(contract).unwrap().to_string(),
        )
        .unwrap();
        let gates = VALIDATION_GATE_NAMES
            .iter()
            .map(|gate| {
                serde_json::json!({
                    "gate": gate,
                    "status": "pass",
                    "details": "ok"
                })
            })
            .collect::<Vec<_>>();
        let mut validation = serde_json::json!({
            "schema_version": 1,
            "status": "pass",
            "paper_usable": true,
            "gates": gates,
            "files": artifact_file_validations(&test_run()),
            "deterministic_replay_hash": "0x1234",
            "count_reconciliation": {
                "prepared": 0,
                "submitted": 0,
                "candidate_records": 0,
                "selected_candidates": 0,
                "inclusions": 0,
                "confirmed_artifacts": 0,
                "filtering_records": 0,
                "errors": 0
            },
            "dirty_worktree": false,
            "command_line": ["ghostpool-harness"]
        });
        validation["gates"][0]["gate"] = serde_json::json!("trust-me");
        validation["gates"][0]["status"] = serde_json::json!("not-applicable");
        validation["files"][0]["path"] = serde_json::json!("unknown.json");
        validation["files"][0]["privacy_class"] = serde_json::json!("unknown-privacy");
        fs::write(
            dir.path().join("validation.json"),
            serde_json::to_string(&validation).unwrap(),
        )
        .unwrap();

        let validation = validate_artifact_file(dir.path(), &test_run(), contract);

        assert_eq!(validation.status, ValidationStatus::Fail);
        assert!(validation.omitted_reason.as_deref().is_some_and(|reason| {
            reason.contains("external draft-2020-12 schema validation failed")
        }));
    }

    #[test]
    fn checked_in_replay_input_schema_rejects_malformed_recorded_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "evidence/replay_inputs.jsonl")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::create_dir_all(dir.path().join("evidence")).unwrap();
        fs::write(
            dir.path().join("schemas").join(contract.schema),
            checked_in_schema_document(contract).unwrap().to_string(),
        )
        .unwrap();
        fs::write(
            dir.path().join("evidence").join("replay_inputs.jsonl"),
            serde_json::json!({
                "privacy_class": "restricted-diagnostic",
                "user_label": "alice",
                "tx_source": "external-signer",
                "sender": "0x4444444444444444444444444444444444444444",
                "nonce": 1,
                "anchor": {
                    "block_hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
                    "block_number": 7,
                    "state_root": "0x2222222222222222222222222222222222222222222222222222222222222222",
                    "base_fee_per_gas": "0x1"
                },
                "signed_tx": "0x01",
                "signed_tx_len": 1,
                "signed_tx_hash": "0x3333333333333333333333333333333333333333333333333333333333333333",
                "account_proof": {
                    "account_rlp": [128],
                    "proof_nodes": ["0x01"]
                },
                "witness_report": {
                    "provider_kind": "local-synthetic",
                    "exact_block_hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
                    "chain_id": 1,
                    "address_disclosed": false,
                    "nonce_disclosed": false,
                    "remote_endpoint_used": false,
                    "disclosure": "schema regression"
                },
                "expected_envelope": {
                    "nullifier": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "tx_commit": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "payload_commitment": "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    "ciphertext_commitment": "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                    "ciphertext_len": 1,
                    "ciphertext_hash": "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
                    "encryption_label": "local deterministic encryption",
                    "encryption_randomness": "deterministic-local-fixed-rng",
                    "encryption_epoch": "local-epoch",
                    "encryption_seed": 1
                },
                "recorded_envelope": {
                    "ciphertext": [1],
                    "encryption_header": {
                        "scheme_id": 1,
                        "key_provider_id": "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                        "key_id_or_epoch": [],
                        "public_encryption_transcript": []
                    },
                    "payload_commitment": "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                    "ciphertext_commitment": "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                    "nullifier": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "leaf_proof": {
                        "data": "not-bytes",
                        "size_hint": 1
                    },
                    "public_meta": {
                        "gas_limit": 21000,
                        "max_fee_per_gas": "0x1",
                        "max_priority_fee_per_gas": "0x1"
                    },
                    "tx_commit": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    "anchor": {
                        "block_hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
                        "block_number": 7,
                        "state_root": "0x2222222222222222222222222222222222222222222222222222222222222222",
                        "base_fee_per_gas": "0x1"
                    },
                    "chain_id": 1,
                    "protocol_version": 1
                }
            })
            .to_string()
                + "\n",
        )
        .unwrap();

        let validation = validate_artifact_file(dir.path(), &test_run(), contract);

        assert_eq!(validation.status, ValidationStatus::Fail);
        assert!(validation.omitted_reason.as_deref().is_some_and(|reason| {
            reason.contains("external draft-2020-12 schema validation failed")
                && reason.contains("not of type 'array'")
        }));
    }

    #[test]
    fn artifact_file_validation_rejects_plot_count_drift() {
        let dir = tempfile::tempdir().unwrap();
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 1,
            reports: vec![ScenarioReport {
                scenario: manifest.run.scenario.clone(),
                workload: manifest.run.workload.clone(),
                status: "completed".into(),
                steps: Vec::new(),
            }],
        };
        write_artifact_bundle(dir.path(), &manifest, &summary, &records).unwrap();
        fs::write(
            dir.path().join("plots").join("counts.csv"),
            "name,value\nprepared,1\nsubmitted,0\nselected_candidates,0\ninclusions,0\nconfirmed_artifacts,0\nerrors,0\n",
        )
        .unwrap();

        let metrics = build_metrics(&manifest.run, &summary, &records);
        let claims = structured_claims(&manifest.run, &records);
        let files =
            validate_artifact_files(dir.path(), &manifest, &summary, &records, &metrics, &claims);
        let counts = files
            .iter()
            .find(|file| file.path == "plots/counts.csv")
            .unwrap();

        assert_eq!(counts.status, ValidationStatus::Fail);
        assert!(counts.omitted_reason.as_deref().is_some_and(|reason| {
            reason.contains("plots/counts.csv does not match lifecycle-derived CSV")
        }));
    }

    #[test]
    fn artifact_file_validation_rejects_steps_jsonl_drift() {
        let dir = tempfile::tempdir().unwrap();
        let records = LifecycleRecords::default();
        let manifest = HarnessManifest::from_descriptor(
            vec!["ghostpool-harness".into()],
            test_run(),
            &records,
        );
        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 1,
            reports: vec![ScenarioReport {
                scenario: manifest.run.scenario.clone(),
                workload: manifest.run.workload.clone(),
                status: "completed".into(),
                steps: Vec::new(),
            }],
        };
        write_artifact_bundle(dir.path(), &manifest, &summary, &records).unwrap();
        fs::write(
            dir.path().join("steps.jsonl"),
            "{\"step_id\":\"extra\",\"label\":\"extra\",\"elapsed_ns\":1,\"status\":\"ok\"}\n",
        )
        .unwrap();

        let metrics = build_metrics(&manifest.run, &summary, &records);
        let claims = structured_claims(&manifest.run, &records);
        let files =
            validate_artifact_files(dir.path(), &manifest, &summary, &records, &metrics, &claims);
        let steps = files
            .iter()
            .find(|file| file.path == "steps.jsonl")
            .unwrap();

        assert_eq!(steps.status, ValidationStatus::Fail);
        assert!(
            steps.omitted_reason.as_deref().is_some_and(|reason| {
                reason.contains("steps.jsonl does not match validated in-memory artifact")
            }),
            "unexpected steps validation: {steps:#?}"
        );
    }

    #[test]
    fn artifact_file_validation_rejects_metric_csv_drift() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "metrics/metrics.csv")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::create_dir_all(dir.path().join("metrics")).unwrap();
        fs::write(
            dir.path().join("schemas").join(contract.schema),
            checked_in_schema_document(contract).unwrap().to_string(),
        )
        .unwrap();
        fs::write(
            dir.path().join("metrics").join("metrics.csv"),
            "run_id,name,unit,value,dimensions\nartifact-test,runs,count,2,{}\n",
        )
        .unwrap();
        let expected = vec![MetricRecord {
            privacy_class: "aggregate".into(),
            run_id: "artifact-test".into(),
            name: "runs".into(),
            unit: "count".into(),
            value: 1.0,
            dimensions: BTreeMap::new(),
        }];
        let run = test_run();
        let context = ArtifactValidationContext {
            run: &run,
            manifest: None,
            summary: None,
            records: None,
            metrics: Some(&expected),
            claims: None,
        };

        let validation = validate_artifact_file_with_context(dir.path(), &context, contract);

        assert_eq!(validation.status, ValidationStatus::Fail);
        assert!(validation.omitted_reason.as_deref().is_some_and(|reason| {
            reason.contains("metrics/metrics.csv does not match validated in-memory metrics")
        }));
    }

    #[test]
    fn artifact_file_validation_rejects_claims_json_drift() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "claims.json")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::write(
            dir.path().join("schemas").join(contract.schema),
            checked_in_schema_document(contract).unwrap().to_string(),
        )
        .unwrap();
        let records = LifecycleRecords::default();
        let expected = structured_claims(&test_run(), &records);
        let mut drifted = expected.clone();
        drifted.scenario = "wrong-scenario".into();
        fs::write(
            dir.path().join("claims.json"),
            serde_json::to_string(&drifted).unwrap(),
        )
        .unwrap();
        let run = test_run();
        let context = ArtifactValidationContext {
            run: &run,
            manifest: None,
            summary: None,
            records: None,
            metrics: None,
            claims: Some(&expected),
        };

        let validation = validate_artifact_file_with_context(dir.path(), &context, contract);

        assert_eq!(validation.status, ValidationStatus::Fail);
        assert!(validation.omitted_reason.as_deref().is_some_and(|reason| {
            reason.contains("claims.json does not match validated in-memory claims")
        }));
    }

    #[test]
    fn csv_contract_validation_enforces_row_types_and_quoted_cells() {
        let dir = tempfile::tempdir().unwrap();
        let counts_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "plots/counts.csv")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::create_dir_all(dir.path().join("plots")).unwrap();
        fs::write(
            dir.path().join("schemas").join(counts_contract.schema),
            checked_in_schema_document(counts_contract)
                .unwrap()
                .to_string(),
        )
        .unwrap();
        fs::write(
            dir.path().join("plots").join("counts.csv"),
            "name,value\nprepared,not-a-count\n",
        )
        .unwrap();

        let invalid_counts = validate_artifact_file(dir.path(), &test_run(), counts_contract);

        assert_eq!(invalid_counts.status, ValidationStatus::Fail);
        assert!(
            invalid_counts
                .omitted_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("not an unsigned integer"))
        );

        let metrics_contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "metrics/metrics.csv")
            .unwrap();
        fs::create_dir_all(dir.path().join("metrics")).unwrap();
        fs::write(
            dir.path().join("schemas").join(metrics_contract.schema),
            checked_in_schema_document(metrics_contract)
                .unwrap()
                .to_string(),
        )
        .unwrap();
        fs::write(
            dir.path().join("metrics").join("metrics.csv"),
            "run_id,name,unit,value,dimensions\nr,latency,ns,1.5,\"{\"\"p50\"\":\"\"1\"\",\"\"p95\"\":\"\"2\"\"}\"\n",
        )
        .unwrap();

        let valid_metrics = validate_artifact_file(dir.path(), &test_run(), metrics_contract);

        assert_eq!(valid_metrics.status, ValidationStatus::Pass);
        assert!(valid_metrics.omitted_reason.is_none());
    }

    #[test]
    fn jsonl_contract_validation_enforces_expected_privacy_class() {
        let dir = tempfile::tempdir().unwrap();
        let contract = ARTIFACT_CONTRACTS
            .iter()
            .find(|contract| contract.path == "metrics/metrics.jsonl")
            .unwrap();
        fs::create_dir_all(dir.path().join("schemas")).unwrap();
        fs::create_dir_all(dir.path().join("metrics")).unwrap();
        fs::write(dir.path().join("schemas").join(contract.schema), "{}").unwrap();
        fs::write(
            dir.path().join("metrics").join("metrics.jsonl"),
            "{\"privacy_class\":\"restricted-diagnostic\",\"run_id\":\"r\",\"name\":\"runs\",\"unit\":\"count\",\"value\":1,\"dimensions\":{}}\n",
        )
        .unwrap();

        let validation = validate_artifact_file(dir.path(), &test_run(), contract);
        assert_eq!(validation.status, ValidationStatus::Fail);
        assert!(
            validation
                .omitted_reason
                .as_deref()
                .is_some_and(|reason| reason.contains("privacy_class"))
        );
    }
}
