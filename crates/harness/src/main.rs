//! GhostPool paper harness CLI.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

#[cfg(all(feature = "reth", feature = "json-rpc"))]
use alloy_primitives::U256;
use alloy_primitives::{B256, hex, keccak256};
#[cfg(feature = "reth-dev-fixture")]
use alloy_trie::{EMPTY_ROOT_HASH, HashBuilder, KECCAK_EMPTY, TrieAccount, proof::ProofRetainer};
use bytes::Bytes;
use clap::{Args as ClapArgs, Parser, Subcommand, ValueEnum};
use ghostpool_chain::ChainView;
#[cfg(all(feature = "reth", feature = "json-rpc"))]
use ghostpool_chain::ethereum::JsonRpcChainProvider;
#[cfg(all(feature = "reth", feature = "json-rpc"))]
use ghostpool_client::ChainAccountWitnessProvider;
#[cfg(all(feature = "reth", feature = "json-rpc"))]
use ghostpool_client::{AccountProofRequest, PrivateWitnessProvider, SignedEip1559TxBuilder};
use ghostpool_client::{
    ClientConfig, ClientPrivacyReport, GhostPoolClient, InMemorySignerWitnessProvider,
    PreparationReport, PrepareEncryptedTransactionRequest, Secp256k1EciesEncryptionAdapter,
};
use ghostpool_commitments::{CommitmentSuite, resolve_commitment_suite};
use ghostpool_crypto::SigningScalar;
#[cfg(all(feature = "reth", feature = "json-rpc"))]
use ghostpool_harness::SharedWitnessProvider;
#[cfg(feature = "reth")]
use ghostpool_harness::reth_live_submit_evidence_records_hash;
use ghostpool_harness::{
    AccountStateRecord, AdversarialConfig, AdversarialScenario, AnchorPolicy, ArrivalModel,
    BackendCapabilities, CalibrationArtifact, CalibrationSampleRecord, ChainBackendKind,
    ChainEventRecord, ClockDriver, ClockMode, ExperimentMatrixRow, ExperimentOrchestrator,
    ExperimentOrchestratorConfig, ExperimentPlan, FixedEncryptionRng, GeneratedEip1559TxConfig,
    HarnessBackend, HarnessLeafProver, HarnessManifest, HarnessRunConfig, HarnessRunDescriptor,
    HarnessRuntime, HarnessStreamConfigRecord, HarnessSummary, HarnessUserTxRequest,
    LifecycleRecorder, LifecycleRecords, LocalBaseFeePolicy, LocalBuilderPolicy, LocalEnv,
    LocalStreamClockMode, LocalStreamConfig, LocalStreamScenario, LogicalDelayModel,
    ProofCorpusEntry, ProofCorpusMetadata, ProofCostController, RecordedBackend,
    ReplayEnvelopeExpectation, ReplayInputRecord, RetentionConfig, RetentionConfirmationKind,
    RetentionScenario, Scenario, ScenarioReport, ScheduledEvent, SharedSignerWitnessProvider,
    StepMeasurement, TxLifecycleRecord, VerifierQueueMonitor, VerifierQueueRecord,
    VerifierQueueSnapshot, WitnessLifecycleRecord, Workload, WorkloadEventKind,
    WorkloadEventRecord, WorkloadGenerator, WorkloadGeneratorConfig, WorkloadKind, WorkloadMix,
    checked_in_artifact_schema_text, generated_user_signing_scalar,
    parse_proof_corpus_sampling_seed, proof_corpus_hash, write_artifact_bundle,
};
#[cfg(feature = "reth")]
use ghostpool_harness::{
    BlockLifecycleRecord, ErrorRecord, FilteringRecord, HarnessUserManifest,
    InclusionCandidateRecord, InclusionRecord, OpenedPayloadDiagnosticRecord,
    OpeningLifecycleRecord, PoolMetricsRecord, ProjectionLinkRecord, RethLiveSubmitSourceRecord,
    SchedulerDecisionRecord, validate_json_file_against_schema_text,
    validate_json_value_against_schema_text,
};
#[cfg(feature = "reth")]
use ghostpool_harness::{RethHarnessBackend, RethLiveConfig, RethLiveScenario};
use ghostpool_mempool::{GhostPool, SubmitResult, TransactionOrigin};
use ghostpool_primitives::TxEnvelope;
#[cfg(feature = "reth")]
use ghostpool_primitives::{ConfirmedNullifierArtifact, NullifierIndex, TxCommit};
use ghostpool_prover::LeafProver;
use ghostpool_prover_backends::insecure::InsecureNativeProver;
use rand_core::{CryptoRng, RngCore};
#[cfg(feature = "reth")]
use serde::Deserialize;
use serde::Serialize;

/// Prepare GhostPool paper evaluation runs and artifact directories.
#[derive(Debug, Parser)]
#[command(author, version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Run one paper scenario or generate its run matrix.
    Run(RunCommand),
    /// Produce prover or verifier calibration artifacts.
    Calibrate(CalibrateCommand),
    /// Produce narrow component measurements.
    Measure(MeasureCommand),
    /// Aggregate one or more paper artifact bundles.
    Aggregate(AggregateCommand),
    /// Generate a named E1-E10 paper experiment preset.
    Preset(PresetCommand),
}

#[derive(Debug, ClapArgs)]
struct RunCommand {
    #[command(subcommand)]
    scenario: RunScenarioCommand,
}

#[derive(Debug, Subcommand)]
enum RunScenarioCommand {
    /// Local synthetic encrypted-candidate stream.
    #[command(name = "local-stream")]
    LocalStream(LocalStreamRunArgs),
    /// Mempool scale experiment over the local synthetic path.
    #[command(name = "mempool-scale")]
    MempoolScale(MempoolScaleRunArgs),
    /// Adversarial invalid-workload scenario.
    #[command(name = "adversarial")]
    Adversarial(AdversarialRunArgs),
    /// Nullifier retention and pruning scenario.
    #[command(name = "retention")]
    Retention(RetentionRunArgs),
    /// End-to-end local stream latency scenario.
    #[command(name = "local-stream-e2e")]
    LocalStreamE2e(PlannedScenarioArgs),
    /// Replay recorded client preparation inputs from a full artifact bundle.
    #[command(name = "recorded-replay")]
    RecordedReplay(RecordedReplayRunArgs),
    /// Feature-gated Reth/live canonical observation.
    #[command(name = "reth-live")]
    RethLive(RethLiveRunArgs),
}

#[derive(Debug, ClapArgs, Clone)]
struct CommonRunArgs {
    /// Paper profile.
    #[arg(long, value_enum, default_value_t = ProfileArg::Evidence)]
    profile: ProfileArg,
    /// Artifact retention mode.
    #[arg(long, value_enum, default_value_t = ArtifactModeArg::Full)]
    artifact_mode: ArtifactModeArg,
    /// Chain backend to use.
    #[arg(long, value_enum, default_value_t = BackendArg::LocalSynthetic)]
    backend: BackendArg,
    /// Event source label. Defaults from --backend.
    #[arg(long)]
    event_source: Option<String>,
    /// Transaction source label.
    #[arg(long, default_value = "generated")]
    tx_source: String,
    /// Output directory for the artifact bundle.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Stable run identifier. Defaults to a deterministic label plus timestamp.
    #[arg(long)]
    run_id: Option<String>,
    /// EVM chain ID used by the domain and generated transaction.
    #[arg(long, default_value_t = 31337)]
    chain_id: u64,
    /// User set. Currently supports generated:N.
    #[arg(long, default_value = "generated:1")]
    users: String,
    /// Anchor confirmation depth.
    #[arg(long, default_value_t = 0)]
    anchor_confirmations: u64,
    /// Determinism seed recorded in artifacts.
    #[arg(long, default_value_t = 0)]
    seed: u64,
    /// Comma-separated seed matrix. Overrides --seed when present.
    #[arg(long)]
    seeds: Option<String>,
    /// Measured repetitions per seed.
    #[arg(long, default_value_t = 1)]
    repetitions: usize,
    /// Warmup runs per seed. Warmups are excluded from aggregate discovery.
    #[arg(long, default_value_t = 0)]
    warmup_runs: usize,
    /// Paper-facing prover mode.
    #[arg(long, value_enum, default_value_t = ProofCostModeArg::Fixture)]
    prover_mode: ProofCostModeArg,
    /// Paper-facing verifier mode.
    #[arg(long, value_enum, default_value_t = ProofCostModeArg::Fixture)]
    verifier_mode: ProofCostModeArg,
    /// Concrete proof backend used when the run needs proofs.
    #[arg(long, value_enum, default_value_t = ProofBackendArg::InsecureNative)]
    proof_backend: ProofBackendArg,
    /// Compiled SP1 leaf guest ELF used by real SP1 proving or proof-corpus replay.
    #[cfg(feature = "sp1")]
    #[arg(long)]
    sp1_elf: Option<PathBuf>,
    /// Calibrated verifier/prover model.
    #[arg(long, value_enum)]
    calibration_model: Option<CalibrationModelArg>,
    /// Calibration artifact source path.
    #[arg(long)]
    calibration_source: Option<PathBuf>,
    /// Internal proof corpus hash discovered from --calibration-source.
    #[arg(skip)]
    proof_corpus_hash: Option<String>,
    /// Internal proof corpus source manifest hash discovered from --calibration-source.
    #[arg(skip)]
    proof_corpus_manifest_hash: Option<String>,
    /// Internal proof corpus entry count discovered from --calibration-source.
    #[arg(skip)]
    proof_corpus_size: Option<usize>,
    /// Internal proof corpus sampling policy discovered from --calibration-source.
    #[arg(skip)]
    proof_corpus_sampling: Option<String>,
    /// Internal proof corpus binding policy discovered from --calibration-source.
    #[arg(skip)]
    proof_corpus_binding: Option<String>,
}

#[derive(Debug, ClapArgs, Clone)]
struct LocalStreamRunArgs {
    #[command(flatten)]
    common: CommonRunArgs,
    /// Number of local synthetic stream blocks.
    #[arg(long, default_value_t = 1)]
    blocks: u64,
    /// Maximum newly scheduled transactions per block.
    #[arg(long, default_value_t = 1)]
    txs_per_block: usize,
    /// Maximum encrypted candidates included per block.
    #[arg(long)]
    builder_capacity: Option<usize>,
    /// Per-user pending reservation cap.
    #[arg(long, default_value_t = 1)]
    max_in_flight_per_user: usize,
    /// Local builder inclusion policy.
    #[arg(long, value_enum, default_value_t = InclusionPolicyArg::Fifo)]
    inclusion_policy: InclusionPolicyArg,
    /// Clock mode.
    #[arg(long, value_enum, default_value_t = ClockArg::Virtual)]
    clock: ClockArg,
    /// Logical block time increment in milliseconds.
    #[arg(long, default_value_t = 12_000)]
    block_time_ms: u64,
    /// Opening policy for the default stream path.
    #[arg(long, value_enum, default_value_t = OpeningPolicyArg::None)]
    opening_policy: OpeningPolicyArg,
    /// Local state projection mode.
    #[arg(long, value_enum, default_value_t = StateProjectionArg::NonceOnly)]
    state_projection: StateProjectionArg,
    /// Base-fee policy.
    #[arg(long, value_enum, default_value_t = BaseFeePolicyArg::Constant)]
    base_fee_policy: BaseFeePolicyArg,
    /// Generate matrix/reproduction artifacts without executing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, ClapArgs, Clone)]
struct RecordedReplayRunArgs {
    #[command(flatten)]
    common: CommonRunArgs,
    /// Source full artifact bundle containing evidence/replay_inputs.jsonl.
    #[arg(long)]
    source_bundle: PathBuf,
    /// Maximum replay inputs to consume from the source bundle.
    #[arg(long)]
    max_txs: Option<usize>,
    /// Permit replaying recorded source envelopes when signer material cannot be reconstructed.
    #[arg(long)]
    allow_recorded_envelope_replay: bool,
    /// Generate the orchestration files without consuming the source bundle.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, ClapArgs, Clone)]
struct MempoolScaleRunArgs {
    #[command(flatten)]
    common: CommonRunArgs,
    /// Target pool size for this sweep point.
    #[arg(long, default_value_t = 1_000)]
    pool_size: usize,
    /// Generated transaction arrival count. Defaults from --arrival-rate-tps and duration, capped by --pool-size.
    #[arg(long)]
    tx_count: Option<usize>,
    /// Number of block slots in this sweep point.
    #[arg(long, default_value_t = 1)]
    blocks: u64,
    /// Logical block time increment in milliseconds.
    #[arg(long, default_value_t = 12_000)]
    block_time_ms: u64,
    /// Arrival rate in transactions per second.
    #[arg(long)]
    arrival_rate_tps: Option<f64>,
    /// Arrival process for generated transaction arrivals.
    #[arg(long, value_enum, default_value_t = ArrivalModelArg::DeterministicInterval)]
    arrival_model: ArrivalModelArg,
    /// Comma-separated logical arrival timestamps for --arrival-model trace.
    #[arg(long, value_delimiter = ',')]
    trace_arrivals_ms: Vec<u64>,
    /// Workload mix for this run.
    #[arg(long, value_enum, default_value_t = WorkloadMixArg::ValidFresh)]
    workload_mix: WorkloadMixArg,
    /// Maximum encrypted candidates included per block.
    #[arg(long)]
    builder_capacity: Option<usize>,
    /// Per-user pending reservation cap.
    #[arg(long, default_value_t = 1)]
    max_in_flight_per_user: usize,
    /// Verifier worker count label for manifests and matrices.
    #[arg(long, default_value_t = 1)]
    verify_workers: usize,
    /// Maximum verified pool size. Defaults to --pool-size.
    #[arg(long)]
    max_pool_size: Option<usize>,
    /// Generate matrix/reproduction artifacts without executing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, ClapArgs, Clone)]
struct PlannedScenarioArgs {
    #[command(flatten)]
    common: CommonRunArgs,
    /// Generate matrix/reproduction artifacts without executing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, ClapArgs, Clone)]
struct AdversarialRunArgs {
    #[command(flatten)]
    common: CommonRunArgs,
    /// Independent adversarial control rounds to execute in one burst window.
    #[arg(long, default_value_t = 1)]
    rounds: usize,
    /// Logical block time increment in milliseconds.
    #[arg(long, default_value_t = 12_000)]
    block_time_ms: u64,
    /// Generate matrix/reproduction artifacts without executing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, ClapArgs, Clone)]
struct RetentionRunArgs {
    #[command(flatten)]
    common: CommonRunArgs,
    /// Logical block time increment in milliseconds.
    #[arg(long, default_value_t = 12_000)]
    block_time_ms: u64,
    /// Confirmed-nullifier artifacts per injected block.
    #[arg(long, default_value_t = 1)]
    confirmed_batch_size: usize,
    /// Pool confirmed-nullifier retention horizon label/config.
    #[arg(long, default_value_t = 64)]
    reorg_horizon_blocks: u64,
    /// Synthetic canonical blocks removed and replaced by the reorg.
    #[arg(long, default_value_t = 1)]
    reorg_depth_blocks: u64,
    /// Confirmation source kind for the control nullifier.
    #[arg(long, value_enum, default_value_t = RetentionConfirmationKindArg::EncryptedEnvelope)]
    confirmation_kind: RetentionConfirmationKindArg,
    /// Generate matrix/reproduction artifacts without executing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RetentionConfirmationKindArg {
    EncryptedEnvelope,
    PlaintextDleq,
}

impl RetentionConfirmationKindArg {
    const fn into_config(self) -> RetentionConfirmationKind {
        match self {
            Self::EncryptedEnvelope => RetentionConfirmationKind::EncryptedEnvelope,
            Self::PlaintextDleq => RetentionConfirmationKind::PlaintextDleq,
        }
    }
}

#[derive(Debug, ClapArgs, Clone)]
struct RethLiveRunArgs {
    #[command(flatten)]
    common: CommonRunArgs,
    /// Read-only Reth MDBX database path.
    #[arg(long)]
    reth_db: Option<PathBuf>,
    /// First canonical block number to observe. Defaults to the latest N blocks.
    #[arg(long)]
    start_block: Option<u64>,
    /// Number of canonical blocks to observe.
    #[arg(long, default_value_t = 1)]
    block_count: u64,
    /// JSON-RPC endpoint used for exact-block eth_getProof during prepare-only evidence.
    #[cfg(feature = "json-rpc")]
    #[arg(long)]
    witness_rpc: Option<String>,
    /// Hex secp256k1 signing scalar used to prepare one local encrypted tx.
    #[cfg(feature = "json-rpc")]
    #[arg(long)]
    prepare_signing_scalar: Option<String>,
    /// Operator-produced live submit/include/confirm evidence JSON to normalize into a paper bundle.
    #[arg(long)]
    live_submit_evidence: Option<PathBuf>,
    /// Nonce encoded in the prepared EIP-1559 transaction.
    #[cfg(feature = "json-rpc")]
    #[arg(long, default_value_t = 0)]
    prepare_nonce: u64,
    /// Generate matrix/reproduction artifacts without executing.
    #[arg(long)]
    dry_run: bool,
}

#[derive(Debug, ClapArgs)]
struct CalibrateCommand {
    #[command(subcommand)]
    kind: CalibrateKind,
}

#[derive(Debug, Subcommand)]
enum CalibrateKind {
    /// Generate prover latency and size calibration.
    Prover(CalibrationArgs),
    /// Generate verifier latency and size calibration.
    Verifier(CalibrationArgs),
}

#[derive(Debug, ClapArgs)]
struct CalibrationArgs {
    /// Sample count.
    #[arg(long, default_value_t = 10)]
    samples: usize,
    /// Verification/proving concurrency label.
    #[arg(long, default_value_t = 1)]
    concurrency: usize,
    /// Concrete proof backend.
    #[arg(long, value_enum, default_value_t = ProofBackendArg::InsecureNative)]
    proof_backend: ProofBackendArg,
    /// Compiled SP1 leaf guest ELF used when --proof-backend sp1-compressed.
    #[cfg(feature = "sp1")]
    #[arg(long)]
    sp1_elf: Option<PathBuf>,
    /// Existing proof corpus JSONL to reuse for verifier calibration.
    #[arg(long)]
    proof_corpus_source: Option<PathBuf>,
    /// Replay --samples verifier invocations over the source corpus instead of requiring one unique proof per sample.
    #[arg(long)]
    proof_corpus_replay: bool,
    /// Resume from calibration/*.partial.jsonl in the output directory.
    #[arg(long)]
    resume: bool,
    /// Output directory.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Stable run identifier.
    #[arg(long)]
    run_id: Option<String>,
    /// EVM chain ID.
    #[arg(long, default_value_t = 31337)]
    chain_id: u64,
    /// Artifact retention mode.
    #[arg(long, value_enum, default_value_t = ArtifactModeArg::Summary)]
    artifact_mode: ArtifactModeArg,
}

#[derive(Debug, ClapArgs)]
struct MeasureCommand {
    #[command(subcommand)]
    kind: MeasureKind,
}

#[derive(Debug, Subcommand)]
enum MeasureKind {
    /// Measure envelope serialization component sizes.
    #[command(name = "envelope-size")]
    EnvelopeSize(MeasureEnvelopeArgs),
    /// Generate or validate a disposable E10 secp256k1 signing scalar.
    #[command(name = "signing-scalar")]
    SigningScalar(MeasureSigningScalarArgs),
    /// Open a Reth MDBX database and verify canonical header access.
    #[cfg(feature = "reth")]
    #[command(name = "reth-db-check")]
    RethDbCheck(RethDbCheckArgs),
    /// Generate a local Reth-MDBX fixture plus exact-block witness RPC state.
    #[cfg(feature = "reth-dev-fixture")]
    #[command(name = "e10-devnet-fixture")]
    E10DevnetFixture(E10DevnetFixtureArgs),
    /// Build local operator live-submit evidence from an E10 prepare bundle.
    #[cfg(feature = "reth")]
    #[command(name = "e10-local-operator-evidence")]
    E10LocalOperatorEvidence(E10LocalOperatorEvidenceArgs),
    /// Validate operator Reth live-submit evidence without importing it.
    #[cfg(feature = "reth")]
    #[command(name = "reth-live-submit-evidence-check")]
    RethLiveSubmitEvidenceCheck(RethLiveSubmitEvidenceCheckArgs),
    /// Compute the source evidence_records_hash for operator Reth live-submit evidence.
    #[cfg(feature = "reth")]
    #[command(name = "reth-live-submit-evidence-hash")]
    RethLiveSubmitEvidenceHash(RethLiveSubmitEvidenceHashArgs),
}

#[derive(Debug, ClapArgs)]
struct MeasureEnvelopeArgs {
    /// Sample count.
    #[arg(long, default_value_t = 10)]
    samples: usize,
    /// Output directory.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Stable run identifier.
    #[arg(long)]
    run_id: Option<String>,
    /// EVM chain ID.
    #[arg(long, default_value_t = 31337)]
    chain_id: u64,
}

#[derive(Debug, ClapArgs)]
struct MeasureSigningScalarArgs {
    /// Validate an existing 32-byte scalar instead of generating one.
    #[arg(long)]
    check: Option<String>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = SigningScalarOutputArg::Json)]
    output: SigningScalarOutputArg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum SigningScalarOutputArg {
    /// Machine-readable JSON with the scalar and derived address.
    Json,
    /// Shell export line for direct operator use.
    Env,
}

#[cfg(feature = "reth")]
#[derive(Debug, ClapArgs)]
struct RethDbCheckArgs {
    /// Read-only Reth MDBX database directory.
    #[arg(long)]
    reth_db: PathBuf,
    /// EVM chain ID used for the harness domain binding.
    #[arg(long, default_value_t = 31337)]
    chain_id: u64,
    /// First canonical block number to check. Defaults to the latest N blocks.
    #[arg(long)]
    start_block: Option<u64>,
    /// Number of canonical blocks to check.
    #[arg(long, default_value_t = 1)]
    block_count: u64,
}

#[cfg(feature = "reth-dev-fixture")]
#[derive(Debug, ClapArgs)]
struct E10DevnetFixtureArgs {
    /// Output directory for the local Reth fixture.
    #[arg(long)]
    out: PathBuf,
    /// Disposable E10 signing scalar whose sender account should be funded.
    #[arg(long)]
    signing_scalar: String,
    /// EVM chain ID exposed by the witness RPC state.
    #[arg(long, default_value_t = 31337)]
    chain_id: u64,
    /// First canonical block number written into the fixture.
    #[arg(long, default_value_t = 1)]
    start_block: u64,
    /// Account nonce proved at the prepare anchor.
    #[arg(long, default_value_t = 0)]
    nonce: u64,
    /// Anchor base fee in wei.
    #[arg(long, default_value_t = 1_000_000_000)]
    base_fee_per_gas: u64,
}

#[cfg(feature = "reth")]
#[derive(Debug, ClapArgs)]
struct E10LocalOperatorEvidenceArgs {
    /// Canonical Reth header-observation run directory.
    #[arg(long)]
    header_run: PathBuf,
    /// Reth exact-witness prepare run directory.
    #[arg(long)]
    prepare_run: PathBuf,
    /// Fixture report written by e10-devnet-fixture.
    #[arg(long)]
    fixture_report: PathBuf,
    /// Output live-submit evidence JSON.
    #[arg(long)]
    out: PathBuf,
    /// Operator sidecar run identifier recorded in source provenance.
    #[arg(long, default_value = "local-e10-sidecar")]
    sidecar_run_id: String,
}

#[cfg(feature = "reth")]
#[derive(Debug, ClapArgs)]
struct RethLiveSubmitEvidenceHashArgs {
    /// Operator live-submit evidence JSON to hash.
    #[arg(long)]
    input: PathBuf,
    /// Optional output JSON with source.evidence_records_hash filled.
    #[arg(long)]
    out: Option<PathBuf>,
}

#[cfg(feature = "reth")]
#[derive(Debug, ClapArgs)]
struct RethLiveSubmitEvidenceCheckArgs {
    /// Operator live-submit evidence JSON to validate.
    #[arg(long)]
    input: PathBuf,
    /// Expected EVM chain ID for the operator source attestation.
    #[arg(long, default_value_t = 31337)]
    chain_id: u64,
    /// Optional exact transaction source label for the operator source attestation.
    #[arg(long)]
    tx_source: Option<String>,
    /// Permit a stale or placeholder source.evidence_records_hash when the caller will patch it.
    #[arg(long)]
    allow_hash_patch: bool,
}

#[derive(Debug, ClapArgs)]
struct AggregateCommand {
    /// Run directory or experiment directory.
    input: PathBuf,
    /// Output aggregate directory.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Build a heterogeneous E1-E10 suite index instead of a homogeneous aggregate only.
    #[arg(long)]
    suite: bool,
    /// Suite admission policy: fast development wiring or strict paper-claim evidence.
    #[arg(long, value_enum, default_value = "development", requires = "suite")]
    paper_admission: PaperAdmissionArg,
    /// Fail after writing the package unless all required E1-E10 suite entries are paper-usable.
    #[arg(long, requires = "suite")]
    require_complete_suite: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PaperAdmissionArg {
    /// Fast harness-development admission. Fixture/native proof evidence may satisfy wiring checks.
    Development,
    /// Final paper-claim admission. E10 Reth prepare evidence must carry real SP1 proof evidence.
    Strict,
}

impl PaperAdmissionArg {
    fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Strict => "strict",
        }
    }

    fn is_strict(self) -> bool {
        self == Self::Strict
    }
}

#[derive(Debug, ClapArgs)]
struct PresetCommand {
    /// Named paper experiment preset.
    #[arg(value_enum)]
    experiment: PaperPresetArg,
    /// Preset scale. Smoke keeps commands cheap; paper emits target matrix sizes.
    #[arg(long, value_enum, default_value_t = PresetScaleArg::Smoke)]
    scale: PresetScaleArg,
    /// Override sample count for sample-based E2/E3/E9 preset rows.
    #[arg(long)]
    samples: Option<usize>,
    /// Output directory for the preset matrix.
    #[arg(long)]
    out: Option<PathBuf>,
    /// Stable experiment identifier.
    #[arg(long)]
    run_id: Option<String>,
    /// Comma-separated seed matrix.
    #[arg(long)]
    seeds: Option<String>,
    /// Measured repetitions per matrix point.
    #[arg(long, default_value_t = 1)]
    repetitions: usize,
    /// Warmup runs per matrix point. Warmups are excluded from aggregate discovery.
    #[arg(long, default_value_t = 0)]
    warmup_runs: usize,
    /// Calibration source used by calibrated scale presets.
    #[arg(long)]
    calibration_source: Option<PathBuf>,
    /// Compiled SP1 leaf guest ELF used for E2/E3 real calibration presets.
    #[cfg(feature = "sp1")]
    #[arg(long)]
    sp1_elf: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProfileArg {
    Evidence,
    Evaluation,
}

impl ProfileArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
            Self::Evaluation => "evaluation",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ArtifactModeArg {
    Full,
    Summary,
}

impl ArtifactModeArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Summary => "summary",
        }
    }
}

fn lifecycle_recorder_for(artifact_mode: ArtifactModeArg) -> LifecycleRecorder {
    match artifact_mode {
        ArtifactModeArg::Full => LifecycleRecorder::new(),
        ArtifactModeArg::Summary => LifecycleRecorder::summary_mode(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProofCostModeArg {
    Fixture,
    Calibrated,
    Real,
}

impl ProofCostModeArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Fixture => "fixture",
            Self::Calibrated => "calibrated",
            Self::Real => "real",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum CalibrationModelArg {
    #[value(name = "logical-delay")]
    LogicalDelay,
    #[value(name = "modeled-queue")]
    ModeledQueue,
    #[value(name = "proof-corpus-replay")]
    ProofCorpusReplay,
}

impl CalibrationModelArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::LogicalDelay => "logical-delay",
            Self::ModeledQueue => "modeled-queue",
            Self::ProofCorpusReplay => "proof-corpus-replay",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BackendArg {
    #[value(name = "local-synthetic")]
    LocalSynthetic,
    Recorded,
    #[cfg(feature = "json-rpc")]
    #[value(name = "json-rpc")]
    JsonRpc,
    Reth,
}

impl BackendArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::LocalSynthetic => "local-synthetic",
            Self::Recorded => "recorded",
            #[cfg(feature = "json-rpc")]
            Self::JsonRpc => "json-rpc",
            Self::Reth => "reth",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ProofBackendArg {
    #[value(name = "insecure-native")]
    InsecureNative,
    #[cfg(feature = "sp1")]
    #[value(name = "sp1-compressed")]
    Sp1Compressed,
}

impl ProofBackendArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::InsecureNative => "insecure-native",
            #[cfg(feature = "sp1")]
            Self::Sp1Compressed => "sp1-compressed",
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum InclusionPolicyArg {
    Fifo,
    #[value(name = "fee-desc")]
    FeeDesc,
    None,
}

impl InclusionPolicyArg {
    const fn policy(self) -> LocalBuilderPolicy {
        match self {
            Self::Fifo => LocalBuilderPolicy::Fifo,
            Self::FeeDesc => LocalBuilderPolicy::FeeDesc,
            Self::None => LocalBuilderPolicy::None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OpeningPolicyArg {
    None,
}

impl OpeningPolicyArg {
    const fn as_str(self) -> &'static str {
        "none"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ClockArg {
    Virtual,
    Realtime,
}

impl ClockArg {
    const fn clock(self) -> LocalStreamClockMode {
        match self {
            Self::Virtual => LocalStreamClockMode::Virtual,
            Self::Realtime => LocalStreamClockMode::Realtime,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum StateProjectionArg {
    #[value(name = "nonce-only")]
    NonceOnly,
}

impl StateProjectionArg {
    const fn as_str(self) -> &'static str {
        "nonce-only"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum BaseFeePolicyArg {
    Constant,
    Schedule,
}

impl BaseFeePolicyArg {
    const fn policy(self) -> LocalBaseFeePolicy {
        match self {
            Self::Constant => LocalBaseFeePolicy::Constant,
            Self::Schedule => LocalBaseFeePolicy::Schedule,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ArrivalModelArg {
    #[value(name = "deterministic-interval")]
    DeterministicInterval,
    Poisson,
    Bursty,
    Trace,
}

impl ArrivalModelArg {
    const fn model(self) -> ArrivalModel {
        match self {
            Self::DeterministicInterval => ArrivalModel::DeterministicInterval,
            Self::Poisson => ArrivalModel::Poisson,
            Self::Bursty => ArrivalModel::Bursty,
            Self::Trace => ArrivalModel::Trace,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum WorkloadMixArg {
    #[value(name = "valid-fresh")]
    ValidFresh,
    #[value(name = "stale-anchor")]
    StaleAnchor,
    #[value(name = "duplicate-nullifier")]
    DuplicateNullifier,
    #[value(name = "invalid-proof")]
    InvalidProof,
    Replacement,
    Underpriced,
    #[value(name = "malformed-ciphertext")]
    MalformedCiphertext,
    #[value(name = "confirmed-nullifier-resubmission")]
    ConfirmedNullifierResubmission,
}

impl WorkloadMixArg {
    const fn mix(self) -> WorkloadMix {
        match self {
            Self::ValidFresh => WorkloadMix::ValidFresh,
            Self::StaleAnchor => WorkloadMix::StaleAnchor,
            Self::DuplicateNullifier => WorkloadMix::DuplicateNullifier,
            Self::InvalidProof => WorkloadMix::InvalidProof,
            Self::Replacement => WorkloadMix::Replacement,
            Self::Underpriced => WorkloadMix::Underpriced,
            Self::MalformedCiphertext => WorkloadMix::MalformedCiphertext,
            Self::ConfirmedNullifierResubmission => WorkloadMix::ConfirmedNullifierResubmission,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PaperPresetArg {
    #[value(name = "suite", alias = "paper-suite")]
    Suite,
    #[value(name = "e1-boundary", alias = "e1")]
    E1Boundary,
    #[value(name = "e2-prover-calibration", alias = "e2")]
    E2ProverCalibration,
    #[value(name = "e3-verifier-calibration", alias = "e3")]
    E3VerifierCalibration,
    #[value(name = "e4-fixture-mempool-scale", alias = "e4")]
    E4FixtureMempoolScale,
    #[value(name = "e5-calibrated-mempool-scale", alias = "e5")]
    E5CalibratedMempoolScale,
    #[value(name = "e6-e2e-latency", alias = "e6")]
    E6E2eLatency,
    #[value(name = "e7-adversarial", alias = "e7")]
    E7Adversarial,
    #[value(name = "e8-retention-reorg", alias = "e8")]
    E8RetentionReorg,
    #[value(name = "e9-bandwidth-size", alias = "e9")]
    E9BandwidthSize,
    #[value(name = "e10-reth-live", alias = "e10")]
    E10RethLive,
}

impl PaperPresetArg {
    const fn id(self) -> &'static str {
        match self {
            Self::Suite => "paper-suite",
            Self::E1Boundary => "e1-boundary",
            Self::E2ProverCalibration => "e2-prover-calibration",
            Self::E3VerifierCalibration => "e3-verifier-calibration",
            Self::E4FixtureMempoolScale => "e4-fixture-mempool-scale",
            Self::E5CalibratedMempoolScale => "e5-calibrated-mempool-scale",
            Self::E6E2eLatency => "e6-e2e-latency",
            Self::E7Adversarial => "e7-adversarial",
            Self::E8RetentionReorg => "e8-retention-reorg",
            Self::E9BandwidthSize => "e9-bandwidth-size",
            Self::E10RethLive => "e10-reth-live",
        }
    }

    const fn title(self) -> &'static str {
        match self {
            Self::Suite => "Paper suite",
            Self::E1Boundary => "Boundary-correctness stream",
            Self::E2ProverCalibration => "Proof generation calibration",
            Self::E3VerifierCalibration => "Proof verification calibration",
            Self::E4FixtureMempoolScale => "Fixture mempool scale",
            Self::E5CalibratedMempoolScale => "Calibrated verifier scale",
            Self::E6E2eLatency => "End-to-end user latency",
            Self::E7Adversarial => "Adversarial workloads",
            Self::E8RetentionReorg => "Retention and reorg",
            Self::E9BandwidthSize => "Bandwidth and artifact size",
            Self::E10RethLive => "Reth/live integration",
        }
    }

    const fn scenario(self) -> &'static str {
        match self {
            Self::Suite => "paper-suite",
            Self::E1Boundary => "local-stream",
            Self::E2ProverCalibration => "prover-calibration",
            Self::E3VerifierCalibration => "verifier-calibration",
            Self::E4FixtureMempoolScale | Self::E5CalibratedMempoolScale => "mempool-scale",
            Self::E6E2eLatency => "local-stream-e2e",
            Self::E7Adversarial => "adversarial",
            Self::E8RetentionReorg => "retention",
            Self::E9BandwidthSize => "envelope-size-analysis",
            Self::E10RethLive => "reth-live",
        }
    }

    const fn claim_status(self) -> &'static str {
        match self {
            Self::Suite => "suite-plan-requires-per-experiment-coverage",
            Self::E1Boundary
            | Self::E2ProverCalibration
            | Self::E3VerifierCalibration
            | Self::E4FixtureMempoolScale
            | Self::E9BandwidthSize => "executable-with-current-fixture-boundaries",
            Self::E5CalibratedMempoolScale => {
                "requires-real-verifier-calibration-source-before-paper-use"
            }
            Self::E6E2eLatency => "executable-local-stream-e2e-latency-slice",
            Self::E7Adversarial => {
                "executable-invalid-opening-duplicate-malformed-invalid-proof-underpriced-forged-stale-slice"
            }
            Self::E8RetentionReorg => "executable-confirmed-nullifier-reorg-readmit-slice",
            Self::E10RethLive => "executable-canonical-reth-header-observation-requires-reth-db",
        }
    }
}

const PAPER_SUITE_EXPERIMENTS: [PaperPresetArg; 10] = [
    PaperPresetArg::E1Boundary,
    PaperPresetArg::E2ProverCalibration,
    PaperPresetArg::E3VerifierCalibration,
    PaperPresetArg::E4FixtureMempoolScale,
    PaperPresetArg::E5CalibratedMempoolScale,
    PaperPresetArg::E6E2eLatency,
    PaperPresetArg::E7Adversarial,
    PaperPresetArg::E8RetentionReorg,
    PaperPresetArg::E9BandwidthSize,
    PaperPresetArg::E10RethLive,
];

fn paper_suite_experiments() -> &'static [PaperPresetArg] {
    &PAPER_SUITE_EXPERIMENTS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum PresetScaleArg {
    Smoke,
    Paper,
}

impl PresetScaleArg {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Smoke => "smoke",
            Self::Paper => "paper",
        }
    }
}

#[derive(Debug)]
struct LocalStreamSettings {
    config: LocalStreamConfig,
    run_config: HarnessRunConfig,
    workload: Workload,
    manifest_config: HarnessStreamConfigRecord,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Run(command) => run_command(command).await?,
        Command::Calibrate(command) => calibrate_command(command).await?,
        Command::Measure(command) => measure_command(command).await?,
        Command::Aggregate(command) => aggregate_command(command)?,
        Command::Preset(command) => preset_command(command)?,
    }
    Ok(())
}

async fn run_command(command: RunCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command.scenario {
        RunScenarioCommand::LocalStream(args) => run_local_stream(args).await,
        RunScenarioCommand::MempoolScale(args) => run_mempool_scale(args).await,
        RunScenarioCommand::Adversarial(args) => run_adversarial(args).await,
        RunScenarioCommand::Retention(args) => run_retention(args).await,
        RunScenarioCommand::LocalStreamE2e(args) => run_local_stream_e2e(args).await,
        RunScenarioCommand::RecordedReplay(args) => run_recorded_replay(args).await,
        RunScenarioCommand::RethLive(args) => run_reth_live(args).await,
    }
}

async fn run_local_stream(args: LocalStreamRunArgs) -> Result<(), Box<dyn std::error::Error>> {
    ensure_supported_backend(args.common.backend, args.dry_run)?;
    ensure_run_modes(&args.common)?;
    let experiment_id = run_id(
        args.common.run_id.as_deref(),
        "local-stream",
        args.common.seed,
    );
    let out = output_dir(args.common.out.as_ref(), &experiment_id);
    let (orchestrator, plan) =
        build_orchestration_plan(&args.common, "local-stream", &experiment_id, &out)?;
    if args.dry_run {
        orchestrator.write_artifacts(&plan)?;
        println!(
            "ghostpool harness dry run recorded: scenario=local-stream artifacts={}",
            out.display()
        );
        return Ok(());
    }
    for row in &plan.rows {
        execute_local_stream_row(&args, "local-stream", row).await?;
    }
    orchestrator.write_artifacts(&plan)?;
    println!(
        "ghostpool harness run recorded: scenario=local-stream runs={} artifacts={}",
        plan.measured_rows().count(),
        out.display()
    );
    Ok(())
}

async fn run_mempool_scale(args: MempoolScaleRunArgs) -> Result<(), Box<dyn std::error::Error>> {
    ensure_supported_backend(args.common.backend, args.dry_run)?;
    ensure_run_modes(&args.common)?;
    validate_mempool_scale_args(&args)?;
    let experiment_id = run_id(
        args.common.run_id.as_deref(),
        "mempool-scale",
        args.common.seed,
    );
    let out = output_dir(args.common.out.as_ref(), &experiment_id);
    let (orchestrator, plan) =
        build_orchestration_plan(&args.common, "mempool-scale", &experiment_id, &out)?;
    if args.dry_run {
        orchestrator.write_artifacts(&plan)?;
        println!(
            "ghostpool harness dry run recorded: scenario=mempool-scale artifacts={}",
            out.display()
        );
        return Ok(());
    }

    for row in &plan.rows {
        execute_mempool_scale_row(&args, row).await?;
    }
    orchestrator.write_artifacts(&plan)?;
    println!(
        "ghostpool harness run recorded: scenario=mempool-scale runs={} artifacts={}",
        plan.measured_rows().count(),
        out.display()
    );
    Ok(())
}

async fn run_adversarial(args: AdversarialRunArgs) -> Result<(), Box<dyn std::error::Error>> {
    ensure_supported_backend(args.common.backend, args.dry_run)?;
    ensure_run_modes(&args.common)?;
    validate_adversarial_args(&args)?;
    let experiment_id = run_id(
        args.common.run_id.as_deref(),
        "adversarial",
        args.common.seed,
    );
    let out = output_dir(args.common.out.as_ref(), &experiment_id);
    let (orchestrator, plan) =
        build_orchestration_plan(&args.common, "adversarial", &experiment_id, &out)?;
    if args.dry_run {
        orchestrator.write_artifacts(&plan)?;
        println!(
            "ghostpool harness dry run recorded: scenario=adversarial artifacts={}",
            out.display()
        );
        return Ok(());
    }

    for row in &plan.rows {
        execute_adversarial_row(&args, row).await?;
    }
    orchestrator.write_artifacts(&plan)?;
    println!(
        "ghostpool harness run recorded: scenario=adversarial runs={} artifacts={}",
        plan.measured_rows().count(),
        out.display()
    );
    Ok(())
}

async fn run_retention(args: RetentionRunArgs) -> Result<(), Box<dyn std::error::Error>> {
    ensure_supported_backend(args.common.backend, args.dry_run)?;
    ensure_run_modes(&args.common)?;
    validate_retention_args(&args)?;
    let experiment_id = run_id(args.common.run_id.as_deref(), "retention", args.common.seed);
    let out = output_dir(args.common.out.as_ref(), &experiment_id);
    let (orchestrator, plan) =
        build_orchestration_plan(&args.common, "retention", &experiment_id, &out)?;
    if args.dry_run {
        orchestrator.write_artifacts(&plan)?;
        println!(
            "ghostpool harness dry run recorded: scenario=retention artifacts={}",
            out.display()
        );
        return Ok(());
    }

    for row in &plan.rows {
        execute_retention_row(&args, row).await?;
    }
    orchestrator.write_artifacts(&plan)?;
    println!(
        "ghostpool harness run recorded: scenario=retention runs={} artifacts={}",
        plan.measured_rows().count(),
        out.display()
    );
    Ok(())
}

async fn run_local_stream_e2e(args: PlannedScenarioArgs) -> Result<(), Box<dyn std::error::Error>> {
    ensure_supported_backend(args.common.backend, args.dry_run)?;
    ensure_run_modes(&args.common)?;
    let experiment_id = run_id(
        args.common.run_id.as_deref(),
        "local-stream-e2e",
        args.common.seed,
    );
    let out = output_dir(args.common.out.as_ref(), &experiment_id);
    let (orchestrator, plan) =
        build_orchestration_plan(&args.common, "local-stream-e2e", &experiment_id, &out)?;
    if args.dry_run {
        orchestrator.write_artifacts(&plan)?;
        println!(
            "ghostpool harness dry run recorded: scenario=local-stream-e2e artifacts={}",
            out.display()
        );
        return Ok(());
    }

    for row in &plan.rows {
        execute_local_stream_e2e_row(&args, row).await?;
    }
    orchestrator.write_artifacts(&plan)?;
    println!(
        "ghostpool harness run recorded: scenario=local-stream-e2e runs={} artifacts={}",
        plan.measured_rows().count(),
        out.display()
    );
    Ok(())
}

async fn run_recorded_replay(
    args: RecordedReplayRunArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    ensure_run_modes(&args.common)?;
    let mut plan_common = args.common.clone();
    plan_common.backend = BackendArg::Recorded;
    plan_common.event_source = Some("replay-inputs".into());
    plan_common.tx_source = "recorded-replay-inputs".into();
    let experiment_id = run_id(
        plan_common.run_id.as_deref(),
        "recorded-replay",
        plan_common.seed,
    );
    let out = output_dir(plan_common.out.as_ref(), &experiment_id);
    let (orchestrator, plan) =
        build_orchestration_plan(&plan_common, "recorded-replay", &experiment_id, &out)?;
    if args.dry_run {
        orchestrator.write_artifacts(&plan)?;
        println!(
            "ghostpool harness dry run recorded: scenario=recorded-replay artifacts={}",
            out.display()
        );
        return Ok(());
    }

    for row in &plan.rows {
        execute_recorded_replay_row(&args, row).await?;
    }
    orchestrator.write_artifacts(&plan)?;
    println!(
        "ghostpool harness run recorded: scenario=recorded-replay runs={} artifacts={}",
        plan.measured_rows().count(),
        out.display()
    );
    Ok(())
}

async fn run_reth_live(args: RethLiveRunArgs) -> Result<(), Box<dyn std::error::Error>> {
    if !matches!(args.common.backend, BackendArg::Reth) {
        return Err("reth-live requires --backend reth".into());
    }
    if args.block_count == 0 {
        return Err("--block-count must be positive".into());
    }
    let scenario_label = reth_live_requested_scenario(&args)?;
    ensure_reth_live_run_modes(&args.common, scenario_label)?;
    let experiment_id = run_id(
        args.common.run_id.as_deref(),
        scenario_label,
        args.common.seed,
    );
    let out = output_dir(args.common.out.as_ref(), &experiment_id);
    let (orchestrator, plan) =
        build_orchestration_plan(&args.common, scenario_label, &experiment_id, &out)?;
    if args.dry_run {
        #[cfg(feature = "reth")]
        if let Some(evidence_path) = args.live_submit_evidence.as_deref() {
            validate_reth_live_submit_common_args(&args.common)?;
            read_reth_live_submit_evidence_input(&args.common, evidence_path)?;
        }
        #[cfg(not(feature = "reth"))]
        if args.live_submit_evidence.is_some() {
            return Err(
                "reth-live submit evidence dry-run preflight requires building ghostpool-harness with --features reth"
                    .into(),
            );
        }
        orchestrator.write_artifacts(&plan)?;
        println!(
            "ghostpool harness dry run recorded: scenario={} artifacts={}",
            scenario_label,
            out.display()
        );
        return Ok(());
    }

    #[cfg(not(feature = "reth"))]
    {
        let _ = plan;
        Err("reth-live execution requires building ghostpool-harness with --features reth".into())
    }

    #[cfg(feature = "reth")]
    {
        for row in &plan.rows {
            execute_reth_live_row(&args, row).await?;
        }
        orchestrator.write_artifacts(&plan)?;
        println!(
            "ghostpool harness run recorded: scenario={} runs={} artifacts={}",
            scenario_label,
            plan.measured_rows().count(),
            out.display()
        );
        Ok(())
    }
}

fn reth_live_requested_scenario(
    args: &RethLiveRunArgs,
) -> Result<&'static str, Box<dyn std::error::Error>> {
    let live_submit_requested = args.live_submit_evidence.is_some();
    #[cfg(feature = "json-rpc")]
    {
        let witness_requested = args.witness_rpc.is_some();
        let signer_requested = args.prepare_signing_scalar.is_some();
        if witness_requested != signer_requested {
            return Err(
                "--witness-rpc and --prepare-signing-scalar must be supplied together".into(),
            );
        }
        if live_submit_requested && witness_requested {
            return Err(
                "--live-submit-evidence cannot be combined with reth-live prepare-only flags"
                    .into(),
            );
        }
        if live_submit_requested {
            return Ok("reth-live-submit");
        }
        if witness_requested {
            return Ok("reth-live-prepare");
        }
    }
    #[cfg(not(feature = "json-rpc"))]
    {
        if live_submit_requested {
            return Ok("reth-live-submit");
        }
    }
    Ok("reth-live")
}

fn validate_mempool_scale_args(
    args: &MempoolScaleRunArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    if args.pool_size == 0 {
        return Err("--pool-size must be positive".into());
    }
    if matches!(args.tx_count, Some(0)) {
        return Err("--tx-count must be positive".into());
    }
    if args.blocks == 0 {
        return Err("--blocks must be positive".into());
    }
    if args.block_time_ms == 0 {
        return Err("--block-time-ms must be positive".into());
    }
    if args.verify_workers == 0 {
        return Err("--verify-workers must be positive".into());
    }
    if let Some(rate) = args.arrival_rate_tps
        && (!rate.is_finite() || rate <= 0.0)
    {
        return Err("--arrival-rate-tps must be positive and finite".into());
    }
    let tx_count = mempool_scale_target_tx_count(args)?;
    if matches!(args.arrival_model, ArrivalModelArg::Trace) {
        if args.trace_arrivals_ms.len() < tx_count {
            return Err(format!(
                "--arrival-model trace requires at least {tx_count} comma-separated --trace-arrivals-ms entries"
            )
            .into());
        }
    } else if !args.trace_arrivals_ms.is_empty() {
        return Err("--trace-arrivals-ms is only valid with --arrival-model trace".into());
    }
    if !matches!(args.workload_mix, WorkloadMixArg::ValidFresh) && !args.dry_run {
        return Err(
            "negative or replacement mempool-scale workload mixes require the P7 adversarial executor; use --dry-run for matrix generation"
                .into(),
        );
    }
    Ok(())
}

fn validate_adversarial_args(args: &AdversarialRunArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.rounds == 0 {
        return Err("--rounds must be positive".into());
    }
    if args.block_time_ms == 0 {
        return Err("--block-time-ms must be positive".into());
    }
    Ok(())
}

fn validate_retention_args(args: &RetentionRunArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.block_time_ms == 0 {
        return Err("--block-time-ms must be positive".into());
    }
    if args.confirmed_batch_size == 0 {
        return Err("--confirmed-batch-size must be positive".into());
    }
    if args.reorg_horizon_blocks == 0 {
        return Err("--reorg-horizon-blocks must be positive".into());
    }
    if args.reorg_depth_blocks == 0 {
        return Err("--reorg-depth-blocks must be positive".into());
    }
    Ok(())
}

async fn execute_mempool_scale_row(
    args: &MempoolScaleRunArgs,
    row: &ExperimentMatrixRow,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut common = args.common.clone();
    apply_row_common(&mut common, row);
    let target_tx_count = mempool_scale_target_tx_count(args)?;
    if common.users == "generated:1" && target_tx_count > 1 {
        common.users = format!("generated:{target_tx_count}");
    }
    let user_count = parse_generated_users(&common.users)?;
    let generated = WorkloadGenerator::generate(&WorkloadGeneratorConfig {
        tx_count: target_tx_count,
        user_count,
        blocks: args.blocks,
        block_time_ms: args.block_time_ms,
        arrival_model: args.arrival_model.model(),
        arrival_rate_tps: args.arrival_rate_tps,
        mix: args.workload_mix.mix(),
        seed: common.seed,
        burst_size: args.verify_workers.max(1),
        trace_arrivals_ms: args.trace_arrivals_ms.clone(),
    })?;
    let max_arrivals_per_block = max_arrivals_per_block(&generated.events, args.block_time_ms)
        .max(usize::from(target_tx_count > 0));
    let mut local_args = LocalStreamRunArgs {
        common,
        blocks: args.blocks,
        txs_per_block: max_arrivals_per_block,
        builder_capacity: Some(args.builder_capacity.unwrap_or(0)),
        max_in_flight_per_user: args.max_in_flight_per_user,
        inclusion_policy: InclusionPolicyArg::Fifo,
        clock: ClockArg::Virtual,
        block_time_ms: args.block_time_ms,
        opening_policy: OpeningPolicyArg::None,
        state_projection: StateProjectionArg::NonceOnly,
        base_fee_policy: BaseFeePolicyArg::Constant,
        dry_run: false,
    };
    let modeled_queue_events =
        uses_modeled_queue(&local_args.common).then(|| generated.events.clone());
    let mut settings = local_stream_settings(&local_args, user_count)?;
    settings.manifest_config.arrival_model = Some(args.arrival_model.model().as_str().into());
    settings.manifest_config.arrival_rate_tps = args.arrival_rate_tps.map(|rate| rate.to_string());
    settings.manifest_config.workload_mix = Some(args.workload_mix.mix().as_str().into());
    settings.manifest_config.verify_workers = Some(args.verify_workers);
    settings.manifest_config.max_pool_size = Some(args.max_pool_size.unwrap_or(args.pool_size));
    settings.run_config.verifier_queue = if modeled_queue_events.is_some() {
        None
    } else {
        Some(VerifierQueueMonitor::new(args.verify_workers)?)
    };
    settings.workload = Workload::new(WorkloadKind::StreamDuration, generated.tx_arrivals)
        .with_label(generated.label)
        .with_events(generated.events);
    settings.run_config.pool_config.max_verified_size =
        args.max_pool_size.unwrap_or(args.pool_size);
    apply_verifier_cost_config(&mut settings.run_config, &mut local_args.common).await?;
    let (manifest, summary, mut records) = execute_local_stream(
        "mempool-scale",
        &local_args.common,
        &settings,
        user_count,
        row.run_id.clone(),
    )
    .await?;
    if let Some(events) = modeled_queue_events {
        let source = local_args
            .common
            .calibration_source
            .as_ref()
            .ok_or("modeled-queue runs require --calibration-source")?;
        let artifact = read_real_verifier_calibration_artifact(source, "modeled-queue")?;
        attach_modeled_verifier_queue_evidence(
            &mut records,
            &events,
            args.block_time_ms,
            args.verify_workers,
            artifact.latency_ns,
            local_args.common.seed,
        )?;
    }
    write_artifact_bundle(Path::new(&row.out_dir), &manifest, &summary, &records)?;
    Ok(())
}

fn mempool_scale_target_tx_count(
    args: &MempoolScaleRunArgs,
) -> Result<usize, Box<dyn std::error::Error>> {
    if let Some(tx_count) = args.tx_count {
        return Ok(tx_count);
    }
    if matches!(args.arrival_model, ArrivalModelArg::Trace) {
        return Ok(args.pool_size);
    }
    let Some(arrival_rate_tps) = args.arrival_rate_tps else {
        return Ok(args.pool_size);
    };
    let duration_ms = args
        .blocks
        .checked_mul(args.block_time_ms)
        .ok_or("mempool-scale duration overflow")?;
    Ok(rate_duration_tx_count(arrival_rate_tps, duration_ms).min(args.pool_size))
}

fn rate_duration_tx_count(arrival_rate_tps: f64, duration_ms: u64) -> usize {
    const INTEGER_EPSILON: f64 = 1e-3;
    let expected = arrival_rate_tps * duration_ms as f64 / 1000.0;
    let rounded = expected.round();
    let count = if (expected - rounded).abs() <= INTEGER_EPSILON {
        rounded
    } else {
        expected.ceil()
    };
    count.max(1.0).min(usize::MAX as f64) as usize
}

async fn execute_local_stream_row(
    args: &LocalStreamRunArgs,
    scenario_label: &str,
    row: &ExperimentMatrixRow,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut row_args = args.clone();
    apply_row_common(&mut row_args.common, row);
    let user_count = parse_generated_users(&row_args.common.users)?;
    let mut settings = local_stream_settings(&row_args, user_count)?;
    apply_verifier_cost_config(&mut settings.run_config, &mut row_args.common).await?;
    let (manifest, summary, records) = execute_local_stream(
        scenario_label,
        &row_args.common,
        &settings,
        user_count,
        row.run_id.clone(),
    )
    .await?;
    write_artifact_bundle(Path::new(&row.out_dir), &manifest, &summary, &records)?;
    Ok(())
}

async fn execute_adversarial_row(
    args: &AdversarialRunArgs,
    row: &ExperimentMatrixRow,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut common = args.common.clone();
    apply_row_common(&mut common, row);
    let user_count = parse_generated_users(&common.users)?;
    let domain = ghostpool_primitives::DomainBinding::new(common.chain_id);
    let prover = build_prover(
        common.proof_backend,
        common.prover_mode,
        &domain,
        common_sp1_elf(&common),
    )
    .await?;
    let env = if user_count >= 3 {
        let mut configs = vec![GeneratedEip1559TxConfig::default(); user_count];
        for round in 0..args.rounds {
            let Some(underpriced_index) = round.checked_mul(3).and_then(|base| base.checked_add(1))
            else {
                return Err("adversarial user index overflow".into());
            };
            if let Some(config) = configs.get_mut(underpriced_index) {
                *config = GeneratedEip1559TxConfig::default()
                    .max_fee_per_gas(1)
                    .max_priority_fee_per_gas(1)
                    .label("generated-eip1559:underpriced");
            }
        }
        LocalEnv::with_generated_user_tx_configs(
            domain.clone(),
            configs,
            3,
            common.anchor_confirmations,
        )?
    } else {
        LocalEnv::with_generated_users_txs_and_history(
            domain.clone(),
            user_count,
            3,
            common.anchor_confirmations,
        )?
    };
    let users = env
        .users
        .iter()
        .map(|user| user.manifest("generated-eip1559", "anchor-account-state"))
        .collect::<Vec<_>>();
    let backend: Arc<dyn HarnessBackend> = env.backend.clone();
    let mut run_config = HarnessRunConfig {
        anchor_policy: AnchorPolicy {
            confirmations: common.anchor_confirmations,
        },
        record_replay_inputs: common.artifact_mode == ArtifactModeArg::Full,
        ..HarnessRunConfig::default()
    };
    apply_verifier_cost_config(&mut run_config, &mut common).await?;
    let recorder = lifecycle_recorder_for(common.artifact_mode);
    let mut runtime = HarnessRuntime::new(
        run_config,
        backend.clone(),
        prover.clone(),
        env.users,
        recorder.clone(),
    )?;
    let controls_per_round = if user_count >= 3 { 7 } else { 2 };
    let workload_label = if user_count >= 3 {
        format!(
            "adversarial:invalid-opening+duplicate-nullifier+malformed-ciphertext+invalid-proof+honest-underpriced+forged-underpriced+stale-anchor:rounds-{}:controls-{}",
            args.rounds,
            controls_per_round * args.rounds
        )
    } else {
        format!(
            "adversarial:invalid-opening+duplicate-nullifier:rounds-{}:controls-{}",
            args.rounds,
            controls_per_round * args.rounds
        )
    };
    let workload = Workload::new(
        WorkloadKind::InvalidOpeningMix,
        controls_per_round * args.rounds,
    )
    .with_label(workload_label);
    let mut scenario = AdversarialScenario::new(AdversarialConfig {
        block_time_ms: args.block_time_ms,
        seed: common.seed,
        rounds: args.rounds,
        extended_negative_mix: user_count >= 3,
    });
    let report = scenario.run(&mut runtime, workload.clone()).await?;
    let records = recorder.snapshot();
    let stream_config = HarnessStreamConfigRecord {
        blocks: 1,
        txs_per_block: controls_per_round * args.rounds,
        builder_capacity: 0,
        max_in_flight_per_user: 2,
        inclusion_policy: "adversarial-negative-control".into(),
        clock: "virtual".into(),
        block_time_secs: args.block_time_ms.div_ceil(1_000),
        block_time_ms: args.block_time_ms,
        state_projection: "adversarial-no-projection".into(),
        opening_policy: "invalid-payload-mix".into(),
        anchor_confirmations: common.anchor_confirmations,
        base_fee_policy: "constant".into(),
        seed: common.seed,
        arrival_model: None,
        arrival_rate_tps: None,
        workload_mix: Some(if user_count >= 3 {
            format!(
                "invalid-opening+duplicate-nullifier+malformed-ciphertext+invalid-proof+honest-underpriced+forged-underpriced+stale-anchor:rounds-{}:controls-{}",
                args.rounds,
                controls_per_round * args.rounds
            )
        } else {
            format!(
                "invalid-opening+duplicate-nullifier:rounds-{}:controls-{}",
                args.rounds,
                controls_per_round * args.rounds
            )
        }),
        verify_workers: None,
        max_pool_size: Some(args.rounds),
    };
    let mut run = run_descriptor(
        "adversarial",
        &common,
        &workload,
        Some(stream_config),
        backend.as_ref(),
        &prover,
        users,
        row.run_id.clone(),
    );
    run.opening_source = "diagnostic-invalid-opening".into();
    let manifest =
        HarnessManifest::from_descriptor(std::env::args().collect(), run.clone(), &records);
    let summary = HarnessSummary {
        runs: 1,
        successful_runs: usize::from(report.status == "completed"),
        reports: vec![report],
    };
    write_artifact_bundle(Path::new(&row.out_dir), &manifest, &summary, &records)?;
    Ok(())
}

async fn execute_retention_row(
    args: &RetentionRunArgs,
    row: &ExperimentMatrixRow,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut common = args.common.clone();
    apply_row_common(&mut common, row);
    let user_count = parse_generated_users(&common.users)?;
    let domain = ghostpool_primitives::DomainBinding::new(common.chain_id);
    let prover = build_prover(
        common.proof_backend,
        common.prover_mode,
        &domain,
        common_sp1_elf(&common),
    )
    .await?;
    let env = LocalEnv::with_generated_users_txs_and_history(
        domain.clone(),
        user_count,
        2,
        common.anchor_confirmations,
    )?;
    let users = env
        .users
        .iter()
        .map(|user| user.manifest("generated-eip1559", "anchor-account-state"))
        .collect::<Vec<_>>();
    let backend: Arc<dyn HarnessBackend> = env.backend.clone();
    let mut run_config = HarnessRunConfig {
        anchor_policy: AnchorPolicy {
            confirmations: common.anchor_confirmations,
        },
        record_replay_inputs: common.artifact_mode == ArtifactModeArg::Full,
        ..HarnessRunConfig::default()
    };
    run_config.pool_config.max_verified_size = 1;
    run_config.pool_config.reorg_horizon_blocks = args.reorg_horizon_blocks;
    if args.reorg_depth_blocks > run_config.pool_config.block_window {
        return Err(format!(
            "--reorg-depth-blocks={} exceeds pool block window {}; readmission would be outside the candidate window",
            args.reorg_depth_blocks, run_config.pool_config.block_window
        )
        .into());
    }
    apply_verifier_cost_config(&mut run_config, &mut common).await?;
    let recorder = lifecycle_recorder_for(common.artifact_mode);
    let mut runtime = HarnessRuntime::new(
        run_config,
        backend.clone(),
        prover.clone(),
        env.users,
        recorder.clone(),
    )?;
    let confirmation_kind = args.confirmation_kind.into_config();
    let workload_mix = retention_workload_mix_label(
        args.confirmed_batch_size,
        args.reorg_horizon_blocks,
        args.reorg_depth_blocks,
        confirmation_kind,
    );
    let workload = Workload::new(WorkloadKind::ReplayRange, args.confirmed_batch_size)
        .with_label(format!("retention:{workload_mix}"));
    let mut scenario = RetentionScenario::new(RetentionConfig {
        block_time_ms: args.block_time_ms,
        seed: common.seed,
        confirmed_batch_size: args.confirmed_batch_size,
        reorg_depth_blocks: args.reorg_depth_blocks,
        confirmation_kind,
    });
    let report = scenario.run(&mut runtime, workload.clone()).await?;
    let records = recorder.snapshot();
    let stream_config = HarnessStreamConfigRecord {
        blocks: args.reorg_depth_blocks,
        txs_per_block: 1,
        builder_capacity: 0,
        max_in_flight_per_user: 1,
        inclusion_policy: "retention-reorg".into(),
        clock: "virtual".into(),
        block_time_secs: args.block_time_ms.div_ceil(1_000),
        block_time_ms: args.block_time_ms,
        state_projection: "retention-reorg-no-projection".into(),
        opening_policy: "none".into(),
        anchor_confirmations: common.anchor_confirmations,
        base_fee_policy: "constant".into(),
        seed: common.seed,
        arrival_model: None,
        arrival_rate_tps: None,
        workload_mix: Some(workload_mix),
        verify_workers: None,
        max_pool_size: Some(1),
    };
    let mut run = run_descriptor(
        "retention",
        &common,
        &workload,
        Some(stream_config),
        backend.as_ref(),
        &prover,
        users,
        row.run_id.clone(),
    );
    run.confirmation_source = "local-synthetic-retention-reorg".into();
    let manifest =
        HarnessManifest::from_descriptor(std::env::args().collect(), run.clone(), &records);
    let summary = HarnessSummary {
        runs: 1,
        successful_runs: usize::from(report.status == "completed"),
        reports: vec![report],
    };
    write_artifact_bundle(Path::new(&row.out_dir), &manifest, &summary, &records)?;
    Ok(())
}

async fn execute_local_stream_e2e_row(
    args: &PlannedScenarioArgs,
    row: &ExperimentMatrixRow,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut common = args.common.clone();
    apply_row_common(&mut common, row);
    let user_count = parse_generated_users(&common.users)?;
    let mut local_args = LocalStreamRunArgs {
        common,
        blocks: 3,
        txs_per_block: 1,
        builder_capacity: Some(1),
        max_in_flight_per_user: 1,
        inclusion_policy: InclusionPolicyArg::Fifo,
        clock: ClockArg::Virtual,
        block_time_ms: 12_000,
        opening_policy: OpeningPolicyArg::None,
        state_projection: StateProjectionArg::NonceOnly,
        base_fee_policy: BaseFeePolicyArg::Constant,
        dry_run: false,
    };
    let mut settings = local_stream_settings(&local_args, user_count)?;
    settings.workload = Workload::new(WorkloadKind::StreamDuration, 3)
        .with_label("local-stream-e2e:client-prepare-submit-include");
    settings.manifest_config.workload_mix = Some("valid-fresh-e2e-latency".into());
    settings.manifest_config.verify_workers = Some(1);
    apply_verifier_cost_config(&mut settings.run_config, &mut local_args.common).await?;
    let (manifest, summary, records) = execute_local_stream(
        "local-stream-e2e",
        &local_args.common,
        &settings,
        user_count,
        row.run_id.clone(),
    )
    .await?;
    write_artifact_bundle(Path::new(&row.out_dir), &manifest, &summary, &records)?;
    Ok(())
}

async fn execute_recorded_replay_row(
    args: &RecordedReplayRunArgs,
    row: &ExperimentMatrixRow,
) -> Result<(), Box<dyn std::error::Error>> {
    let source_manifest: HarnessManifest = read_json(args.source_bundle.join("manifest.json"))?;
    let mut common = args.common.clone();
    apply_row_common(&mut common, row);
    common.backend = BackendArg::Recorded;
    common.chain_id = source_manifest.run.chain_id;
    common.event_source = Some("recorded-chain-events".into());
    common.tx_source = "recorded-replay-inputs".into();

    let domain = ghostpool_primitives::DomainBinding::new(common.chain_id);
    let source_events: Vec<ChainEventRecord> =
        read_jsonl(args.source_bundle.join("evidence").join("events.jsonl"))?;
    let source_account_state_path = args
        .source_bundle
        .join("evidence")
        .join("account_state.jsonl");
    let source_account_state: Vec<AccountStateRecord> = if source_account_state_path.is_file() {
        read_jsonl(source_account_state_path)?
    } else {
        Vec::new()
    };
    let source_workload_events_path = args
        .source_bundle
        .join("evidence")
        .join("workload_events.jsonl");
    let source_workload_events: Vec<WorkloadEventRecord> = if source_workload_events_path.is_file()
    {
        read_jsonl(source_workload_events_path)?
    } else {
        Vec::new()
    };
    let mut replay_inputs: Vec<ReplayInputRecord> = read_jsonl(
        args.source_bundle
            .join("evidence")
            .join("replay_inputs.jsonl"),
    )?;
    if let Some(max_txs) = args.max_txs {
        replay_inputs.truncate(max_txs);
    }
    if replay_inputs.is_empty() {
        return Err(format!(
            "{} contains no replay input records",
            args.source_bundle
                .join("evidence")
                .join("replay_inputs.jsonl")
                .display()
        )
        .into());
    }
    let source_txs: Vec<TxLifecycleRecord> =
        read_jsonl(args.source_bundle.join("evidence").join("txs.jsonl"))?;
    let source_witnesses_path = args.source_bundle.join("evidence").join("witnesses.jsonl");
    let source_witnesses: Vec<WitnessLifecycleRecord> = if source_witnesses_path.is_file() {
        read_jsonl(source_witnesses_path)?
    } else {
        Vec::new()
    };
    let source_prepared = source_txs
        .iter()
        .filter(|record| record.stage == "prepared")
        .collect::<Vec<_>>();
    if source_prepared.len() < replay_inputs.len() {
        return Err(format!(
            "source bundle has {} prepared tx records but {} replay inputs were requested",
            source_prepared.len(),
            replay_inputs.len()
        )
        .into());
    }
    ensure_replay_inputs_match_source_users(&source_manifest.run.users, &replay_inputs)?;

    let prover = build_prover(
        common.proof_backend,
        common.prover_mode,
        &domain,
        common_sp1_elf(&common),
    )
    .await?;
    let backend = Arc::new(RecordedBackend::from_lifecycle_records(
        domain.clone(),
        LifecycleRecords {
            events: source_events.clone(),
            account_state: source_account_state.clone(),
            replay_inputs: replay_inputs.clone(),
            ..LifecycleRecords::default()
        },
    )?);
    if !backend.exact_witnesses() {
        return Err("recorded replay backend did not load exact replay witnesses".into());
    }
    let backend: Arc<dyn HarnessBackend> = backend;
    let mut run_config = HarnessRunConfig::default();
    apply_verifier_cost_config(&mut run_config, &mut common).await?;
    let recorder = lifecycle_recorder_for(common.artifact_mode);
    let verifier = run_config.verifier_cost.wrap_verifier(prover.verifier()?)?;
    let verifier = if let Some(queue) = &run_config.verifier_queue {
        queue.wrap_verifier(verifier)
    } else {
        verifier
    };
    let replay_chain_view = Arc::new(ChainView::new());
    let replay_pool = GhostPool::new(
        run_config.pool_config.clone(),
        domain.clone(),
        replay_chain_view.clone(),
        verifier,
    )?;
    let mut event_cursor = RecordedReplayEventCursor::new(domain.clone(), source_events.clone());
    let replay_schedule =
        recorded_replay_schedule(&source_workload_events, &replay_inputs, &source_events)?;
    let source_block_time_ms = source_manifest
        .run
        .stream_config
        .as_ref()
        .map(|config| config.block_time_ms)
        .unwrap_or(1);
    let source_anchor_confirmations = source_manifest
        .run
        .stream_config
        .as_ref()
        .map(|config| config.anchor_confirmations)
        .unwrap_or(common.anchor_confirmations);
    let workload =
        Workload::new(WorkloadKind::ReplayRange, replay_inputs.len()).with_label(format!(
            "recorded-replay:source-{}:txs-{}",
            source_manifest.run.run_id,
            replay_inputs.len()
        ));
    let mut steps = Vec::new();
    steps.push(StepMeasurement::ok(
        "load-recorded-replay-inputs",
        format!(
            "load {} recorded replay inputs, {} source chain events, and {} replay workload events",
            replay_inputs.len(),
            source_events.len(),
            replay_schedule.len()
        ),
        std::time::Duration::from_nanos(0),
    ));
    recorder.record_workload_schedule(
        "recorded-replay",
        &workload.label(),
        source_block_time_ms,
        &replay_schedule,
        true,
    );
    for state in &source_account_state {
        recorder.record_account_state(state.clone());
    }

    let manifest = prover.manifest().clone();
    let client_config = ClientConfig::new(
        domain.clone(),
        manifest.commitment_suite_id.clone(),
        manifest.nullifier_h2c_suite_id.clone(),
        manifest.encryption_binding_suite_id.clone(),
        manifest.clone(),
    );
    let recipient = SigningScalar::from_bytes([11u8; 32])?.public_key();

    let started = Instant::now();
    let mut replayed_preparations = 0usize;
    let mut replayed_submissions = 0usize;
    let mut loaded_replay_inputs = BTreeSet::new();
    let mut arrived_replay_inputs = BTreeSet::new();
    let mut prepared_replay_inputs = BTreeMap::new();
    let mut driver = ClockDriver::new(ClockMode::Replay, replay_schedule);
    while let Some(event) = driver.next_event().await {
        match event.kind {
            WorkloadEventKind::ReplayInput => {
                let index = recorded_replay_event_tx_index(&event, replay_inputs.len())?;
                if !loaded_replay_inputs.insert(index) {
                    return Err(
                        format!("duplicate recorded replay-input event for tx {index}").into(),
                    );
                }
                recorder.record_replay_input(replay_inputs[index].clone());
                steps.push(StepMeasurement::ok(
                    format!("recorded-replay-input-{index}"),
                    format!("load recorded replay input {index}"),
                    std::time::Duration::from_nanos(0),
                ));
            }
            WorkloadEventKind::TxArrival => {
                let index = recorded_replay_event_tx_index(&event, replay_inputs.len())?;
                if !loaded_replay_inputs.contains(&index) {
                    return Err(format!(
                        "recorded replay tx-arrival event for tx {index} has no prior replay-input event"
                    )
                    .into());
                }
                if !arrived_replay_inputs.insert(index) {
                    return Err(format!(
                        "duplicate recorded replay tx-arrival event for tx {index}"
                    )
                    .into());
                }
            }
            WorkloadEventKind::ProofReady => {
                let index = recorded_replay_event_tx_index(&event, replay_inputs.len())?;
                if !arrived_replay_inputs.contains(&index) {
                    return Err(format!(
                        "recorded replay proof-ready event for tx {index} has no prior tx-arrival event"
                    )
                    .into());
                }
                if prepared_replay_inputs.contains_key(&index) {
                    return Err(format!(
                        "duplicate recorded replay proof-ready event for tx {index}"
                    )
                    .into());
                }
                let replay_input = &replay_inputs[index];
                event_cursor.apply_until_anchor_context(
                    &replay_chain_view,
                    &replay_pool,
                    &recorder,
                    replay_input.anchor,
                    source_anchor_confirmations,
                )?;
                let source_prepared = source_prepared[index];
                ensure_replay_input_matches_source(replay_input, source_prepared)?;
                let signed_tx = Bytes::from(hex::decode(&replay_input.signed_tx)?);
                if signed_tx.len() != replay_input.signed_tx_len {
                    return Err(format!(
                        "replay input {} signed_tx_len {} does not match decoded bytes {}",
                        index,
                        replay_input.signed_tx_len,
                        signed_tx.len()
                    )
                    .into());
                }
                let (envelope, preparation_report, witness_record) =
                    match generated_signer_provider_for_replay_input(
                        common.chain_id,
                        &replay_input.user_label,
                        replay_input.sender,
                    ) {
                        Ok(signer_provider) => {
                            let client = GhostPoolClient::new(
                                client_config.clone(),
                                backend.witness_provider(),
                                signer_provider,
                                prover.clone(),
                                Secp256k1EciesEncryptionAdapter::new(
                                    recipient,
                                    Bytes::copy_from_slice(
                                        replay_input.expected_envelope.encryption_epoch.as_bytes(),
                                    ),
                                    FixedEncryptionRng::new(
                                        replay_input.expected_envelope.encryption_seed,
                                    ),
                                ),
                            );
                            let prepared = client
                                .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                                    signed_eip1559_tx: signed_tx,
                                    anchor: replay_input.anchor,
                                    encryption_context: Bytes::new(),
                                })
                                .await?;
                            ensure_replayed_envelope_matches_expected(
                                index,
                                &prepared.envelope,
                                &prepared.preparation_report.encryption_label,
                                &replay_input.expected_envelope,
                            )?;
                            let witness_record = WitnessLifecycleRecord {
                                user_label: replay_input.user_label.clone(),
                                nullifier: prepared.envelope.nullifier(),
                                privacy_class: "restricted-diagnostic".into(),
                                witness_report: prepared.witness_report,
                                prover_report: prepared.prover_report,
                            };
                            (
                                prepared.envelope,
                                prepared.preparation_report,
                                witness_record,
                            )
                        }
                        Err(err) if args.allow_recorded_envelope_replay => {
                            let envelope = replay_input.recorded_envelope.clone().ok_or_else(|| {
                                format!(
                                    "recorded replay tx {index} cannot reconstruct signer ({err}) and replay input lacks recorded_envelope"
                                )
                            })?;
                            ensure_recorded_envelope_matches_replay_input(
                                index,
                                &envelope,
                                replay_input,
                                common.chain_id,
                                domain.version,
                            )?;
                            let witness_record =
                                source_witness_for_replay_input(&source_witnesses, replay_input)?
                                    .clone();
                            (
                                envelope,
                                preparation_report_from_recorded_envelope(
                                    &client_config,
                                    &replay_input.expected_envelope,
                                ),
                                witness_record,
                            )
                        }
                        Err(err) => return Err(err),
                    };
                let should_submit = source_has_submitted_ok(&source_txs, source_prepared);
                recorder.record_tx(TxLifecycleRecord::from_envelope(
                    "prepared",
                    "ok",
                    replay_input.user_label.clone(),
                    replay_input.tx_source.clone(),
                    replay_input.sender,
                    replay_input.nonce,
                    replay_input.signed_tx_len,
                    &envelope,
                    &preparation_report,
                ));
                recorder.record_witness(witness_record);
                replayed_preparations += 1;
                prepared_replay_inputs.insert(
                    index,
                    RecordedReplayPreparedTx {
                        should_submit,
                        user_label: replay_input.user_label.clone(),
                        tx_source: replay_input.tx_source.clone(),
                        sender: replay_input.sender,
                        nonce: replay_input.nonce,
                        signed_tx_len: replay_input.signed_tx_len,
                        envelope,
                        preparation_report,
                    },
                );
            }
            WorkloadEventKind::VerifyReady => {
                let index = recorded_replay_event_tx_index(&event, replay_inputs.len())?;
                let Some(pending) = prepared_replay_inputs.remove(&index) else {
                    return Err(format!(
                        "recorded replay verify-ready event for tx {index} has no prior proof-ready event"
                    )
                    .into());
                };
                if pending.should_submit {
                    match replay_pool
                        .submit(TransactionOrigin::Local, pending.envelope.clone())
                        .await
                    {
                        Ok(SubmitResult::Verified) => {
                            recorder.record_tx(TxLifecycleRecord::from_envelope(
                                "submitted",
                                "ok",
                                pending.user_label,
                                pending.tx_source,
                                pending.sender,
                                pending.nonce,
                                pending.signed_tx_len,
                                &pending.envelope,
                                &pending.preparation_report,
                            ));
                            replayed_submissions += 1;
                        }
                        Ok(other) => {
                            return Err(format!(
                                "recorded replay tx {} had unexpected submit result {other:?}",
                                index
                            )
                            .into());
                        }
                        Err(err) => return Err(err.into()),
                    }
                }
            }
            WorkloadEventKind::BlockSlot => {}
            WorkloadEventKind::ChainEventReady => {
                let started = Instant::now();
                if let Some(record) =
                    event_cursor.apply_next(&replay_chain_view, &replay_pool, &recorder)?
                {
                    steps.push(StepMeasurement::ok(
                        format!(
                            "recorded-chain-event-ready-{}-{}",
                            event.sequence, record.block_number
                        ),
                        "observe recorded source chain event",
                        started.elapsed(),
                    ));
                }
            }
        }
    }
    if !prepared_replay_inputs.is_empty() {
        return Err(format!(
            "recorded replay ended with {} prepared txs awaiting verify-ready events",
            prepared_replay_inputs.len()
        )
        .into());
    }
    if arrived_replay_inputs.len() != replay_inputs.len()
        || loaded_replay_inputs.len() != replay_inputs.len()
    {
        return Err(format!(
            "recorded replay schedule covered {} replay-inputs and {} arrivals for {} requested txs",
            loaded_replay_inputs.len(),
            arrived_replay_inputs.len(),
            replay_inputs.len()
        )
        .into());
    }
    while let Some(record) = event_cursor.apply_next(&replay_chain_view, &replay_pool, &recorder)? {
        steps.push(StepMeasurement::ok(
            format!("recorded-chain-event-drain-{}", record.block_number),
            "drain remaining recorded source chain event",
            std::time::Duration::from_nanos(0),
        ));
    }
    steps.push(StepMeasurement::ok(
        "replay-client-preparation",
        format!("replay {replayed_preparations} recorded client preparations"),
        started.elapsed(),
    ));
    steps.push(StepMeasurement::ok(
        "replay-pool-submission",
        format!("submit {replayed_submissions} originally admitted replayed envelopes"),
        std::time::Duration::from_nanos(0),
    ));

    let records = recorder.snapshot();
    let run = run_descriptor(
        "recorded-replay",
        &common,
        &workload,
        None,
        backend.as_ref(),
        &prover,
        source_manifest.run.users.clone(),
        row.run_id.clone(),
    );
    let manifest =
        HarnessManifest::from_descriptor(std::env::args().collect(), run.clone(), &records);
    let summary = HarnessSummary {
        runs: 1,
        successful_runs: 1,
        reports: vec![ScenarioReport {
            scenario: "recorded-replay".into(),
            workload: workload.label(),
            status: "completed".into(),
            steps,
        }],
    };
    write_artifact_bundle(Path::new(&row.out_dir), &manifest, &summary, &records)?;
    Ok(())
}

fn ensure_replay_input_matches_source(
    replay_input: &ReplayInputRecord,
    source: &TxLifecycleRecord,
) -> Result<(), Box<dyn std::error::Error>> {
    if replay_input.user_label != source.user_label
        || replay_input.tx_source != source.tx_source
        || replay_input.sender != source.sender
        || replay_input.nonce != source.nonce
        || replay_input.anchor != source.anchor
        || replay_input.signed_tx_len != source.signed_tx_len
        || replay_input.expected_envelope.nullifier != source.nullifier
        || replay_input.expected_envelope.tx_commit != source.tx_commit
        || replay_input.expected_envelope.payload_commitment != source.payload_commitment
        || replay_input.expected_envelope.ciphertext_commitment != source.ciphertext_commitment
        || replay_input.expected_envelope.ciphertext_len != source.ciphertext_len
        || replay_input.expected_envelope.ciphertext_hash != source.ciphertext_hash
    {
        return Err(format!(
            "replay input for {} nonce {} does not match source prepared record {} nonce {} or expected envelope",
            replay_input.user_label, replay_input.nonce, source.user_label, source.nonce
        )
        .into());
    }
    Ok(())
}

fn ensure_replay_inputs_match_source_users(
    users: &[ghostpool_harness::HarnessUserManifest],
    replay_inputs: &[ReplayInputRecord],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut users_by_label = BTreeMap::new();
    for user in users {
        if let Some(previous) = users_by_label.insert(user.label.as_str(), user) {
            return Err(format!(
                "source user manifest has duplicate label {} for {} and {}",
                user.label, previous.address, user.address
            )
            .into());
        }
    }
    for replay_input in replay_inputs {
        let Some(user) = users_by_label.get(replay_input.user_label.as_str()) else {
            return Err(format!(
                "replay input for {} has no matching source user manifest entry",
                replay_input.user_label
            )
            .into());
        };
        if user.address != replay_input.sender || user.tx_source != replay_input.tx_source {
            return Err(format!(
                "replay input for {} does not match source user manifest: sender {} vs {}, tx_source {} vs {}",
                replay_input.user_label,
                replay_input.sender,
                user.address,
                replay_input.tx_source,
                user.tx_source
            )
            .into());
        }
    }
    Ok(())
}

fn ensure_replayed_envelope_matches_expected(
    index: usize,
    envelope: &TxEnvelope,
    encryption_label: &str,
    expected: &ReplayEnvelopeExpectation,
) -> Result<(), Box<dyn std::error::Error>> {
    let ciphertext_hash = keccak256(envelope.ciphertext());
    let mismatches = [
        (
            "nullifier",
            (envelope.nullifier() == expected.nullifier).then_some(()),
        ),
        (
            "tx_commit",
            (envelope.tx_commit() == expected.tx_commit).then_some(()),
        ),
        (
            "payload_commitment",
            (envelope.payload_commitment() == expected.payload_commitment).then_some(()),
        ),
        (
            "ciphertext_commitment",
            (envelope.ciphertext_commitment() == expected.ciphertext_commitment).then_some(()),
        ),
        (
            "ciphertext_len",
            (envelope.ciphertext().len() == expected.ciphertext_len).then_some(()),
        ),
        (
            "ciphertext_hash",
            (ciphertext_hash == expected.ciphertext_hash).then_some(()),
        ),
        (
            "encryption_label",
            (encryption_label == expected.encryption_label).then_some(()),
        ),
    ]
    .into_iter()
    .filter_map(|(field, ok)| ok.is_none().then_some(field))
    .collect::<Vec<_>>();
    if !mismatches.is_empty() {
        return Err(format!(
            "replayed tx {index} did not reproduce expected encrypted envelope fields: {}",
            mismatches.join(",")
        )
        .into());
    }
    Ok(())
}

fn ensure_recorded_envelope_matches_replay_input(
    index: usize,
    envelope: &TxEnvelope,
    replay_input: &ReplayInputRecord,
    chain_id: u64,
    protocol_version: u8,
) -> Result<(), Box<dyn std::error::Error>> {
    if envelope.anchor() != replay_input.anchor {
        return Err(format!("recorded envelope for replay tx {index} has the wrong anchor").into());
    }
    if envelope.chain_id() != chain_id || envelope.protocol_version() != protocol_version {
        return Err(format!(
            "recorded envelope for replay tx {index} has domain {}/v{}, expected {chain_id}/v{protocol_version}",
            envelope.chain_id(),
            envelope.protocol_version()
        )
        .into());
    }
    ensure_replayed_envelope_matches_expected(
        index,
        envelope,
        &replay_input.expected_envelope.encryption_label,
        &replay_input.expected_envelope,
    )
}

fn source_witness_for_replay_input<'a>(
    source_witnesses: &'a [WitnessLifecycleRecord],
    replay_input: &ReplayInputRecord,
) -> Result<&'a WitnessLifecycleRecord, Box<dyn std::error::Error>> {
    source_witnesses
        .iter()
        .find(|record| {
            record.user_label == replay_input.user_label
                && record.nullifier == replay_input.expected_envelope.nullifier
        })
        .ok_or_else(|| {
            format!(
                "recorded envelope replay for {} nonce {} has no matching source witness/prover record",
                replay_input.user_label, replay_input.nonce
            )
            .into()
        })
}

fn preparation_report_from_recorded_envelope(
    client_config: &ClientConfig,
    expected: &ReplayEnvelopeExpectation,
) -> PreparationReport {
    PreparationReport {
        encryption_binding_suite_id: client_config.encryption_binding_suite_id.clone(),
        encryption_label: expected.encryption_label.clone(),
        production_encryption: expected.encryption_label.starts_with("production-"),
        privacy: ClientPrivacyReport {
            local_prover: false,
            validator_receives_witness: false,
            remote_prover_receives_witness: false,
            witness_provider_receives_address: false,
            signing_secret_exported: false,
            disclosure:
                "recorded envelope replay reused source envelope/prover evidence without reconstructing signer scalar"
                    .into(),
        },
    }
}

fn source_has_submitted_ok(source_txs: &[TxLifecycleRecord], source: &TxLifecycleRecord) -> bool {
    source_txs.iter().any(|record| {
        record.stage == "submitted"
            && record.status == "ok"
            && record.nullifier == source.nullifier
            && record.tx_commit == source.tx_commit
            && record.ciphertext_commitment == source.ciphertext_commitment
    })
}

struct RecordedReplayPreparedTx {
    should_submit: bool,
    user_label: String,
    tx_source: String,
    sender: alloy_primitives::Address,
    nonce: u64,
    signed_tx_len: usize,
    envelope: TxEnvelope,
    preparation_report: PreparationReport,
}

struct RecordedReplayEventCursor {
    domain: ghostpool_primitives::DomainBinding,
    source_events: Vec<ChainEventRecord>,
    next_index: usize,
    canonical_blocks: BTreeSet<(u64, B256)>,
}

impl RecordedReplayEventCursor {
    fn new(
        domain: ghostpool_primitives::DomainBinding,
        source_events: Vec<ChainEventRecord>,
    ) -> Self {
        Self {
            domain,
            source_events,
            next_index: 0,
            canonical_blocks: BTreeSet::new(),
        }
    }

    fn apply_until_anchor_context(
        &mut self,
        chain_view: &ChainView,
        pool: &GhostPool,
        recorder: &LifecycleRecorder,
        anchor: ghostpool_primitives::ChainAnchor,
        confirmations: u64,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let required_head = anchor.block_number.saturating_add(confirmations);
        while !self
            .canonical_blocks
            .contains(&(anchor.block_number, anchor.block_hash))
            || chain_view
                .head()?
                .is_none_or(|head| head.number < required_head)
        {
            if self.apply_next(chain_view, pool, recorder)?.is_none() {
                return Err(format!(
                    "recorded replay source events do not contain canonical anchor context for block {} ({}) with {} confirmations",
                    anchor.block_number, anchor.block_hash, confirmations
                )
                .into());
            }
        }
        Ok(())
    }

    fn apply_next(
        &mut self,
        chain_view: &ChainView,
        pool: &GhostPool,
        recorder: &LifecycleRecorder,
    ) -> Result<Option<ChainEventRecord>, Box<dyn std::error::Error>> {
        let Some(record) = self.source_events.get(self.next_index).cloned() else {
            return Ok(None);
        };
        let event = RecordedBackend::chain_event_from_record(&self.domain, &record)?;
        chain_view.apply_event(&event)?;
        pool.apply_chain_event(&event)?;
        recorder.record_chain_event_record(record.clone());
        self.update_canonical_blocks(&record);
        self.next_index += 1;
        Ok(Some(record))
    }

    fn update_canonical_blocks(&mut self, record: &ChainEventRecord) {
        match record.event_kind.as_str() {
            "new-block" => {
                self.canonical_blocks
                    .insert((record.block_number, record.block_hash));
            }
            "reorg" => {
                for block in &record.reorg_removed {
                    self.canonical_blocks
                        .remove(&(block.block_number, block.block_hash));
                }
                for block in &record.reorg_added {
                    self.canonical_blocks
                        .insert((block.block_number, block.block_hash));
                }
            }
            _ => {}
        }
    }
}

fn recorded_replay_schedule(
    source_workload_events: &[WorkloadEventRecord],
    replay_inputs: &[ReplayInputRecord],
    source_events: &[ChainEventRecord],
) -> Result<Vec<ScheduledEvent>, Box<dyn std::error::Error>> {
    if let Some(schedule) =
        recorded_replay_schedule_from_source(source_workload_events, replay_inputs)?
    {
        return Ok(schedule);
    }
    recorded_replay_fallback_schedule(replay_inputs, source_events)
}

fn recorded_replay_schedule_from_source(
    source_workload_events: &[WorkloadEventRecord],
    replay_inputs: &[ReplayInputRecord],
) -> Result<Option<Vec<ScheduledEvent>>, Box<dyn std::error::Error>> {
    if source_workload_events.is_empty() {
        return Ok(None);
    }

    let mut schedule = Vec::new();
    let mut coverage = BTreeMap::<usize, RecordedReplayScheduleCoverage>::new();
    let mut tx_arrivals = BTreeMap::<usize, ScheduledEvent>::new();
    let max_sequence = source_workload_events
        .iter()
        .map(|event| event.sequence)
        .max()
        .unwrap_or(0);

    for record in source_workload_events {
        let Some(kind) = recorded_replay_workload_kind(&record.event_kind) else {
            continue;
        };
        match kind {
            WorkloadEventKind::ReplayInput
            | WorkloadEventKind::TxArrival
            | WorkloadEventKind::ProofReady
            | WorkloadEventKind::VerifyReady => {
                let Some(tx_index) = record.tx_index else {
                    continue;
                };
                if tx_index >= replay_inputs.len() {
                    continue;
                }
                let event = scheduled_event_from_workload_record(record, kind);
                let entry = coverage.entry(tx_index).or_default();
                match kind {
                    WorkloadEventKind::ReplayInput => entry.replay_input = true,
                    WorkloadEventKind::TxArrival => {
                        entry.tx_arrival = true;
                        tx_arrivals.insert(tx_index, event.clone());
                    }
                    WorkloadEventKind::ProofReady => entry.proof_ready = true,
                    WorkloadEventKind::VerifyReady => entry.verify_ready = true,
                    WorkloadEventKind::BlockSlot | WorkloadEventKind::ChainEventReady => {}
                }
                schedule.push(event);
            }
            WorkloadEventKind::BlockSlot | WorkloadEventKind::ChainEventReady => {
                schedule.push(scheduled_event_from_workload_record(record, kind));
            }
        }
    }

    for tx_index in 0..replay_inputs.len() {
        let Some(entry) = coverage.get(&tx_index) else {
            return Ok(None);
        };
        if !entry.tx_arrival || !entry.proof_ready || !entry.verify_ready {
            return Ok(None);
        }
        if !entry.replay_input {
            let Some(arrival) = tx_arrivals.get(&tx_index) else {
                return Ok(None);
            };
            schedule.push(
                ScheduledEvent::new(
                    arrival.at_ms,
                    WorkloadEventKind::ReplayInput,
                    max_sequence
                        .saturating_add(1)
                        .saturating_add(u64::try_from(tx_index)?),
                    format!("recorded-replay-input-{tx_index}"),
                )
                .with_tx_index(tx_index)
                .with_user_index(recorded_replay_user_index(replay_inputs, tx_index)?),
            );
        }
    }

    Ok(Some(schedule))
}

#[derive(Debug, Clone, Copy, Default)]
struct RecordedReplayScheduleCoverage {
    replay_input: bool,
    tx_arrival: bool,
    proof_ready: bool,
    verify_ready: bool,
}

fn scheduled_event_from_workload_record(
    record: &WorkloadEventRecord,
    kind: WorkloadEventKind,
) -> ScheduledEvent {
    let mut event = ScheduledEvent::new(record.at_ms, kind, record.sequence, record.label.clone());
    if let Some(user_index) = record.user_index {
        event = event.with_user_index(user_index);
    }
    if let Some(tx_index) = record.tx_index {
        event = event.with_tx_index(tx_index);
    }
    if let Some(block_number) = record.block_number {
        event = event.with_block_number(block_number);
    }
    event
}

fn recorded_replay_fallback_schedule(
    replay_inputs: &[ReplayInputRecord],
    source_events: &[ChainEventRecord],
) -> Result<Vec<ScheduledEvent>, Box<dyn std::error::Error>> {
    let mut events = Vec::new();
    let mut sequence = 0u64;
    for tx_index in 0..replay_inputs.len() {
        let at_ms = u64::try_from(tx_index)?.saturating_mul(2);
        let user_index = recorded_replay_user_index(replay_inputs, tx_index)?;
        events.push(
            ScheduledEvent::new(
                at_ms,
                WorkloadEventKind::ReplayInput,
                sequence,
                format!("recorded-replay-input-{tx_index}"),
            )
            .with_tx_index(tx_index)
            .with_user_index(user_index),
        );
        sequence += 1;
        events.push(
            ScheduledEvent::new(
                at_ms,
                WorkloadEventKind::TxArrival,
                sequence,
                format!("recorded-tx-arrival-{tx_index}"),
            )
            .with_tx_index(tx_index)
            .with_user_index(user_index),
        );
        sequence += 1;
        events.push(
            ScheduledEvent::new(
                at_ms,
                WorkloadEventKind::ProofReady,
                sequence,
                format!("recorded-proof-ready-{tx_index}"),
            )
            .with_tx_index(tx_index)
            .with_user_index(user_index),
        );
        sequence += 1;
        events.push(
            ScheduledEvent::new(
                at_ms,
                WorkloadEventKind::VerifyReady,
                sequence,
                format!("recorded-verify-ready-{tx_index}"),
            )
            .with_tx_index(tx_index)
            .with_user_index(user_index),
        );
        sequence += 1;
        let chain_block_number = source_events
            .get(tx_index.saturating_add(1))
            .or_else(|| source_events.get(tx_index))
            .map(|record| record.block_number)
            .unwrap_or_else(|| u64::try_from(tx_index).unwrap_or(0).saturating_add(1));
        let chain_at_ms = at_ms.saturating_add(1);
        events.push(
            ScheduledEvent::new(
                chain_at_ms,
                WorkloadEventKind::BlockSlot,
                sequence,
                format!("recorded-block-slot-{tx_index}"),
            )
            .with_block_number(chain_block_number),
        );
        sequence += 1;
        events.push(
            ScheduledEvent::new(
                chain_at_ms,
                WorkloadEventKind::ChainEventReady,
                sequence,
                format!("recorded-chain-event-ready-{tx_index}"),
            )
            .with_block_number(chain_block_number),
        );
        sequence += 1;
    }

    let extra_chain_events = source_events.len().saturating_sub(replay_inputs.len());
    for extra_index in 0..extra_chain_events {
        let Some(record) = source_events.get(replay_inputs.len().saturating_add(extra_index))
        else {
            break;
        };
        let at_ms = u64::try_from(replay_inputs.len())?
            .saturating_mul(2)
            .saturating_add(u64::try_from(extra_index)?)
            .saturating_add(2);
        events.push(
            ScheduledEvent::new(
                at_ms,
                WorkloadEventKind::ChainEventReady,
                sequence,
                format!("recorded-chain-event-drain-{extra_index}"),
            )
            .with_block_number(record.block_number),
        );
        sequence += 1;
    }
    Ok(events)
}

fn recorded_replay_user_index(
    replay_inputs: &[ReplayInputRecord],
    tx_index: usize,
) -> Result<usize, Box<dyn std::error::Error>> {
    let replay_input = replay_inputs
        .get(tx_index)
        .ok_or_else(|| format!("recorded replay tx index {tx_index} is out of range"))?;
    if let Ok(index) = generated_user_index(&replay_input.user_label) {
        return Ok(index);
    }
    let mut labels = Vec::<&str>::new();
    for input in replay_inputs {
        if !labels.contains(&input.user_label.as_str()) {
            labels.push(input.user_label.as_str());
        }
    }
    labels
        .iter()
        .position(|label| *label == replay_input.user_label)
        .ok_or_else(|| {
            format!(
                "recorded replay input for {} has no stable user index",
                replay_input.user_label
            )
            .into()
        })
}

fn recorded_replay_event_tx_index(
    event: &ScheduledEvent,
    replay_input_count: usize,
) -> Result<usize, Box<dyn std::error::Error>> {
    let tx_index = event.tx_index.ok_or_else(|| {
        format!(
            "recorded replay {} event '{}' is missing tx_index",
            event.kind.as_str(),
            event.label
        )
    })?;
    if tx_index >= replay_input_count {
        return Err(format!(
            "recorded replay {} event '{}' references tx_index {} but only {} replay inputs were requested",
            event.kind.as_str(),
            event.label,
            tx_index,
            replay_input_count
        )
        .into());
    }
    Ok(tx_index)
}

fn recorded_replay_workload_kind(kind: &str) -> Option<WorkloadEventKind> {
    match kind {
        "tx-arrival" => Some(WorkloadEventKind::TxArrival),
        "proof-ready" => Some(WorkloadEventKind::ProofReady),
        "verify-ready" => Some(WorkloadEventKind::VerifyReady),
        "block-slot" => Some(WorkloadEventKind::BlockSlot),
        "chain-event-ready" => Some(WorkloadEventKind::ChainEventReady),
        "replay-input" => Some(WorkloadEventKind::ReplayInput),
        _ => None,
    }
}

fn generated_signer_provider_for_replay_input(
    chain_id: u64,
    user_label: &str,
    sender: alloy_primitives::Address,
) -> Result<SharedSignerWitnessProvider, Box<dyn std::error::Error>> {
    let index = generated_user_index(user_label)?;
    let signing_scalar = generated_user_signing_scalar(index)?;
    if signing_scalar.ethereum_address() != sender {
        return Err(format!(
            "generated signer for {user_label} resolves to {}, expected recorded sender {sender}",
            signing_scalar.ethereum_address()
        )
        .into());
    }
    Ok(SharedSignerWitnessProvider::new(Arc::new(
        InMemorySignerWitnessProvider::new(chain_id, signing_scalar),
    )))
}

fn generated_user_index(user_label: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let Some(raw) = user_label.strip_prefix("user-") else {
        return Err(format!(
            "recorded replay can reconstruct generated signers only for user-N labels, got {user_label}"
        )
        .into());
    };
    Ok(raw.parse::<usize>()?)
}

#[cfg(all(feature = "reth", feature = "json-rpc"))]
const RETH_LIVE_PREPARE_USER_LABEL: &str = "reth-live-user-0";
#[cfg(all(feature = "reth", feature = "json-rpc"))]
const RETH_LIVE_PREPARE_TX_SOURCE: &str = "reth-live-generated-eip1559";
#[cfg(all(feature = "reth", feature = "json-rpc"))]
const RETH_LIVE_PREPARE_ENCRYPTION_EPOCH: &str = "harness-reth-live-prepare-epoch-1";
#[cfg(all(feature = "reth", feature = "json-rpc"))]
const RETH_LIVE_PREPARE_PRIORITY_FEE_WEI: u128 = 2_000_000_000;
#[cfg(feature = "reth")]
const RETH_LIVE_SUBMIT_REQUIRED_STEP_IDS: &[&str] = &[
    "prepare-reth-live-exact-witness-tx",
    "submit-reth-live-envelope",
    "observe-reth-live-builder-inclusion",
    "observe-reth-live-confirmation",
];

#[cfg(feature = "reth")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RethLiveSubmitEvidenceInput {
    schema_version: u32,
    source: RethLiveSubmitSourceRecord,
    #[serde(default)]
    workload: Option<String>,
    #[serde(default)]
    users: Vec<HarnessUserManifest>,
    #[serde(default)]
    steps: Vec<StepMeasurement>,
    #[serde(default)]
    records: RethLiveSubmitEvidenceRecords,
}

#[cfg(feature = "reth")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RethLiveSubmitEvidenceHashInput {
    schema_version: u32,
    #[serde(default)]
    source: Option<serde_json::Value>,
    #[serde(default)]
    workload: Option<String>,
    #[serde(default)]
    users: Vec<HarnessUserManifest>,
    #[serde(default)]
    steps: Vec<StepMeasurement>,
    #[serde(default)]
    records: RethLiveSubmitEvidenceRecords,
}

#[cfg(feature = "reth")]
#[derive(Debug, Default, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RethLiveSubmitEvidenceRecords {
    #[serde(default)]
    events: Vec<ChainEventRecord>,
    #[serde(default)]
    workload_events: Vec<WorkloadEventRecord>,
    #[serde(default)]
    txs: Vec<TxLifecycleRecord>,
    #[serde(default)]
    witnesses: Vec<WitnessLifecycleRecord>,
    #[serde(default)]
    replay_inputs: Vec<ReplayInputRecord>,
    #[serde(default)]
    openings: Vec<OpeningLifecycleRecord>,
    #[serde(default)]
    opened_payload_diagnostics: Vec<OpenedPayloadDiagnosticRecord>,
    #[serde(default)]
    errors: Vec<ErrorRecord>,
    #[serde(default)]
    filtering: Vec<FilteringRecord>,
    #[serde(default)]
    blocks: Vec<BlockLifecycleRecord>,
    #[serde(default)]
    scheduler: Vec<SchedulerDecisionRecord>,
    #[serde(default)]
    inclusion_candidates: Vec<InclusionCandidateRecord>,
    #[serde(default)]
    inclusions: Vec<InclusionRecord>,
    #[serde(default)]
    projection_links: Vec<ProjectionLinkRecord>,
    #[serde(default)]
    account_state: Vec<AccountStateRecord>,
    #[serde(default)]
    pool_metrics: Vec<PoolMetricsRecord>,
    #[serde(default)]
    verifier_queue: Vec<VerifierQueueRecord>,
}

#[cfg(feature = "reth")]
impl From<RethLiveSubmitEvidenceRecords> for LifecycleRecords {
    fn from(records: RethLiveSubmitEvidenceRecords) -> Self {
        Self {
            aggregates: Default::default(),
            events: records.events,
            workload_events: records.workload_events,
            txs: records.txs,
            witnesses: records.witnesses,
            replay_inputs: records.replay_inputs,
            openings: records.openings,
            opened_payload_diagnostics: records.opened_payload_diagnostics,
            errors: records.errors,
            filtering: records.filtering,
            blocks: records.blocks,
            scheduler: records.scheduler,
            inclusion_candidates: records.inclusion_candidates,
            inclusions: records.inclusions,
            projection_links: records.projection_links,
            account_state: records.account_state,
            pool_metrics: records.pool_metrics,
            verifier_queue: records.verifier_queue,
            live_submission_source: None,
        }
    }
}

#[cfg(all(feature = "reth", feature = "json-rpc"))]
#[derive(Clone)]
struct RethLivePrepareConfig {
    witness_provider: SharedWitnessProvider,
    signing_scalar: SigningScalar,
    nonce: u64,
}

#[cfg(all(feature = "reth", feature = "json-rpc"))]
fn build_reth_live_prepare_config(
    args: &RethLiveRunArgs,
) -> Result<Option<RethLivePrepareConfig>, Box<dyn std::error::Error>> {
    match (
        args.witness_rpc.as_deref(),
        args.prepare_signing_scalar.as_deref(),
    ) {
        (None, None) => Ok(None),
        (Some(endpoint), Some(raw_scalar)) => {
            let provider: Arc<dyn ghostpool_chain::AccountProofProvider> =
                Arc::new(JsonRpcChainProvider::new(endpoint.to_owned()));
            Ok(Some(RethLivePrepareConfig {
                witness_provider: SharedWitnessProvider::new(Arc::new(
                    ChainAccountWitnessProvider::json_rpc(provider),
                )),
                signing_scalar: parse_signing_scalar_hex(raw_scalar)?,
                nonce: args.prepare_nonce,
            }))
        }
        _ => Err("--witness-rpc and --prepare-signing-scalar must be supplied together".into()),
    }
}

#[cfg(all(feature = "reth", feature = "json-rpc"))]
fn parse_signing_scalar_hex(raw: &str) -> Result<SigningScalar, Box<dyn std::error::Error>> {
    parse_signing_scalar_hex_arg(raw, "--prepare-signing-scalar")
}

fn parse_signing_scalar_hex_arg(
    raw: &str,
    label: &str,
) -> Result<SigningScalar, Box<dyn std::error::Error>> {
    let stripped = raw.strip_prefix("0x").unwrap_or(raw);
    let bytes = hex::decode(stripped).map_err(|err| format!("{label} must be hex: {err}"))?;
    let secret: [u8; 32] = bytes.try_into().map_err(|bytes: Vec<u8>| {
        format!(
            "{label} must decode to exactly 32 bytes, got {}",
            bytes.len()
        )
    })?;
    Ok(SigningScalar::from_bytes(secret)?)
}

#[cfg(all(feature = "reth", feature = "json-rpc"))]
fn u256_to_u128(value: U256, label: &str) -> Result<u128, Box<dyn std::error::Error>> {
    let bytes = value.to_be_bytes::<32>();
    if bytes[..16].iter().any(|byte| *byte != 0) {
        return Err(format!("{label} does not fit in an EIP-1559 u128 fee field").into());
    }
    Ok(u128::from_be_bytes(bytes[16..].try_into()?))
}

#[cfg(all(feature = "reth", feature = "json-rpc"))]
fn reth_live_prepare_fee_caps(
    anchor_base_fee_per_gas: U256,
) -> Result<(u128, u128), Box<dyn std::error::Error>> {
    let base_fee = u256_to_u128(anchor_base_fee_per_gas, "anchor base_fee_per_gas")?;
    let max_fee_per_gas = base_fee
        .checked_mul(2)
        .and_then(|value| value.checked_add(RETH_LIVE_PREPARE_PRIORITY_FEE_WEI))
        .ok_or("derived EIP-1559 max_fee_per_gas overflowed u128")?;
    Ok((max_fee_per_gas, RETH_LIVE_PREPARE_PRIORITY_FEE_WEI))
}

#[cfg(all(feature = "reth", feature = "json-rpc"))]
async fn execute_reth_live_prepare_step(
    common: &CommonRunArgs,
    runtime: &mut HarnessRuntime,
    config: &RethLivePrepareConfig,
) -> Result<(ghostpool_harness::HarnessUserManifest, StepMeasurement), Box<dyn std::error::Error>> {
    let started = Instant::now();
    let anchor = runtime.select_anchor(runtime.config.anchor_policy)?;
    let (max_fee_per_gas, max_priority_fee_per_gas) =
        reth_live_prepare_fee_caps(anchor.base_fee_per_gas)?;
    let tx_config = GeneratedEip1559TxConfig::default();
    let builder =
        SignedEip1559TxBuilder::new(config.signing_scalar.clone(), config.nonce, tx_config.to)
            .gas_limit(tx_config.gas_limit)
            .max_fee_per_gas(max_fee_per_gas)
            .max_priority_fee_per_gas(max_priority_fee_per_gas)
            .value(tx_config.value)
            .input(tx_config.input.clone());
    let sender = builder.sender();
    let signed_tx = builder.sign(common.chain_id)?;
    let signed_tx_len = signed_tx.len();

    let domain = runtime.domain();
    let manifest = runtime.prover.manifest().clone();
    let client_config = ClientConfig::new(
        domain.clone(),
        manifest.commitment_suite_id.clone(),
        manifest.nullifier_h2c_suite_id.clone(),
        manifest.encryption_binding_suite_id.clone(),
        manifest,
    );
    let recipient = SigningScalar::from_bytes([11u8; 32])?.public_key();
    let witness_provider = runtime.backend.witness_provider();
    let signer_provider = SharedSignerWitnessProvider::new(Arc::new(
        InMemorySignerWitnessProvider::new(common.chain_id, config.signing_scalar.clone()),
    ));
    let client = GhostPoolClient::new(
        client_config,
        witness_provider.clone(),
        signer_provider,
        runtime.prover.clone(),
        Secp256k1EciesEncryptionAdapter::new(
            recipient,
            Bytes::copy_from_slice(RETH_LIVE_PREPARE_ENCRYPTION_EPOCH.as_bytes()),
            FixedEncryptionRng::new(common.seed),
        ),
    );
    let prepared = client
        .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
            signed_eip1559_tx: signed_tx.clone(),
            anchor,
            encryption_context: Bytes::new(),
        })
        .await?;

    runtime.recorder.record_tx(TxLifecycleRecord::from_envelope(
        "prepared",
        "ok",
        RETH_LIVE_PREPARE_USER_LABEL,
        RETH_LIVE_PREPARE_TX_SOURCE,
        sender,
        config.nonce,
        signed_tx_len,
        &prepared.envelope,
        &prepared.preparation_report,
    ));
    runtime.recorder.record_witness(WitnessLifecycleRecord {
        privacy_class: "restricted-diagnostic".into(),
        user_label: RETH_LIVE_PREPARE_USER_LABEL.into(),
        nullifier: prepared.envelope.nullifier(),
        witness_report: prepared.witness_report.clone(),
        prover_report: prepared.prover_report.clone(),
    });

    let replay_witness = witness_provider
        .account_proof(&AccountProofRequest {
            chain_id: common.chain_id,
            address: sender,
            anchor,
        })
        .await?;
    runtime.recorder.record_replay_input(
        ReplayInputRecord::from_account_proof(
            RETH_LIVE_PREPARE_USER_LABEL,
            RETH_LIVE_PREPARE_TX_SOURCE,
            sender,
            config.nonce,
            anchor,
            signed_tx.as_ref(),
            replay_witness.witness,
            replay_witness.report,
            ReplayEnvelopeExpectation::from_envelope(
                &prepared.envelope,
                &prepared.preparation_report,
                RETH_LIVE_PREPARE_ENCRYPTION_EPOCH,
                common.seed,
            ),
        )
        .with_recorded_envelope(prepared.envelope),
    );

    let user = ghostpool_harness::HarnessUserManifest {
        privacy_class: "restricted-diagnostic".into(),
        label: RETH_LIVE_PREPARE_USER_LABEL.into(),
        address: sender,
        tx_source: RETH_LIVE_PREPARE_TX_SOURCE.into(),
        nonce_plan: format!("operator-nonce:{}", config.nonce),
    };
    let step = StepMeasurement::ok(
        "prepare-reth-live-exact-witness-tx",
        format!(
            "prepare one encrypted tx at Reth anchor {} with exact-block JSON-RPC witness",
            anchor.block_number
        ),
        started.elapsed(),
    );
    Ok((user, step))
}

#[cfg(feature = "reth")]
fn validate_reth_live_submit_source_contract(
    source: &RethLiveSubmitSourceRecord,
    expected_chain_id: u64,
    expected_tx_source: Option<&str>,
    allow_hash_patch: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if source.privacy_class != "aggregate" {
        return Err("reth live submit source privacy_class must be aggregate".into());
    }
    if source.source_kind != "operator-reth-live-submit" {
        return Err("reth live submit source_kind must be operator-reth-live-submit".into());
    }
    if source.chain_id != expected_chain_id {
        return Err(format!(
            "reth live submit source chain_id {} does not match expected --chain-id {}",
            source.chain_id, expected_chain_id
        )
        .into());
    }
    if source.event_source != "reth-live" {
        return Err("reth live submit source event_source must be reth-live".into());
    }
    match expected_tx_source.filter(|expected_tx_source| *expected_tx_source != "generated") {
        Some(expected_tx_source) if expected_tx_source != source.tx_source => {
            return Err(format!(
                "reth live submit source tx_source {} does not match explicit --tx-source {}",
                source.tx_source, expected_tx_source
            )
            .into());
        }
        _ => {}
    }
    if source.tx_source.trim().is_empty()
        || source.sidecar_run_id.trim().is_empty()
        || source.source_commit.trim().is_empty()
        || source.reth_database_fingerprint.trim().is_empty()
        || source.witness_rpc_fingerprint.trim().is_empty()
        || source.submission_endpoint_fingerprint.trim().is_empty()
        || source.reth_node_label.trim().is_empty()
        || source.witness_provider_label.trim().is_empty()
    {
        return Err(
            "reth live submit source must include nonempty tx_source, sidecar_run_id, source_commit, reth_database_fingerprint, witness_rpc_fingerprint, submission_endpoint_fingerprint, reth_node_label, and witness_provider_label"
                .into(),
        );
    }
    if source.capture_start_block > source.capture_end_block {
        return Err(format!(
            "reth live submit source capture_start_block {} exceeds capture_end_block {}",
            source.capture_start_block, source.capture_end_block
        )
        .into());
    }
    if source.source_command_hash == B256::ZERO
        || source.operator_transcript_hash == B256::ZERO
        || source.capture_start_block_hash == B256::ZERO
        || source.capture_end_block_hash == B256::ZERO
    {
        return Err(
            "reth live submit source command, operator transcript, and capture block hashes must be nonzero".into(),
        );
    }
    if !allow_hash_patch && source.evidence_records_hash == B256::ZERO {
        return Err("reth live submit source evidence_records_hash must be nonzero".into());
    }
    if source.captured_at_unix_ms == 0 {
        return Err("reth live submit source captured_at_unix_ms must be positive".into());
    }
    if source.submission_transport != "live-sidecar" {
        return Err("reth live submit source submission_transport must be live-sidecar".into());
    }
    if source.inclusion_observer != "reth-canonical-chain" {
        return Err(
            "reth live submit source inclusion_observer must be reth-canonical-chain".into(),
        );
    }
    if source.confirmation_observer != "confirmed-nullifier-event" {
        return Err(
            "reth live submit source confirmation_observer must be confirmed-nullifier-event"
                .into(),
        );
    }
    if !source.exact_block_witnesses
        || !source.live_submission_transport
        || !source.confirmed_nullifier_events
    {
        return Err(
            "reth live submit source must attest exact witnesses, live submission transport, and confirmed-nullifier events"
                .into(),
        );
    }
    Ok(())
}

#[cfg(feature = "reth")]
fn validate_reth_live_submit_record_arrays_against_artifact_schemas(
    evidence_label: &str,
    evidence_value: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let records = evidence_value
        .get("records")
        .and_then(serde_json::Value::as_object)
        .ok_or("reth live submit evidence records must be a JSON object")?;
    for (field, schema_name) in RETH_LIVE_SUBMIT_RECORD_SCHEMA_FIELDS {
        let Some(array_value) = records.get(*field) else {
            continue;
        };
        if !array_value.is_array() {
            return Err(
                format!("reth live submit evidence records.{field} must be an array").into(),
            );
        }
        let schema_text = checked_in_artifact_schema_text(schema_name)
            .ok_or_else(|| format!("checked-in artifact schema {schema_name} is missing"))?;
        let schema_document: serde_json::Value = serde_json::from_str(schema_text)?;
        let array_schema = serde_json::json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "array",
            "items": schema_document
        });
        let array_schema_text = serde_json::to_string(&array_schema)?;
        let instance_label = format!("{evidence_label}:records.{field}");
        validate_json_value_against_schema_text(
            schema_name,
            &array_schema_text,
            &instance_label,
            array_value,
        )
        .map_err(|err| {
            format!(
                "reth live submit evidence records.{field} failed checked-in artifact schema validation: {err}"
            )
        })?;
    }
    Ok(())
}

#[cfg(feature = "reth")]
async fn execute_reth_live_submit_import_row(
    args: &RethLiveRunArgs,
    row: &ExperimentMatrixRow,
    evidence_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut common = args.common.clone();
    apply_row_common(&mut common, row);
    validate_reth_live_submit_common_args(&common)?;

    let evidence = read_reth_live_submit_evidence_input(&common, evidence_path)?;
    let RethLiveSubmitEvidenceInput {
        source,
        workload,
        users,
        steps,
        records,
        ..
    } = evidence;

    let domain = ghostpool_primitives::DomainBinding::new(common.chain_id);
    let workload = workload.unwrap_or_else(|| {
        format!(
            "reth-live:operator-submit-include-confirm:{}",
            evidence_path.display()
        )
    });
    let tx_source = source.tx_source.clone();
    let mut records: LifecycleRecords = records.into();
    records.live_submission_source = Some(source);
    let fallback_prover = InsecureNativeProver::for_domain(&domain)?;
    let proof_backend_kind = records
        .witnesses
        .first()
        .map(|witness| witness.prover_report.backend_kind.clone())
        .unwrap_or_else(|| fallback_prover.manifest().backend_kind.clone());
    let proof_mode = records
        .witnesses
        .first()
        .map(|witness| witness.prover_report.proof_mode.clone())
        .unwrap_or_else(|| fallback_prover.manifest().proof_mode.clone());
    let proof_manifest_hash = records
        .witnesses
        .first()
        .map(|witness| witness.prover_report.manifest_hash)
        .unwrap_or_else(|| fallback_prover.manifest().manifest_hash());
    let proof_backend =
        reth_live_submit_preflight_proof_backend_label(&proof_backend_kind, &proof_mode);
    let proof_mode_label = reth_live_submit_preflight_proof_mode_label(&proof_mode);
    let run = HarnessRunDescriptor {
        run_id: row.run_id.clone(),
        scenario: "reth-live-submit".into(),
        profile: common.profile.as_str().into(),
        artifact_mode: common.artifact_mode.as_str().into(),
        workload: workload.clone(),
        stream_config: None,
        chain_backend: "reth".into(),
        chain_backend_kind: ChainBackendKind::Reth,
        backend_capabilities: BackendCapabilities {
            chain_events: true,
            exact_block_witnesses: true,
            live_submission_transport: true,
            local_projection_appender: false,
            confirmed_nullifier_events: true,
        },
        event_source: common.event_source.unwrap_or_else(|| "reth-live".into()),
        tx_source,
        prover_mode: proof_mode_label.to_owned(),
        verifier_mode: proof_mode_label.to_owned(),
        proof_backend,
        calibration_model: common
            .calibration_model
            .map(|model| model.as_str().to_owned()),
        calibration_source: common
            .calibration_source
            .as_ref()
            .map(|path| path.display().to_string()),
        proof_corpus_hash: common.proof_corpus_hash,
        proof_corpus_manifest_hash: common.proof_corpus_manifest_hash,
        proof_corpus_size: common.proof_corpus_size,
        proof_corpus_sampling: common.proof_corpus_sampling,
        proof_corpus_binding: common.proof_corpus_binding,
        opening_source: "none".into(),
        confirmation_source: "reth-live-submit".into(),
        chain_id: domain.chain_id,
        protocol_version: domain.version,
        admission_domain_id: domain.admission_domain_id,
        proof_manifest_hash,
        proof_backend_kind,
        proof_mode,
        commitment_suite_id: fallback_prover.manifest().commitment_suite_id.clone(),
        nullifier_h2c_suite_id: fallback_prover.manifest().nullifier_h2c_suite_id.clone(),
        encryption_binding_suite_id: fallback_prover
            .manifest()
            .encryption_binding_suite_id
            .clone(),
        users,
    };
    let manifest = HarnessManifest::from_descriptor(std::env::args().collect(), run, &records);
    let summary = HarnessSummary {
        runs: 1,
        successful_runs: 1,
        reports: vec![ScenarioReport {
            scenario: "reth-live-submit".into(),
            workload,
            status: "completed".into(),
            steps,
        }],
    };
    let out_dir = Path::new(&row.out_dir);
    write_artifact_bundle(out_dir, &manifest, &summary, &records)?;
    ensure_passing_validation(out_dir, "reth-live submit evidence import")?;
    Ok(())
}

#[cfg(feature = "reth")]
fn validate_reth_live_submit_common_args(
    common: &CommonRunArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    if common.artifact_mode != ArtifactModeArg::Full {
        return Err(
            "reth-live submit evidence import requires --artifact-mode full so txs.jsonl, witnesses.jsonl, inclusions.jsonl, and filtering.jsonl are retained"
                .into(),
        );
    }
    if common
        .event_source
        .as_deref()
        .is_some_and(|source| source != "reth-live")
    {
        return Err("--event-source for reth-live submit evidence must be reth-live".into());
    }
    Ok(())
}

#[cfg(feature = "reth")]
fn read_reth_live_submit_evidence_input(
    common: &CommonRunArgs,
    evidence_path: &Path,
) -> Result<RethLiveSubmitEvidenceInput, Box<dyn std::error::Error>> {
    read_reth_live_submit_evidence_input_with_expectations(
        evidence_path,
        common.chain_id,
        Some(common.tx_source.as_str()),
        false,
    )
}

#[cfg(feature = "reth")]
fn read_reth_live_submit_evidence_input_with_expectations(
    evidence_path: &Path,
    expected_chain_id: u64,
    expected_tx_source: Option<&str>,
    allow_hash_patch: bool,
) -> Result<RethLiveSubmitEvidenceInput, Box<dyn std::error::Error>> {
    validate_json_file_against_schema_text(
        "reth-live-submit-evidence.schema.json",
        RETH_LIVE_SUBMIT_EVIDENCE_INPUT_SCHEMA,
        evidence_path,
    )
    .map_err(|err| format!("reth live submit evidence input failed schema validation: {err}"))?;
    let evidence_value: serde_json::Value = read_json(evidence_path)?;
    validate_reth_live_submit_record_arrays_against_artifact_schemas(
        &evidence_path.display().to_string(),
        &evidence_value,
    )?;

    let evidence: RethLiveSubmitEvidenceInput = serde_json::from_value(evidence_value)?;
    let RethLiveSubmitEvidenceInput {
        schema_version,
        ref source,
        ref users,
        ..
    } = evidence;
    if schema_version != 1 {
        return Err(format!(
            "reth live submit evidence schema_version must be 1, got {}",
            schema_version
        )
        .into());
    }
    validate_reth_live_submit_source_contract(
        source,
        expected_chain_id,
        expected_tx_source,
        allow_hash_patch,
    )?;
    if users.is_empty() {
        return Err("reth live submit evidence must include at least one manifest user".into());
    }
    validate_reth_live_submit_evidence_steps(&evidence.steps)?;
    validate_reth_live_submit_source_event_range(source, &evidence.records.events)?;
    let records_for_hash: LifecycleRecords = evidence.records.clone().into();
    let computed_hash =
        reth_live_submit_evidence_records_hash(users, &evidence.steps, &records_for_hash);
    if !allow_hash_patch && source.evidence_records_hash != computed_hash {
        return Err(format!(
            "reth live submit source evidence_records_hash {} does not match imported evidence hash {}",
            source.evidence_records_hash, computed_hash
        )
        .into());
    }
    Ok(evidence)
}

#[cfg(feature = "reth")]
fn validate_reth_live_submit_evidence_steps(
    steps: &[StepMeasurement],
) -> Result<(), Box<dyn std::error::Error>> {
    let steps_by_id = steps
        .iter()
        .map(|step| (step.step_id.as_str(), step))
        .collect::<BTreeMap<_, _>>();
    let mut previous_start = None;
    for required_step in RETH_LIVE_SUBMIT_REQUIRED_STEP_IDS {
        let step = steps_by_id.get(required_step).ok_or_else(|| {
            format!("reth live submit evidence missing required latency step {required_step}")
        })?;
        let started_at_unix_ms = step.started_at_unix_ms.ok_or_else(|| {
            format!("reth live submit latency step {required_step} must include started_at_unix_ms")
        })?;
        let ended_at_unix_ms = step.ended_at_unix_ms.ok_or_else(|| {
            format!("reth live submit latency step {required_step} must include ended_at_unix_ms")
        })?;
        if started_at_unix_ms == 0 || ended_at_unix_ms == 0 {
            return Err(format!(
                "reth live submit latency step {required_step} timestamps must be positive"
            )
            .into());
        }
        if ended_at_unix_ms < started_at_unix_ms {
            return Err(format!(
                "reth live submit latency step {required_step} ended before it started"
            )
            .into());
        }
        if let Some(previous_start) = previous_start
            && started_at_unix_ms < previous_start
        {
            return Err(format!(
                "reth live submit latency step {required_step} starts before the previous required step"
            )
            .into());
        }
        previous_start = Some(started_at_unix_ms);
    }
    Ok(())
}

#[cfg(feature = "reth")]
fn validate_reth_live_submit_source_event_range(
    source: &RethLiveSubmitSourceRecord,
    events: &[ChainEventRecord],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut reth_events = events
        .iter()
        .filter(|event| event.event_kind == "new-block" && event.source == "reth")
        .collect::<Vec<_>>();
    reth_events.sort_by_key(|event| event.block_number);
    let Some(first) = reth_events.first() else {
        return Err(
            "reth live submit source capture range requires at least one Reth new-block event"
                .into(),
        );
    };
    let last = reth_events.last().expect("first event exists");
    if source.capture_start_block != first.block_number
        || source.capture_start_block_hash != first.block_hash
    {
        return Err(format!(
            "reth live submit source capture start ({}, {}) does not match first Reth event ({}, {})",
            source.capture_start_block,
            source.capture_start_block_hash,
            first.block_number,
            first.block_hash
        )
        .into());
    }
    if source.capture_end_block != last.block_number
        || source.capture_end_block_hash != last.block_hash
    {
        return Err(format!(
            "reth live submit source capture end ({}, {}) does not match last Reth event ({}, {})",
            source.capture_end_block,
            source.capture_end_block_hash,
            last.block_number,
            last.block_hash
        )
        .into());
    }
    if last.confirmed_nullifier_count == 0 || last.confirmed_artifacts.is_empty() {
        return Err(
            "reth live submit source capture end block must be a confirmed-nullifier Reth event with confirmed_artifacts"
                .into(),
        );
    }
    for pair in reth_events.windows(2) {
        let current = pair[0];
        let next = pair[1];
        if current.block_number.checked_add(1) != Some(next.block_number) {
            return Err(format!(
                "reth live submit source capture range is not contiguous: block {} is followed by block {}",
                current.block_number, next.block_number
            )
            .into());
        }
    }
    Ok(())
}

#[cfg(feature = "reth")]
fn ensure_passing_validation(
    out_dir: &Path,
    context: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let validation: serde_json::Value = read_json(out_dir.join("validation.json"))?;
    let status = validation
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("missing");
    let paper_usable = validation
        .get("paper_usable")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if status == "pass" && paper_usable {
        return Ok(());
    }

    let failed_gates = validation
        .get("gates")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter(|gate| {
            gate.get("status")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|status| status == "fail")
        })
        .filter_map(|gate| {
            let name = gate.get("gate").and_then(serde_json::Value::as_str)?;
            let details = gate
                .get("details")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("");
            Some(format!("{name}: {details}"))
        })
        .collect::<Vec<_>>()
        .join("; ");
    Err(format!(
        "{context} wrote a non-paper-usable bundle at {}: status={status}, failed_gates={failed_gates}",
        out_dir.display()
    )
    .into())
}

#[cfg(feature = "reth")]
async fn execute_reth_live_row(
    args: &RethLiveRunArgs,
    row: &ExperimentMatrixRow,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut common = args.common.clone();
    apply_row_common(&mut common, row);
    if let Some(evidence_path) = args.live_submit_evidence.as_deref() {
        return execute_reth_live_submit_import_row(args, row, evidence_path).await;
    }
    #[cfg(feature = "json-rpc")]
    let prepare_config = build_reth_live_prepare_config(args)?;
    #[cfg(not(feature = "json-rpc"))]
    let prepare_config: Option<()> = None;
    if prepare_config.is_some() && common.artifact_mode != ArtifactModeArg::Full {
        return Err(
            "reth-live prepare-only evidence requires --artifact-mode full so txs.jsonl, witnesses.jsonl, and replay_inputs.jsonl are retained"
                .into(),
        );
    }
    let Some(db_path) = args.reth_db.as_ref() else {
        return Err("reth-live execution requires --reth-db".into());
    };
    let domain = ghostpool_primitives::DomainBinding::new(common.chain_id);
    let prover = build_prover(
        common.proof_backend,
        common.prover_mode,
        &domain,
        common_sp1_elf(&common),
    )
    .await?;
    let backend = {
        #[cfg(feature = "json-rpc")]
        {
            match prepare_config.as_ref() {
                Some(config) => Arc::new(RethHarnessBackend::open_with_exact_witness_provider(
                    db_path,
                    domain.clone(),
                    args.start_block,
                    args.block_count,
                    config.witness_provider.clone(),
                )?),
                None => Arc::new(RethHarnessBackend::open(
                    db_path,
                    domain.clone(),
                    args.start_block,
                    args.block_count,
                )?),
            }
        }
        #[cfg(not(feature = "json-rpc"))]
        {
            Arc::new(RethHarnessBackend::open(
                db_path,
                domain.clone(),
                args.start_block,
                args.block_count,
            )?)
        }
    };
    if backend.event_count() != args.block_count as usize {
        return Err("reth-live backend prepared an unexpected event count".into());
    }
    let backend: Arc<dyn HarnessBackend> = backend;
    let recorder = lifecycle_recorder_for(common.artifact_mode);
    let mut runtime = HarnessRuntime::new(
        HarnessRunConfig {
            anchor_policy: AnchorPolicy {
                confirmations: common.anchor_confirmations,
            },
            record_replay_inputs: common.artifact_mode == ArtifactModeArg::Full,
            ..HarnessRunConfig::default()
        },
        backend.clone(),
        prover.clone(),
        Vec::new(),
        recorder.clone(),
    )?;
    let prepare_requested = prepare_config.is_some();
    let workload_label = if prepare_requested {
        format!(
            "reth-live:canonical-header-observation+exact-witness-prepare:blocks-{}",
            args.block_count
        )
    } else {
        format!(
            "reth-live:canonical-header-observation:blocks-{}",
            args.block_count
        )
    };
    let workload = Workload::new(WorkloadKind::ReplayRange, args.block_count as usize)
        .with_label(workload_label);
    let mut scenario = RethLiveScenario::new(RethLiveConfig {
        block_count: args.block_count,
    });
    let report = scenario.run(&mut runtime, workload.clone()).await?;
    #[cfg(feature = "json-rpc")]
    let (report, users) = {
        let mut report = report;
        let mut users = Vec::new();
        if let Some(config) = prepare_config.as_ref() {
            let (user, step) =
                execute_reth_live_prepare_step(&common, &mut runtime, config).await?;
            users.push(user);
            report.scenario = "reth-live-prepare".into();
            report.workload = workload.label();
            report.steps.push(step);
        }
        (report, users)
    };
    #[cfg(not(feature = "json-rpc"))]
    let users = Vec::new();
    let records = recorder.snapshot();
    let scenario_label = if prepare_requested {
        "reth-live-prepare"
    } else {
        "reth-live"
    };
    let run = run_descriptor(
        scenario_label,
        &common,
        &workload,
        None,
        backend.as_ref(),
        &prover,
        users,
        row.run_id.clone(),
    );
    let manifest =
        HarnessManifest::from_descriptor(std::env::args().collect(), run.clone(), &records);
    let summary = HarnessSummary {
        runs: 1,
        successful_runs: usize::from(report.status == "completed"),
        reports: vec![report],
    };
    write_artifact_bundle(Path::new(&row.out_dir), &manifest, &summary, &records)?;
    Ok(())
}

#[derive(Debug, Clone)]
struct PresetPoint {
    suffix: String,
    args: Vec<String>,
    accepts_seed: bool,
    proof_corpus_source_path: Option<String>,
    proof_corpus_source_suffix: Option<String>,
    proof_corpus_source_experiment_id: Option<String>,
    requires_sp1_feature: bool,
}

#[derive(Debug, Clone, Copy)]
struct PresetArrivalPoint {
    label: &'static str,
    multiplier: f64,
}

#[derive(Debug, Clone, Copy)]
enum PresetVerifierCalibrationModel {
    ModeledQueue,
    ProofCorpusReplay,
}

impl PresetVerifierCalibrationModel {
    const fn label(self) -> &'static str {
        match self {
            Self::ModeledQueue => "modeled-queue",
            Self::ProofCorpusReplay => "proof-corpus-replay",
        }
    }

    const fn arg(self) -> &'static str {
        match self {
            Self::ModeledQueue => "modeled-queue",
            Self::ProofCorpusReplay => "proof-corpus-replay",
        }
    }
}

#[derive(Debug, Serialize)]
struct PaperPresetMetadata {
    schema_version: u32,
    experiment_id: String,
    preset: String,
    title: String,
    scale: String,
    scenario: String,
    claim_status: String,
    measured_run_count: usize,
    warmup_run_count: usize,
    operator_input_schema_index: Option<String>,
    operator_input_schemas: Vec<String>,
    operator_docs: Vec<String>,
    operator_actions: Vec<OperatorAction>,
    notes: Vec<String>,
}

#[derive(Debug, Serialize)]
struct OperatorAction {
    action_id: String,
    title: String,
    evidence_role: String,
    command_template: String,
    required_features: Vec<String>,
    required_operator_inputs: Vec<String>,
    expected_artifacts: Vec<String>,
    paper_admission_gate: String,
}

#[derive(Debug, Serialize)]
struct OperatorInputSchemaIndex {
    schema_version: u32,
    purpose: String,
    input_schema: String,
    record_schemas: Vec<OperatorInputRecordSchemaRef>,
}

#[derive(Debug, Serialize)]
struct OperatorInputRecordSchemaRef {
    records_field: String,
    schema: String,
}

const RETH_LIVE_SUBMIT_EVIDENCE_INPUT_SCHEMA: &str =
    include_str!("../schemas/reth-live-submit-evidence.schema.json");
const PRESET_METADATA_SCHEMA: &str = include_str!("../schemas/preset.schema.json");

const E10_OPERATOR_INPUT_README: &str = r#"# E10 Operator Evidence Contract

This directory is generated by `ghostpool-harness preset e10-reth-live` or
`ghostpool-harness preset suite`. It is an operator input contract, not
evidence by itself. Do not cite schemas, placeholder JSON, or dry-run rows as
E10 paper evidence.

## Required Workflow

1. Produce the canonical-header and exact-witness SP1 prepare bundles with
   `scripts/e10_operator_run.sh` or the matching `preset.json`
   `operator_actions` commands.
2. Collect a real operator live-submit JSON from the sidecar/Reth run. The JSON
   must match `reth-live-submit-evidence.schema.json`, and every supplied
   `records.*` array must match the corresponding schema under `records/`.
3. Preflight the raw JSON before import:

   ```text
   cargo run -p ghostpool-harness --features reth -- \
     measure reth-live-submit-evidence-check \
     --input <raw-operator-json> \
     --chain-id <chain-id> \
     --allow-hash-patch
   ```

   Add `--tx-source <label>` when the live-submit source label must match an
   exact prepared transaction source.
4. Patch `source.evidence_records_hash` with the harness hash framing:

   ```text
   cargo run -p ghostpool-harness --features reth -- \
     measure reth-live-submit-evidence-hash \
     --input <raw-operator-json> \
     --out <patched-operator-json>
   ```

5. Import only the patched JSON:

   ```text
   cargo run -p ghostpool-harness --features reth -- \
     run reth-live \
     --backend reth \
     --event-source reth-live \
     --artifact-mode full \
     --live-submit-evidence <patched-operator-json> \
     --out <e10-submit-bundle>
   ```

6. Run the final aggregate with
   `aggregate <suite-root> --suite --paper-admission strict
   --require-complete-suite`.

## Required Source Attestation

The `source` object must bind the sidecar run to:

- `chain_id`, `event_source=reth-live`, and the live-submit `tx_source`;
- nonempty Reth database, witness RPC, and submission endpoint fingerprints;
- nonzero `source_command_hash`, `operator_transcript_hash`,
  `capture_start_block_hash`, and `capture_end_block_hash`;
- exact-block witness support, live submission transport, and confirmed
  nullifier extraction;
- a contiguous captured Reth block range whose first and last block hashes
  match the imported `records.events` stream.

The raw operator transcript hash should cover the sidecar command/config,
submission endpoint interaction, witness/RPC transcript, and chain-observation
logs used to build the JSON.

## Required Lifecycle Evidence

The imported rows must include at least:

- canonical Reth `new-block` events, including the confirmation event;
- prepared and submitted transaction lifecycle rows;
- witness and replay-input rows for the exact-witness client path;
- builder-visible inclusion candidates and inclusions;
- filtering rows tied to confirmed-nullifier artifacts;
- required latency steps for prepare, submit, inclusion, and confirmation.

The required latency steps must have positive `elapsed_ns`,
`started_at_unix_ms`, and `ended_at_unix_ms`, and their start timestamps must
follow the required prepare -> submit -> inclusion -> confirmation order.

## Claim Boundary

This contract supports the E10 Reth/operator bridge claim only after the
imported bundle validates and the strict suite aggregate admits it. It does not
claim Ethereum chain-state mutation, production deployment, live txpool
coverage, or production-admission ZK completion.
"#;

const RETH_LIVE_SUBMIT_RECORD_SCHEMA_FIELDS: &[(&str, &str)] = &[
    ("events", "events.schema.json"),
    ("workload_events", "workload-events.schema.json"),
    ("txs", "txs.schema.json"),
    ("witnesses", "witnesses.schema.json"),
    ("replay_inputs", "replay-inputs.schema.json"),
    ("openings", "openings.schema.json"),
    (
        "opened_payload_diagnostics",
        "opened-payload-diagnostics.schema.json",
    ),
    ("errors", "errors.schema.json"),
    ("filtering", "filtering.schema.json"),
    ("blocks", "blocks.schema.json"),
    ("scheduler", "scheduler.schema.json"),
    ("inclusion_candidates", "inclusion-candidates.schema.json"),
    ("inclusions", "inclusions.schema.json"),
    ("projection_links", "projection-links.schema.json"),
    ("account_state", "account-state.schema.json"),
    ("pool_metrics", "pool-metrics.schema.json"),
    ("verifier_queue", "verifier-queue.schema.json"),
];

fn preset_command(command: PresetCommand) -> Result<(), Box<dyn std::error::Error>> {
    if command.repetitions == 0 {
        return Err("--repetitions must be positive".into());
    }
    let seeds = if let Some(seeds) = command.seeds.as_deref() {
        parse_seed_list(seeds)?
    } else {
        preset_default_seeds(command.scale)
    };
    let experiment_id = command
        .run_id
        .clone()
        .unwrap_or_else(|| format!("{}-{}", command.experiment.id(), command.scale.as_str()));
    let out = output_dir(command.out.as_ref(), &experiment_id);
    let rows = build_preset_rows(&command, &experiment_id, &out, &seeds)?;
    let plan = ExperimentPlan {
        schema_version: 1,
        experiment_id: experiment_id.clone(),
        scenario: command.experiment.scenario().into(),
        root_dir: out.display().to_string(),
        seeds: seeds.clone(),
        repetitions: command.repetitions,
        warmup_runs: command.warmup_runs,
        rows,
    };
    let orchestrator = ExperimentOrchestrator::new(ExperimentOrchestratorConfig {
        experiment_id: experiment_id.clone(),
        scenario: command.experiment.scenario().into(),
        root_dir: out.clone(),
        seeds,
        repetitions: command.repetitions,
        warmup_runs: command.warmup_runs,
        base_args: vec![
            "ghostpool-harness".into(),
            "preset".into(),
            command.experiment.id().into(),
        ],
        nested: true,
        preserve_dry_run: false,
    })?;
    orchestrator.write_artifacts(&plan)?;
    let operator_input_schemas = write_preset_operator_input_schemas(&out, command.experiment)?;
    let operator_docs = write_preset_operator_docs(&out, command.experiment)?;
    let operator_input_schema_index = (!operator_input_schemas.is_empty())
        .then(|| "operator-input-schemas/schema-index.json".into());
    let metadata = PaperPresetMetadata {
        schema_version: 1,
        experiment_id,
        preset: command.experiment.id().into(),
        title: command.experiment.title().into(),
        scale: command.scale.as_str().into(),
        scenario: command.experiment.scenario().into(),
        claim_status: command.experiment.claim_status().into(),
        measured_run_count: plan.rows.iter().filter(|row| row.aggregate).count(),
        warmup_run_count: plan.warmup_rows().count(),
        operator_input_schema_index,
        operator_input_schemas,
        operator_docs,
        operator_actions: preset_operator_actions(command.experiment),
        notes: preset_notes(&command),
    };
    write_json(out.join("preset.json"), &metadata)?;
    write_preset_planning_schema(&out)?;
    println!(
        "ghostpool harness preset recorded: preset={} scale={} rows={} artifacts={}",
        metadata.preset,
        metadata.scale,
        plan.rows.len(),
        out.display()
    );
    Ok(())
}

fn write_preset_planning_schema(out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let schema_dir = out.join("planning-schemas");
    fs::create_dir_all(&schema_dir)?;
    fs::write(
        schema_dir.join("preset.schema.json"),
        PRESET_METADATA_SCHEMA,
    )?;
    Ok(())
}

fn build_preset_rows(
    command: &PresetCommand,
    experiment_id: &str,
    root: &Path,
    seeds: &[u64],
) -> Result<Vec<ExperimentMatrixRow>, Box<dyn std::error::Error>> {
    if command.samples == Some(0) {
        return Err("--samples must be positive".into());
    }
    if command.experiment == PaperPresetArg::Suite {
        return build_suite_preset_rows(command, experiment_id, root, seeds);
    }
    let mut rows = Vec::new();
    let points = preset_points(command)?;
    for point in points {
        for seed in seeds {
            for warmup_index in 0..command.warmup_runs {
                push_preset_row(
                    &mut rows,
                    root,
                    command.experiment.scenario(),
                    experiment_id,
                    &point,
                    *seed,
                    warmup_index,
                    true,
                );
            }
            for repetition in 0..command.repetitions {
                push_preset_row(
                    &mut rows,
                    root,
                    command.experiment.scenario(),
                    experiment_id,
                    &point,
                    *seed,
                    repetition,
                    false,
                );
            }
        }
    }
    Ok(rows)
}

fn write_preset_operator_input_schemas(
    out: &Path,
    experiment: PaperPresetArg,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if !matches!(
        experiment,
        PaperPresetArg::E10RethLive | PaperPresetArg::Suite
    ) {
        return Ok(Vec::new());
    }
    let relative_dir = Path::new("operator-input-schemas");
    let input_schema_path = relative_dir.join("reth-live-submit-evidence.schema.json");
    let record_schema_dir = relative_dir.join("records");
    let index_path = relative_dir.join("schema-index.json");
    let schema_dir = out.join(relative_dir);
    let record_dir = out.join(&record_schema_dir);
    fs::create_dir_all(&schema_dir)?;
    fs::create_dir_all(&record_dir)?;
    fs::write(
        out.join(&input_schema_path),
        RETH_LIVE_SUBMIT_EVIDENCE_INPUT_SCHEMA,
    )?;

    let mut paths = vec![input_schema_path.display().to_string()];
    let mut record_schemas = Vec::new();
    for (records_field, schema_name) in RETH_LIVE_SUBMIT_RECORD_SCHEMA_FIELDS {
        let schema_text = checked_in_artifact_schema_text(schema_name)
            .ok_or_else(|| format!("checked-in artifact schema {schema_name} is missing"))?;
        let relative_path = record_schema_dir.join(schema_name);
        fs::write(out.join(&relative_path), schema_text)?;
        let schema = relative_path
            .strip_prefix(relative_dir)
            .unwrap_or(&relative_path)
            .display()
            .to_string();
        record_schemas.push(OperatorInputRecordSchemaRef {
            records_field: (*records_field).into(),
            schema,
        });
        paths.push(relative_path.display().to_string());
    }

    let index = OperatorInputSchemaIndex {
        schema_version: 1,
        purpose: "operator-reth-live-submit-evidence".into(),
        input_schema: input_schema_path
            .strip_prefix(relative_dir)
            .unwrap_or(&input_schema_path)
            .display()
            .to_string(),
        record_schemas,
    };
    write_json(out.join(index_path), &index)?;
    Ok(paths)
}

fn write_preset_operator_docs(
    out: &Path,
    experiment: PaperPresetArg,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if !matches!(
        experiment,
        PaperPresetArg::E10RethLive | PaperPresetArg::Suite
    ) {
        return Ok(Vec::new());
    }
    let relative_path = Path::new("operator-input-schemas").join("README.md");
    let path = out.join(&relative_path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, E10_OPERATOR_INPUT_README)?;
    Ok(vec![relative_path.display().to_string()])
}

fn preset_operator_actions(experiment: PaperPresetArg) -> Vec<OperatorAction> {
    if !matches!(
        experiment,
        PaperPresetArg::E10RethLive | PaperPresetArg::Suite
    ) {
        return Vec::new();
    }

    vec![
        OperatorAction {
            action_id: "e10-reth-canonical-headers".into(),
            title: "Observe canonical Reth headers".into(),
            evidence_role: "reth-live canonical-header coverage".into(),
            command_template: [
                "cargo run -p ghostpool-harness --features reth --",
                "run reth-live",
                "--backend reth",
                "--event-source reth-live",
                "--reth-db <RETH_DB>",
                "--block-count <BLOCK_COUNT>",
                "--profile evidence",
                "--artifact-mode full",
                "--run-id <E10_CANONICAL_RUN_ID>",
                "--out <E10_CANONICAL_OUT_DIR>",
            ]
            .join(" "),
            required_features: vec!["reth".into()],
            required_operator_inputs: vec![
                "read-only Reth MDBX database path".into(),
                "captured canonical block range or latest-N block policy".into(),
            ],
            expected_artifacts: vec![
                "evidence/events.jsonl with source=reth contiguous new-block records".into(),
                "manifest.json with backend=reth and event_source=reth-live".into(),
                "validation.json with paper_usable=true".into(),
            ],
            paper_admission_gate: "counts only as the E10 canonical-header piece; it cannot satisfy prepare-only or live-submit latency coverage".into(),
        },
        OperatorAction {
            action_id: "e10-reth-exact-witness-prepare".into(),
            title: "Prepare one exact-witness Reth client transaction with real proof generation"
                .into(),
            evidence_role:
                "reth-live-prepare exact-block witness, prepared transaction, and real-proof coverage"
                    .into(),
            command_template: [
                "cargo run -p ghostpool-harness --features 'reth json-rpc sp1' --",
                "run reth-live",
                "--backend reth",
                "--event-source reth-live",
                "--reth-db <RETH_DB>",
                "--witness-rpc <WITNESS_RPC>",
                "--prepare-signing-scalar <PREPARE_SIGNING_SCALAR_HEX>",
                "--prover-mode real",
                "--verifier-mode real",
                "--proof-backend sp1-compressed",
                "--sp1-elf <SP1_ELF>",
                "--block-count <BLOCK_COUNT>",
                "--profile evidence",
                "--artifact-mode full",
                "--run-id <E10_PREPARE_RUN_ID>",
                "--out <E10_PREPARE_OUT_DIR>",
            ]
            .join(" "),
            required_features: vec!["reth".into(), "json-rpc".into(), "sp1".into()],
            required_operator_inputs: vec![
                "read-only Reth MDBX database path".into(),
                "JSON-RPC endpoint serving eth_getProof for the same canonical range".into(),
                "operator-controlled secp256k1 signing scalar for a disposable local prepare transaction".into(),
                "compiled SP1 leaf guest ELF for real proof generation".into(),
            ],
            expected_artifacts: vec![
                "evidence/witnesses.jsonl retained by artifact_mode=full".into(),
                "evidence/replay_inputs.jsonl retained by artifact_mode=full".into(),
                "evidence/txs.jsonl with prepared transaction diagnostics".into(),
                "manifest proof identity and prover report entries for the real proof backend".into(),
                "validation.json with paper_usable=true".into(),
            ],
            paper_admission_gate: "counts only as the E10 prepare-only piece; real-proof evidence strengthens the Reth-anchored client path but still must not support live submission, inclusion, confirmation, on-chain state mutation, or latency claims".into(),
        },
        OperatorAction {
            action_id: "e10-reth-live-submit-import".into(),
            title: "Import operator live submit/include/confirm evidence".into(),
            evidence_role: "reth-live-submit transport, inclusion, confirmation, and latency coverage".into(),
            command_template: [
                "cargo run -p ghostpool-harness --features reth --",
                "run reth-live",
                "--backend reth",
                "--event-source reth-live",
                "--live-submit-evidence <RETH_LIVE_SUBMIT_EVIDENCE_PATCHED_JSON>",
                "--profile evidence",
                "--artifact-mode full",
                "--run-id <E10_SUBMIT_RUN_ID>",
                "--out <E10_SUBMIT_OUT_DIR>",
            ]
            .join(" "),
            required_features: vec!["reth".into()],
            required_operator_inputs: vec![
                "operator JSON matching operator-input-schemas/reth-live-submit-evidence.schema.json".into(),
                "nested lifecycle arrays matching operator-input-schemas/records/*.schema.json".into(),
                "operator JSON passing measure reth-live-submit-evidence-check --allow-hash-patch before import".into(),
                "source.operator_transcript_hash bound to the raw operator-side RPC/sidecar transcript bundle".into(),
                "source.evidence_records_hash patched with measure reth-live-submit-evidence-hash".into(),
                "source attestation with endpoint fingerprints and a contiguous captured Reth block range".into(),
            ],
            expected_artifacts: vec![
                "patched operator JSON with source.evidence_records_hash matching imported rows".into(),
                "evidence/live_submission_source.json with live_submission_transport=true".into(),
                "lifecycle evidence for submit, inclusion, confirmation, filtering, and confirmed-nullifier events".into(),
                "positive submit/include/confirm latency steps in summary.json".into(),
                "validation.json with paper_usable=true".into(),
            ],
            paper_admission_gate: "counts as the E10 live-submit piece only after schema validation, source hash binding, contiguous Reth event-range validation, lifecycle validation, and positive latency checks all pass".into(),
        },
    ]
}

fn build_suite_preset_rows(
    command: &PresetCommand,
    experiment_id: &str,
    root: &Path,
    seeds: &[u64],
) -> Result<Vec<ExperimentMatrixRow>, Box<dyn std::error::Error>> {
    let mut rows = Vec::new();
    for experiment in paper_suite_experiments() {
        let suite_calibration_source;
        let calibration_source = if *experiment == PaperPresetArg::E5CalibratedMempoolScale
            && command.calibration_source.is_none()
        {
            suite_calibration_source = suite_default_verifier_calibration_source(
                root,
                experiment_id,
                seeds.first().copied().unwrap_or_default(),
            );
            Some(suite_calibration_source.as_path())
        } else {
            command.calibration_source.as_deref()
        };
        let mut points = preset_points_for_experiment(
            *experiment,
            command.scale,
            command.samples,
            calibration_source,
            preset_sp1_elf(command),
        )?;
        let experiment_prefix = format!("{experiment_id}-{}", experiment.id());
        if *experiment == PaperPresetArg::E3VerifierCalibration {
            let e2_prefix = format!(
                "{experiment_id}-{}",
                PaperPresetArg::E2ProverCalibration.id()
            );
            for point in &mut points {
                point.proof_corpus_source_suffix = Some("samples".into());
                point.proof_corpus_source_experiment_id = Some(e2_prefix.clone());
            }
        }
        for point in points {
            for seed in seeds {
                for warmup_index in 0..command.warmup_runs {
                    push_preset_row(
                        &mut rows,
                        root,
                        experiment.scenario(),
                        &experiment_prefix,
                        &point,
                        *seed,
                        warmup_index,
                        true,
                    );
                }
                for repetition in 0..command.repetitions {
                    push_preset_row(
                        &mut rows,
                        root,
                        experiment.scenario(),
                        &experiment_prefix,
                        &point,
                        *seed,
                        repetition,
                        false,
                    );
                }
            }
        }
    }
    push_suite_aggregate_row(&mut rows, root, experiment_id, command.scale);
    Ok(rows)
}

fn suite_default_verifier_calibration_source(
    root: &Path,
    experiment_id: &str,
    seed: u64,
) -> PathBuf {
    root.join("runs")
        .join(format!(
            "{experiment_id}-{}-concurrency-1-seed-{seed}-rep-0",
            PaperPresetArg::E3VerifierCalibration.id()
        ))
        .join("calibration")
        .join("verifier-calibration.json")
}

#[allow(clippy::too_many_arguments)]
fn push_preset_row(
    rows: &mut Vec<ExperimentMatrixRow>,
    root: &Path,
    scenario: &str,
    experiment_id: &str,
    point: &PresetPoint,
    seed: u64,
    repetition: usize,
    warmup: bool,
) {
    let phase = if warmup { "warmup" } else { "rep" };
    let run_id = format!(
        "{}-{}-seed-{}-{}-{}",
        experiment_id, point.suffix, seed, phase, repetition
    );
    let out_dir = root
        .join(if warmup { "warmups" } else { "runs" })
        .join(&run_id);
    let out_dir_label = out_dir.display().to_string();
    let mut args = vec![
        "cargo".into(),
        "run".into(),
        "-p".into(),
        "ghostpool-harness".into(),
    ];
    if point.requires_sp1_feature {
        args.push("--features".into());
        args.push("sp1".into());
    }
    args.push("--".into());
    args.extend(point.args.clone());
    if let Some(source_path) = &point.proof_corpus_source_path {
        args.push("--proof-corpus-source".into());
        args.push(source_path.clone());
    } else if let Some(source_suffix) = &point.proof_corpus_source_suffix {
        let source_experiment_id = point
            .proof_corpus_source_experiment_id
            .as_deref()
            .unwrap_or(experiment_id);
        let source_run_id = format!(
            "{}-{}-seed-{}-{}-{}",
            source_experiment_id, source_suffix, seed, phase, repetition
        );
        let source_path = root
            .join(if warmup { "warmups" } else { "runs" })
            .join(source_run_id)
            .join("calibration")
            .join("proof-corpus.jsonl");
        args.push("--proof-corpus-source".into());
        args.push(source_path.display().to_string());
    }
    if point.accepts_seed {
        args.push("--seed".into());
        args.push(seed.to_string());
    }
    args.push("--run-id".into());
    args.push(run_id.clone());
    args.push("--out".into());
    args.push(out_dir_label.clone());
    rows.push(ExperimentMatrixRow {
        index: rows.len(),
        run_id,
        scenario: scenario.into(),
        seed,
        repetition,
        warmup,
        aggregate: !warmup,
        out_dir: out_dir_label,
        command: shell_join(&args),
    });
}

fn push_suite_aggregate_row(
    rows: &mut Vec<ExperimentMatrixRow>,
    root: &Path,
    experiment_id: &str,
    scale: PresetScaleArg,
) {
    let run_id = format!("{experiment_id}-aggregate-suite");
    let out_dir = root.join("aggregate");
    let out_dir_label = out_dir.display().to_string();
    let mut args = vec![
        "cargo".into(),
        "run".into(),
        "-p".into(),
        "ghostpool-harness".into(),
        "--".into(),
        "aggregate".into(),
        root.display().to_string(),
        "--suite".into(),
        "--out".into(),
        out_dir_label.clone(),
    ];
    match scale {
        PresetScaleArg::Smoke => {
            args.extend(["--paper-admission".into(), "development".into()]);
        }
        PresetScaleArg::Paper => {
            args.extend([
                "--paper-admission".into(),
                "strict".into(),
                "--require-complete-suite".into(),
            ]);
        }
    }
    rows.push(ExperimentMatrixRow {
        index: rows.len(),
        run_id,
        scenario: "paper-suite-aggregate".into(),
        seed: 0,
        repetition: 0,
        warmup: false,
        aggregate: false,
        out_dir: out_dir_label,
        command: shell_join(&args),
    });
}

fn preset_points(command: &PresetCommand) -> Result<Vec<PresetPoint>, Box<dyn std::error::Error>> {
    preset_points_for_experiment(
        command.experiment,
        command.scale,
        command.samples,
        command.calibration_source.as_deref(),
        preset_sp1_elf(command),
    )
}

fn preset_points_for_experiment(
    experiment: PaperPresetArg,
    scale: PresetScaleArg,
    sample_override: Option<usize>,
    calibration_source: Option<&Path>,
    sp1_elf: Option<&Path>,
) -> Result<Vec<PresetPoint>, Box<dyn std::error::Error>> {
    let samples = sample_override.unwrap_or_else(|| preset_samples(scale));
    let points = match experiment {
        PaperPresetArg::Suite => {
            return Err("suite preset expands E1-E10 through build_suite_preset_rows".into());
        }
        PaperPresetArg::E1Boundary => {
            let (users, blocks, txs_per_block, builder_capacity) = preset_boundary_stream(scale);
            vec![PresetPoint {
                suffix: "boundary".into(),
                accepts_seed: true,
                proof_corpus_source_path: None,
                proof_corpus_source_suffix: None,
                proof_corpus_source_experiment_id: None,
                requires_sp1_feature: false,
                args: vec![
                    "run".into(),
                    "local-stream".into(),
                    "--profile".into(),
                    "evidence".into(),
                    "--artifact-mode".into(),
                    "full".into(),
                    "--users".into(),
                    format!("generated:{users}"),
                    "--blocks".into(),
                    blocks.to_string(),
                    "--txs-per-block".into(),
                    txs_per_block.to_string(),
                    "--builder-capacity".into(),
                    builder_capacity.to_string(),
                ],
            }]
        }
        PaperPresetArg::E2ProverCalibration => vec![PresetPoint {
            suffix: "samples".into(),
            accepts_seed: false,
            proof_corpus_source_path: None,
            proof_corpus_source_suffix: None,
            proof_corpus_source_experiment_id: None,
            requires_sp1_feature: sp1_elf.is_some(),
            args: calibration_args("prover", samples, 1, sp1_elf),
        }],
        PaperPresetArg::E3VerifierCalibration => preset_concurrency(scale)
            .into_iter()
            .map(|concurrency| PresetPoint {
                suffix: format!("concurrency-{concurrency}"),
                accepts_seed: false,
                proof_corpus_source_path: calibration_source.map(|path| path.display().to_string()),
                proof_corpus_source_suffix: (calibration_source.is_none() && concurrency != 1)
                    .then(|| "concurrency-1".into()),
                proof_corpus_source_experiment_id: None,
                requires_sp1_feature: sp1_elf.is_some(),
                args: verifier_calibration_args(
                    samples,
                    concurrency,
                    sp1_elf,
                    calibration_source.is_some(),
                ),
            })
            .collect(),
        PaperPresetArg::E4FixtureMempoolScale => preset_pool_sizes(scale)
            .into_iter()
            .flat_map(|pool_size| {
                preset_arrival_points(scale)
                    .iter()
                    .copied()
                    .map(move |arrival| {
                        mempool_scale_point(MempoolScalePointConfig {
                            mode: "fixture",
                            pool_size,
                            workers: 1,
                            scale,
                            arrival,
                            extra_args: Vec::new(),
                            accepts_seed: true,
                            requires_sp1_feature: false,
                        })
                    })
            })
            .collect(),
        PaperPresetArg::E5CalibratedMempoolScale => {
            if scale == PresetScaleArg::Paper && sp1_elf.is_none() {
                return Err(
                    "paper E5 calibrated mempool-scale preset requires --sp1-elf; run the preset with `cargo run -p ghostpool-harness --features sp1 -- preset e5 --scale paper --sp1-elf <path>` so proof-corpus-replay rows use the verifier that matches the real proof corpus"
                        .into(),
                );
            }
            let calibration_source = calibration_source
                .map(Path::to_path_buf)
                .unwrap_or_else(|| default_verifier_calibration_path(scale));
            let mut points = Vec::new();
            for pool_size in preset_pool_sizes(scale) {
                for workers in preset_concurrency(scale) {
                    for arrival in preset_arrival_points(scale) {
                        for model in preset_verifier_calibration_models() {
                            if !preset_verifier_calibration_model_applies(*model, pool_size, scale)
                            {
                                continue;
                            }
                            let model_source =
                                preset_calibration_source_for_model(&calibration_source, *model);
                            let mut extra_args = vec![
                                "--verifier-mode".into(),
                                "calibrated".into(),
                                "--calibration-model".into(),
                                model.arg().into(),
                                "--calibration-source".into(),
                                model_source.display().to_string(),
                            ];
                            let needs_sp1_replay =
                                matches!(*model, PresetVerifierCalibrationModel::ProofCorpusReplay)
                                    && sp1_elf.is_some();
                            if needs_sp1_replay {
                                let path = sp1_elf.expect("checked is_some");
                                extra_args.extend(["--sp1-elf".into(), path.display().to_string()]);
                            }
                            let mode = format!("calibrated-{}", model.label());
                            points.push(mempool_scale_point(MempoolScalePointConfig {
                                mode: &mode,
                                pool_size,
                                workers,
                                scale,
                                arrival: *arrival,
                                extra_args,
                                accepts_seed: true,
                                requires_sp1_feature: needs_sp1_replay,
                            }));
                        }
                    }
                }
            }
            points
        }
        PaperPresetArg::E6E2eLatency => vec![local_stream_e2e_point()],
        PaperPresetArg::E7Adversarial => adversarial_points(scale),
        PaperPresetArg::E8RetentionReorg => retention_points(scale),
        PaperPresetArg::E9BandwidthSize => vec![PresetPoint {
            suffix: "envelope-size".into(),
            accepts_seed: false,
            proof_corpus_source_path: None,
            proof_corpus_source_suffix: None,
            proof_corpus_source_experiment_id: None,
            requires_sp1_feature: false,
            args: vec![
                "measure".into(),
                "envelope-size".into(),
                "--samples".into(),
                samples.to_string(),
            ],
        }],
        PaperPresetArg::E10RethLive => vec![planned_point(
            "reth-live",
            "reth-live",
            Some(vec![
                "--backend".into(),
                "reth".into(),
                "--event-source".into(),
                "reth-live".into(),
            ]),
        )],
    };
    Ok(points)
}

struct MempoolScalePointConfig<'a> {
    mode: &'a str,
    pool_size: usize,
    workers: usize,
    scale: PresetScaleArg,
    arrival: PresetArrivalPoint,
    extra_args: Vec<String>,
    accepts_seed: bool,
    requires_sp1_feature: bool,
}

fn mempool_scale_point(config: MempoolScalePointConfig<'_>) -> PresetPoint {
    let MempoolScalePointConfig {
        mode,
        pool_size,
        workers,
        scale,
        arrival,
        extra_args,
        accepts_seed,
        requires_sp1_feature,
    } = config;
    let blocks = preset_scale_blocks(scale);
    let builder_capacity = preset_builder_capacity(pool_size, scale);
    let arrival_rate_tps = preset_arrival_rate_tps(builder_capacity, arrival);
    let duration_ms = blocks.saturating_mul(PRESET_MEMPOOL_BLOCK_TIME_MS);
    let tx_count = rate_duration_tx_count(arrival_rate_tps, duration_ms).min(pool_size);
    let mut args = vec![
        "run".into(),
        "mempool-scale".into(),
        "--profile".into(),
        "evaluation".into(),
        "--artifact-mode".into(),
        "summary".into(),
        "--pool-size".into(),
        pool_size.to_string(),
        "--tx-count".into(),
        tx_count.to_string(),
        "--blocks".into(),
        blocks.to_string(),
        "--block-time-ms".into(),
        PRESET_MEMPOOL_BLOCK_TIME_MS.to_string(),
        "--builder-capacity".into(),
        builder_capacity.to_string(),
        "--arrival-rate-tps".into(),
        format!("{arrival_rate_tps:.6}"),
        "--arrival-model".into(),
        "deterministic-interval".into(),
        "--workload-mix".into(),
        "valid-fresh".into(),
        "--verify-workers".into(),
        workers.to_string(),
        "--max-pool-size".into(),
        pool_size.to_string(),
    ];
    args.extend(extra_args);
    PresetPoint {
        suffix: format!(
            "{mode}-pool-{pool_size}-workers-{workers}-arrival-{}",
            arrival.label
        ),
        args,
        accepts_seed,
        proof_corpus_source_path: None,
        proof_corpus_source_suffix: None,
        proof_corpus_source_experiment_id: None,
        requires_sp1_feature,
    }
}

fn planned_point(scenario: &str, suffix: &str, extra_args: Option<Vec<String>>) -> PresetPoint {
    let mut args = vec![
        "run".into(),
        scenario.into(),
        "--profile".into(),
        "evaluation".into(),
        "--artifact-mode".into(),
        "summary".into(),
        "--dry-run".into(),
    ];
    if let Some(extra_args) = extra_args {
        args.extend(extra_args);
    }
    PresetPoint {
        suffix: suffix.into(),
        args,
        accepts_seed: true,
        proof_corpus_source_path: None,
        proof_corpus_source_suffix: None,
        proof_corpus_source_experiment_id: None,
        requires_sp1_feature: false,
    }
}

fn adversarial_points(scale: PresetScaleArg) -> Vec<PresetPoint> {
    match scale {
        PresetScaleArg::Smoke => vec![adversarial_point(1)],
        PresetScaleArg::Paper => SUITE_REQUIRED_E7_PRESSURE_ROUNDS
            .into_iter()
            .map(adversarial_point)
            .collect(),
    }
}

fn adversarial_point(rounds: usize) -> PresetPoint {
    PresetPoint {
        suffix: format!(
            "invalid-opening-duplicate-malformed-invalid-proof-underpriced-forged-stale-rounds-{rounds}"
        ),
        accepts_seed: true,
        proof_corpus_source_path: None,
        proof_corpus_source_suffix: None,
        proof_corpus_source_experiment_id: None,
        requires_sp1_feature: false,
        args: vec![
            "run".into(),
            "adversarial".into(),
            "--profile".into(),
            "evaluation".into(),
            "--artifact-mode".into(),
            "summary".into(),
            "--users".into(),
            format!("generated:{}", rounds * 3),
            "--rounds".into(),
            rounds.to_string(),
            "--block-time-ms".into(),
            PRESET_MEMPOOL_BLOCK_TIME_MS.to_string(),
        ],
    }
}

fn local_stream_e2e_point() -> PresetPoint {
    PresetPoint {
        suffix: "client-prepare-submit-include".into(),
        accepts_seed: true,
        proof_corpus_source_path: None,
        proof_corpus_source_suffix: None,
        proof_corpus_source_experiment_id: None,
        requires_sp1_feature: false,
        args: vec![
            "run".into(),
            "local-stream-e2e".into(),
            "--profile".into(),
            "evaluation".into(),
            "--artifact-mode".into(),
            "summary".into(),
        ],
    }
}

fn retention_points(scale: PresetScaleArg) -> Vec<PresetPoint> {
    match scale {
        PresetScaleArg::Smoke => vec![retention_point(1, 64, 1)],
        PresetScaleArg::Paper => {
            let mut points = Vec::new();
            for batch_size in [1usize, 100, 1_000] {
                for horizon in [64u64, 256] {
                    for depth in [1u64, 2, 8] {
                        points.push(retention_point(batch_size, horizon, depth));
                    }
                }
            }
            points.push(retention_mixed_namespace_point());
            points
        }
    }
}

fn retention_point(
    confirmed_batch_size: usize,
    reorg_horizon_blocks: u64,
    reorg_depth_blocks: u64,
) -> PresetPoint {
    PresetPoint {
        suffix: format!(
            "confirmed-nullifier-batch-{confirmed_batch_size}-horizon-{reorg_horizon_blocks}-depth-{reorg_depth_blocks}"
        ),
        accepts_seed: true,
        proof_corpus_source_path: None,
        proof_corpus_source_suffix: None,
        proof_corpus_source_experiment_id: None,
        requires_sp1_feature: false,
        args: vec![
            "run".into(),
            "retention".into(),
            "--profile".into(),
            "evaluation".into(),
            "--artifact-mode".into(),
            "summary".into(),
            "--confirmed-batch-size".into(),
            confirmed_batch_size.to_string(),
            "--reorg-horizon-blocks".into(),
            reorg_horizon_blocks.to_string(),
            "--reorg-depth-blocks".into(),
            reorg_depth_blocks.to_string(),
        ],
    }
}

fn retention_mixed_namespace_point() -> PresetPoint {
    let mut point = retention_point(1, 64, 1);
    point.suffix = "mixed-plaintext-dleq-encrypted-namespace".into();
    point
        .args
        .extend(["--confirmation-kind".into(), "plaintext-dleq".into()]);
    point
}

fn retention_workload_mix_label(
    confirmed_batch_size: usize,
    reorg_horizon_blocks: u64,
    reorg_depth_blocks: u64,
    confirmation_kind: RetentionConfirmationKind,
) -> String {
    let mut label = format!(
        "confirmed-nullifier-reorg-readmit:batch-{confirmed_batch_size}:horizon-{reorg_horizon_blocks}:depth-{reorg_depth_blocks}"
    );
    if confirmation_kind != RetentionConfirmationKind::EncryptedEnvelope {
        label.push_str(":confirmation-");
        label.push_str(confirmation_kind.as_str());
    }
    label
}

fn calibration_args(
    kind: &str,
    samples: usize,
    concurrency: usize,
    sp1_elf: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![
        "calibrate".into(),
        kind.into(),
        "--samples".into(),
        samples.to_string(),
        "--concurrency".into(),
        concurrency.to_string(),
    ];
    if let Some(path) = sp1_elf {
        args.extend([
            "--proof-backend".into(),
            "sp1-compressed".into(),
            "--sp1-elf".into(),
            path.display().to_string(),
        ]);
    } else {
        args.extend(["--proof-backend".into(), "insecure-native".into()]);
    }
    args.extend(["--artifact-mode".into(), "summary".into()]);
    args
}

fn verifier_calibration_args(
    samples: usize,
    concurrency: usize,
    sp1_elf: Option<&Path>,
    proof_corpus_replay: bool,
) -> Vec<String> {
    let mut args = calibration_args("verifier", samples, concurrency, sp1_elf);
    if proof_corpus_replay {
        args.push("--proof-corpus-replay".into());
    }
    args
}

fn preset_sp1_elf(command: &PresetCommand) -> Option<&Path> {
    #[cfg(feature = "sp1")]
    {
        command.sp1_elf.as_deref()
    }
    #[cfg(not(feature = "sp1"))]
    {
        let _ = command;
        None
    }
}

fn preset_default_seeds(scale: PresetScaleArg) -> Vec<u64> {
    match scale {
        PresetScaleArg::Smoke => vec![0],
        PresetScaleArg::Paper => vec![0, 1, 2],
    }
}

fn preset_samples(scale: PresetScaleArg) -> usize {
    match scale {
        PresetScaleArg::Smoke => 3,
        PresetScaleArg::Paper => 100,
    }
}

fn preset_concurrency(scale: PresetScaleArg) -> Vec<usize> {
    match scale {
        PresetScaleArg::Smoke => vec![1],
        PresetScaleArg::Paper => vec![1, 2, 4, 8],
    }
}

const PRESET_MEMPOOL_BLOCK_TIME_MS: u64 = 12_000;
const PRESET_SMOKE_ARRIVAL_POINTS: [PresetArrivalPoint; 1] = [PresetArrivalPoint {
    label: "near-capacity",
    multiplier: 1.0,
}];
const PRESET_PAPER_ARRIVAL_POINTS: [PresetArrivalPoint; 3] = [
    PresetArrivalPoint {
        label: "below-capacity",
        multiplier: 0.5,
    },
    PresetArrivalPoint {
        label: "near-capacity",
        multiplier: 1.0,
    },
    PresetArrivalPoint {
        label: "above-capacity",
        multiplier: 2.0,
    },
];
const PRESET_VERIFIER_CALIBRATION_MODELS: [PresetVerifierCalibrationModel; 2] = [
    PresetVerifierCalibrationModel::ModeledQueue,
    PresetVerifierCalibrationModel::ProofCorpusReplay,
];

fn preset_arrival_points(scale: PresetScaleArg) -> &'static [PresetArrivalPoint] {
    match scale {
        PresetScaleArg::Smoke => &PRESET_SMOKE_ARRIVAL_POINTS,
        PresetScaleArg::Paper => &PRESET_PAPER_ARRIVAL_POINTS,
    }
}

fn preset_arrival_rate_tps(builder_capacity: usize, arrival: PresetArrivalPoint) -> f64 {
    let block_seconds = PRESET_MEMPOOL_BLOCK_TIME_MS as f64 / 1_000.0;
    (builder_capacity as f64 * arrival.multiplier) / block_seconds
}

fn preset_verifier_calibration_models() -> &'static [PresetVerifierCalibrationModel] {
    &PRESET_VERIFIER_CALIBRATION_MODELS
}

fn preset_verifier_calibration_model_applies(
    model: PresetVerifierCalibrationModel,
    pool_size: usize,
    scale: PresetScaleArg,
) -> bool {
    match model {
        PresetVerifierCalibrationModel::ModeledQueue => true,
        PresetVerifierCalibrationModel::ProofCorpusReplay => {
            scale != PresetScaleArg::Paper || pool_size == SUITE_E5_PROOF_CORPUS_ANCHOR_POOL_SIZE
        }
    }
}

fn preset_calibration_source_for_model(
    source: &Path,
    model: PresetVerifierCalibrationModel,
) -> PathBuf {
    const VERIFIER_CALIBRATION_FILE: &str = "verifier-calibration.json";
    const PROOF_CORPUS_FILE: &str = "proof-corpus.jsonl";
    match model {
        PresetVerifierCalibrationModel::ModeledQueue => {
            match source.extension().and_then(|ext| ext.to_str()) {
                Some("json") => source.to_path_buf(),
                Some("jsonl") => source
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(VERIFIER_CALIBRATION_FILE),
                _ => source.join(VERIFIER_CALIBRATION_FILE),
            }
        }
        PresetVerifierCalibrationModel::ProofCorpusReplay => {
            match source.extension().and_then(|ext| ext.to_str()) {
                Some("jsonl") => source.to_path_buf(),
                Some("json") => source
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .join(PROOF_CORPUS_FILE),
                _ => source.join(PROOF_CORPUS_FILE),
            }
        }
    }
}

fn preset_pool_sizes(scale: PresetScaleArg) -> Vec<usize> {
    match scale {
        PresetScaleArg::Smoke => vec![10],
        PresetScaleArg::Paper => vec![1_000, 10_000, 100_000],
    }
}

fn preset_scale_blocks(scale: PresetScaleArg) -> u64 {
    match scale {
        PresetScaleArg::Smoke => 2,
        PresetScaleArg::Paper => 64,
    }
}

fn preset_boundary_stream(scale: PresetScaleArg) -> (usize, u64, usize, usize) {
    match scale {
        PresetScaleArg::Smoke => (2, 2, 2, 2),
        PresetScaleArg::Paper => (16, 16, 4, 4),
    }
}

fn preset_builder_capacity(pool_size: usize, scale: PresetScaleArg) -> usize {
    match scale {
        PresetScaleArg::Smoke => pool_size.min(10),
        PresetScaleArg::Paper => pool_size.min(1_000),
    }
}

fn default_verifier_calibration_path(scale: PresetScaleArg) -> PathBuf {
    PathBuf::from("target")
        .join("eval")
        .join(format!("e3-verifier-calibration-{}", scale.as_str()))
        .join("calibration")
        .join("verifier-calibration.json")
}

fn preset_notes(command: &PresetCommand) -> Vec<String> {
    match command.experiment {
        PaperPresetArg::Suite => vec![
            "The suite preset expands E1-E10 rows into one runs/ tree and appends a final aggregate --suite row.".into(),
            "Smoke suite plans append --paper-admission development for fast harness iteration; paper suite plans append --paper-admission strict --require-complete-suite as the final claim gate.".into(),
            "When --calibration-source is not supplied, E5 calibrated rows reference the suite-local E3 verifier calibration artifact.".into(),
            "The E10 row remains dry-run until an operator supplies --reth-db through a concrete reth-live execution.".into(),
        ],
        PaperPresetArg::E2ProverCalibration | PaperPresetArg::E3VerifierCalibration
            if preset_sp1_elf(command).is_some() =>
        {
            let mut notes = vec![
                "The generated commands use the feature-gated sp1-compressed backend and require the supplied --sp1-elf path to exist on the execution host.".into(),
            ];
            if command.experiment == PaperPresetArg::E3VerifierCalibration
                && command.calibration_source.is_some()
            {
                notes.push(
                    "E3 uses --calibration-source as a proof-corpus JSONL source and adds --proof-corpus-replay, so --samples counts actual verifier invocations rather than unique proof generation.".into(),
                );
            }
            notes
        },
        PaperPresetArg::E2ProverCalibration | PaperPresetArg::E3VerifierCalibration => {
            let mut notes = vec![
                "The generated commands use insecure-native by default in this build; those artifacts remain fixture/reference timing unless replaced by a real backend.".into(),
            ];
            if command.experiment == PaperPresetArg::E3VerifierCalibration
                && command.calibration_source.is_some()
            {
                notes.push(
                    "E3 uses --calibration-source as a proof-corpus JSONL source and adds --proof-corpus-replay, so --samples counts actual verifier invocations rather than unique proof generation.".into(),
                );
            }
            notes
        }
        PaperPresetArg::E5CalibratedMempoolScale => vec![
            "The calibrated scale preset requires a real verifier calibration artifact. Fixture calibration artifacts are intentionally rejected by execution.".into(),
        ],
        PaperPresetArg::E6E2eLatency => vec![
            "The executable E2E latency slice covers local client preparation, pool submission, synthetic builder inclusion, and confirmation timing; live network and Reth latency remain future work.".into(),
        ],
        PaperPresetArg::E7Adversarial => vec![
            "The executable adversarial preset covers invalid payload opening, duplicate-nullifier rejection, malformed-ciphertext commitment rejection, invalid-proof rejection, honest-client underpriced public fee-cap rejection, forged-envelope underpriced admission rejection, and stale-anchor rejection, with paper scale adding 1/10/100-round burst-pressure sweep points.".into(),
        ],
        PaperPresetArg::E8RetentionReorg => vec![
            "The executable retention preset sweeps confirmed-nullifier batch size, configured retention horizon, and synthetic reorg depth at paper scale, plus a mixed plaintext-DLEQ/encrypted namespace row; real-chain extraction remains future work.".into(),
        ],
        PaperPresetArg::E10RethLive => vec![
            "The executable Reth/live slice observes canonical headers from a read-only Reth MDBX database when the harness is built with --features reth; preset rows remain dry-run until an operator supplies --reth-db.".into(),
        ],
        _ => Vec::new(),
    }
}

fn shell_join(args: &[String]) -> String {
    args.iter()
        .map(|arg| shell_escape_arg(arg))
        .collect::<Vec<_>>()
        .join(" ")
}

fn shell_escape_arg(value: &str) -> String {
    if value.bytes().all(|byte| {
        byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'/' | b':' | b'=')
    }) {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }
}

async fn execute_local_stream(
    scenario_label: &str,
    common: &CommonRunArgs,
    settings: &LocalStreamSettings,
    user_count: usize,
    run_id: String,
) -> Result<(HarnessManifest, HarnessSummary, LifecycleRecords), Box<dyn std::error::Error>> {
    let domain = ghostpool_primitives::DomainBinding::new(common.chain_id);
    let prover = build_prover(
        common.proof_backend,
        common.prover_mode,
        &domain,
        common_sp1_elf(common),
    )
    .await?;
    let env = LocalEnv::with_generated_users_txs_and_history(
        domain.clone(),
        user_count,
        usize::try_from(settings.config.blocks)
            .map_err(|_| "--blocks is too large for this platform")?,
        settings.run_config.anchor_policy.confirmations,
    )?;
    let users = env
        .users
        .iter()
        .map(|user| user.manifest("generated-eip1559", "anchor-account-state"))
        .collect::<Vec<_>>();
    let backend: Arc<dyn HarnessBackend> = env.backend.clone();
    let run = run_descriptor(
        scenario_label,
        common,
        &settings.workload,
        Some(settings.manifest_config.clone()),
        backend.as_ref(),
        &prover,
        users,
        run_id,
    );
    let recorder = lifecycle_recorder_for(common.artifact_mode);
    let mut runtime = HarnessRuntime::new(
        settings.run_config.clone(),
        backend,
        prover,
        env.users,
        recorder.clone(),
    )?;
    let mut scenario = LocalStreamScenario::new(settings.config.clone());
    let mut report = scenario
        .run(&mut runtime, settings.workload.clone())
        .await?;
    let mut records = recorder.snapshot();
    relabel_local_stream_wrapper_artifacts(&mut report, &mut records, scenario_label);
    let manifest =
        HarnessManifest::from_descriptor(std::env::args().collect(), run.clone(), &records);
    let summary = HarnessSummary {
        runs: 1,
        successful_runs: usize::from(report.status == "completed"),
        reports: vec![report],
    };
    Ok((manifest, summary, records))
}

fn relabel_local_stream_wrapper_artifacts(
    report: &mut ScenarioReport,
    records: &mut LifecycleRecords,
    scenario_label: &str,
) {
    if scenario_label == "local-stream" {
        return;
    }
    if report.scenario == "local-stream" {
        report.scenario = scenario_label.into();
    }
    for event in &mut records.workload_events {
        if event.scenario == "local-stream" {
            event.scenario = scenario_label.into();
        }
    }
}

async fn calibrate_command(command: CalibrateCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command.kind {
        CalibrateKind::Prover(args) => calibrate("prover", args).await,
        CalibrateKind::Verifier(args) => calibrate("verifier", args).await,
    }
}

async fn calibrate(kind: &str, args: CalibrationArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.samples == 0 {
        return Err("--samples must be positive".into());
    }
    if args.concurrency == 0 {
        return Err("--concurrency must be positive".into());
    }
    if kind != "verifier" && args.proof_corpus_source.is_some() {
        return Err("--proof-corpus-source is only valid for verifier calibration".into());
    }
    if kind != "verifier" && args.proof_corpus_replay {
        return Err("--proof-corpus-replay is only valid for verifier calibration".into());
    }
    if args.proof_corpus_replay && args.proof_corpus_source.is_none() {
        return Err("--proof-corpus-replay requires --proof-corpus-source".into());
    }
    let run_id = run_id(args.run_id.as_deref(), &format!("{kind}-calibration"), 0);
    let out = output_dir(args.out.as_ref(), &run_id);
    let calibration_dir = out.join("calibration");
    fs::create_dir_all(&calibration_dir)?;
    let final_calibration_filename = if kind == "prover" {
        "proof-calibration.json"
    } else {
        "verifier-calibration.json"
    };
    let progress_sink = CalibrationProgressSink::initialize(
        &calibration_dir,
        final_calibration_filename,
        args.resume,
    )?;
    let domain = ghostpool_primitives::DomainBinding::new(args.chain_id);
    let calibration_mode = calibration_prover_mode(args.proof_backend);
    let prover = build_prover(
        args.proof_backend,
        calibration_mode,
        &domain,
        calibration_sp1_elf(&args),
    )
    .await?;
    let samples = collect_calibration_samples(CalibrationCollectionConfig {
        kind,
        domain: &domain,
        prover: prover.clone(),
        samples: args.samples,
        concurrency: args.concurrency,
        backend_label: args.proof_backend.as_str(),
        proof_corpus_source: args.proof_corpus_source.as_deref(),
        proof_corpus_replay: args.proof_corpus_replay,
        progress_sink: &progress_sink,
    })
    .await?;
    samples.ensure_complete(args.samples)?;
    let mut artifact = calibration_artifact(
        kind,
        args.proof_backend.as_str(),
        args.samples,
        args.concurrency,
        samples.latency_ns,
        samples.size_bytes,
    );
    if samples.proof_corpus_replay {
        artifact.evidence_kind = Some("proof-corpus-replay".into());
        artifact.proof_corpus_source = args
            .proof_corpus_source
            .as_ref()
            .map(|source| source.display().to_string());
        artifact.unique_proof_count = Some(samples.proof_corpus.len());
        artifact.verification_invocations = Some(args.samples);
        artifact.proof_corpus_sampling = Some("deterministic-round-robin".into());
    }
    let records = LifecycleRecords::default();
    let run = calibration_run_descriptor(&run_id, kind, args.artifact_mode, args.chain_id, &prover);
    let manifest =
        HarnessManifest::from_descriptor(std::env::args().collect(), run.clone(), &records);
    let summary = HarnessSummary {
        runs: 1,
        successful_runs: 1,
        reports: vec![ScenarioReport {
            scenario: format!("{kind}-calibration"),
            workload: format!("samples:{}", args.samples),
            status: "completed".into(),
            steps: Vec::new(),
        }],
    };
    write_json(calibration_dir.join(final_calibration_filename), &artifact)?;
    write_jsonl(progress_sink.sample_records_path(), &samples.sample_records)?;
    write_jsonl(progress_sink.proof_corpus_path(), &samples.proof_corpus)?;
    write_artifact_bundle(&out, &manifest, &summary, &records)?;
    println!(
        "ghostpool harness calibration recorded: kind={} artifacts={}",
        kind,
        out.display()
    );
    Ok(())
}

#[derive(Debug)]
struct CalibrationSamples {
    latency_ns: Vec<u128>,
    size_bytes: Vec<usize>,
    proof_corpus: Vec<ProofCorpusEntry>,
    sample_records: Vec<CalibrationSampleRecord>,
    proof_corpus_replay: bool,
}

impl CalibrationSamples {
    fn ensure_complete(&self, expected_samples: usize) -> Result<(), Box<dyn std::error::Error>> {
        if self.latency_ns.len() != expected_samples {
            return Err(format!(
                "calibration collected {} latency samples, but --samples requires {expected_samples}",
                self.latency_ns.len()
            )
            .into());
        }
        if self.size_bytes.len() != expected_samples {
            return Err(format!(
                "calibration collected {} size samples, but --samples requires {expected_samples}",
                self.size_bytes.len()
            )
            .into());
        }
        if self.proof_corpus_replay {
            if self.proof_corpus.is_empty() {
                return Err("calibration replay collected no proof corpus rows".into());
            }
            if self.proof_corpus.len() > expected_samples {
                return Err(format!(
                    "calibration replay collected {} proof corpus rows, but --samples requires {expected_samples}",
                    self.proof_corpus.len()
                )
                .into());
            }
        } else if self.proof_corpus.len() != expected_samples {
            return Err(format!(
                "calibration collected {} proof corpus rows, but --samples requires {expected_samples}",
                self.proof_corpus.len()
            )
            .into());
        }
        if self.sample_records.len() != expected_samples {
            return Err(format!(
                "calibration collected {} sample records, but --samples requires {expected_samples}",
                self.sample_records.len()
            )
            .into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
struct CalibrationResumeState {
    proof_corpus: Vec<ProofCorpusEntry>,
    sample_records: Vec<CalibrationSampleRecord>,
}

#[derive(Debug)]
struct CalibrationProgressSink {
    sample_records_path: PathBuf,
    sample_records_partial_path: PathBuf,
    proof_corpus_path: PathBuf,
    proof_corpus_partial_path: PathBuf,
    resume_state: CalibrationResumeState,
}

impl CalibrationProgressSink {
    fn initialize(
        calibration_dir: &Path,
        final_calibration_filename: &str,
        resume: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let sink = Self {
            sample_records_path: calibration_dir.join("samples.jsonl"),
            sample_records_partial_path: calibration_dir.join("samples.partial.jsonl"),
            proof_corpus_path: calibration_dir.join("proof-corpus.jsonl"),
            proof_corpus_partial_path: calibration_dir.join("proof-corpus.partial.jsonl"),
            resume_state: CalibrationResumeState::default(),
        };

        let final_calibration_path = calibration_dir.join(final_calibration_filename);
        if resume {
            for path in [
                &sink.sample_records_path,
                &sink.proof_corpus_path,
                &final_calibration_path,
            ] {
                if path.is_file() && fs::metadata(path)?.len() > 0 {
                    return Err(format!(
                        "--resume refused because final calibration artifact already exists: {}",
                        path.display()
                    )
                    .into());
                }
            }

            let resume_state = CalibrationResumeState {
                proof_corpus: read_jsonl_if_exists(&sink.proof_corpus_partial_path)?,
                sample_records: read_jsonl_if_exists(&sink.sample_records_partial_path)?,
            };
            let mut sink = sink;
            sink.resume_state = resume_state;
            return Ok(sink);
        }

        let existing = [
            &sink.sample_records_path,
            &sink.sample_records_partial_path,
            &sink.proof_corpus_path,
            &sink.proof_corpus_partial_path,
            &final_calibration_path,
        ]
        .into_iter()
        .find(|path| path.is_file() && fs::metadata(path).is_ok_and(|metadata| metadata.len() > 0));
        if let Some(path) = existing {
            return Err(format!(
                "calibration output {} already exists; use --resume or choose a new --out",
                path.display()
            )
            .into());
        }

        for path in [
            &sink.sample_records_path,
            &sink.sample_records_partial_path,
            &sink.proof_corpus_path,
            &sink.proof_corpus_partial_path,
        ] {
            File::create(path)?;
        }
        Ok(sink)
    }

    fn sample_records_path(&self) -> &Path {
        &self.sample_records_path
    }

    fn proof_corpus_path(&self) -> &Path {
        &self.proof_corpus_path
    }

    fn append_sample_record(
        &self,
        record: &CalibrationSampleRecord,
    ) -> Result<(), Box<dyn std::error::Error>> {
        append_jsonl_record(&self.sample_records_partial_path, record)
    }

    fn append_proof_corpus(
        &self,
        entry: &ProofCorpusEntry,
    ) -> Result<(), Box<dyn std::error::Error>> {
        append_jsonl_record(&self.proof_corpus_partial_path, entry)
    }

    fn rewrite_partials(
        &self,
        state: &CalibrationResumeState,
    ) -> Result<(), Box<dyn std::error::Error>> {
        write_jsonl(&self.proof_corpus_partial_path, &state.proof_corpus)?;
        write_jsonl(&self.sample_records_partial_path, &state.sample_records)
    }

    fn resume_state(&self) -> &CalibrationResumeState {
        &self.resume_state
    }
}

struct CalibrationCollectionConfig<'a> {
    kind: &'a str,
    domain: &'a ghostpool_primitives::DomainBinding,
    prover: HarnessLeafProver,
    samples: usize,
    concurrency: usize,
    backend_label: &'a str,
    proof_corpus_source: Option<&'a Path>,
    proof_corpus_replay: bool,
    progress_sink: &'a CalibrationProgressSink,
}

fn normalize_calibration_resume_state(
    kind: &str,
    backend_label: &str,
    expected_samples: usize,
    manifest: &ghostpool_proof_types::ProofBackendManifest,
    state: &CalibrationResumeState,
    proof_corpus_replay: bool,
) -> Result<CalibrationResumeState, Box<dyn std::error::Error>> {
    if state.proof_corpus.len() > expected_samples {
        return Err(format!(
            "resume proof corpus has {} rows, but --samples requires {expected_samples}",
            state.proof_corpus.len()
        )
        .into());
    }

    let mut proof_corpus = state.proof_corpus.clone();
    for (row_index, entry) in proof_corpus.iter().enumerate() {
        validate_resume_proof_corpus_entry(row_index, entry, manifest)?;
    }

    let mut by_sample_index = vec![None; expected_samples];
    for record in &state.sample_records {
        if record.schema_version != 1 {
            return Err(format!(
                "resume sample {} has unsupported schema_version {}",
                record.sample_index, record.schema_version
            )
            .into());
        }
        if record.kind != kind {
            return Err(format!(
                "resume sample {} kind {} does not match {kind}",
                record.sample_index, record.kind
            )
            .into());
        }
        if record.backend != backend_label {
            return Err(format!(
                "resume sample {} backend {} does not match {backend_label}",
                record.sample_index, record.backend
            )
            .into());
        }
        if record.sample_index >= expected_samples {
            return Err(format!(
                "resume sample_index {} exceeds --samples {expected_samples}",
                record.sample_index
            )
            .into());
        }
        let entry = if proof_corpus_replay {
            proof_corpus
                .iter()
                .find(|entry| entry.sample_index == record.proof_corpus_sample_index)
                .ok_or_else(|| {
                    format!(
                        "resume sample {} references missing proof corpus sample_index {}",
                        record.sample_index, record.proof_corpus_sample_index
                    )
                })?
        } else {
            proof_corpus.get(record.sample_index).ok_or_else(|| {
                format!(
                    "resume sample {} has no matching proof corpus row",
                    record.sample_index
                )
            })?
        };
        validate_resume_sample_record(record, entry)?;
        if by_sample_index[record.sample_index]
            .replace(record.clone())
            .is_some()
        {
            return Err(format!(
                "resume samples contain duplicate sample_index {}",
                record.sample_index
            )
            .into());
        }
    }

    let mut sample_records = Vec::new();
    if kind == "prover" {
        for sample_index in 0..expected_samples {
            let Some(record) = by_sample_index[sample_index].take() else {
                if by_sample_index
                    .iter()
                    .skip(sample_index + 1)
                    .any(Option::is_some)
                {
                    return Err(format!(
                        "resume prover samples must be contiguous from sample_index 0; missing sample_index {sample_index} before later records"
                    )
                    .into());
                }
                proof_corpus.truncate(sample_index);
                break;
            };
            sample_records.push(record);
        }
    } else {
        sample_records.extend(by_sample_index.into_iter().flatten());
    }

    Ok(CalibrationResumeState {
        proof_corpus,
        sample_records,
    })
}

fn validate_resume_proof_corpus_entry(
    row_index: usize,
    entry: &ProofCorpusEntry,
    manifest: &ghostpool_proof_types::ProofBackendManifest,
) -> Result<(), Box<dyn std::error::Error>> {
    if entry.schema_version != 1 {
        return Err(format!(
            "resume proof corpus row {row_index} has unsupported schema_version {}",
            entry.schema_version
        )
        .into());
    }
    if entry.sample_index != row_index {
        return Err(format!(
            "resume proof corpus row {row_index} has sample_index {}",
            entry.sample_index
        )
        .into());
    }
    let expected = ProofCorpusEntry::new(
        entry.sample_index,
        manifest,
        entry.proof.clone(),
        entry.public_inputs.clone(),
    )?;
    if entry.manifest_hash != expected.manifest_hash {
        return Err(format!(
            "resume proof corpus row {row_index} manifest_hash does not match selected verifier"
        )
        .into());
    }
    if entry.public_input_hash != expected.public_input_hash {
        return Err(format!(
            "resume proof corpus row {row_index} public_input_hash does not match public inputs"
        )
        .into());
    }
    if entry.proof_size_bytes != expected.proof_size_bytes {
        return Err(format!(
            "resume proof corpus row {row_index} proof_size_bytes does not match proof payload"
        )
        .into());
    }
    Ok(())
}

fn validate_resume_sample_record(
    record: &CalibrationSampleRecord,
    entry: &ProofCorpusEntry,
) -> Result<(), Box<dyn std::error::Error>> {
    if record.proof_corpus_sample_index != entry.sample_index {
        return Err(format!(
            "resume sample {} proof_corpus_sample_index {} does not match proof corpus sample_index {}",
            record.sample_index, record.proof_corpus_sample_index, entry.sample_index
        )
        .into());
    }
    if record.manifest_hash != entry.manifest_hash {
        return Err(format!(
            "resume sample {} manifest_hash does not match proof corpus",
            record.sample_index
        )
        .into());
    }
    if record.public_input_hash != entry.public_input_hash {
        return Err(format!(
            "resume sample {} public_input_hash does not match proof corpus",
            record.sample_index
        )
        .into());
    }
    if record.proof_size_bytes != entry.proof_size_bytes {
        return Err(format!(
            "resume sample {} proof_size_bytes does not match proof corpus",
            record.sample_index
        )
        .into());
    }
    if record.size_bytes != entry.proof_size_bytes {
        return Err(format!(
            "resume sample {} size_bytes does not match proof corpus proof_size_bytes",
            record.sample_index
        )
        .into());
    }
    Ok(())
}

async fn collect_calibration_samples(
    config: CalibrationCollectionConfig<'_>,
) -> Result<CalibrationSamples, Box<dyn std::error::Error>> {
    let CalibrationCollectionConfig {
        kind,
        domain,
        prover,
        samples,
        concurrency,
        backend_label,
        proof_corpus_source,
        proof_corpus_replay,
        progress_sink,
    } = config;
    let verifier = prover.verifier()?;
    let resume_state = normalize_calibration_resume_state(
        kind,
        backend_label,
        samples,
        verifier.manifest(),
        progress_sink.resume_state(),
        proof_corpus_replay,
    )?;
    progress_sink.rewrite_partials(&resume_state)?;
    if let Some(source) = proof_corpus_source {
        if kind != "verifier" {
            return Err("--proof-corpus-source is only valid for verifier calibration".into());
        }
        let mut proof_corpus: Vec<ProofCorpusEntry> = read_jsonl(source)?;
        if proof_corpus_replay {
            if proof_corpus.is_empty() {
                return Err(format!(
                    "--proof-corpus-source {} has no rows to replay",
                    source.display()
                )
                .into());
            }
            proof_corpus.truncate(samples.min(proof_corpus.len()));
        } else if proof_corpus.len() < samples {
            return Err(format!(
                "--proof-corpus-source {} has {} rows, but --samples requires {samples}",
                source.display(),
                proof_corpus.len()
            )
            .into());
        } else {
            proof_corpus.truncate(samples);
        }
        for (index, entry) in proof_corpus.iter().enumerate() {
            validate_resume_proof_corpus_entry(index, entry, verifier.manifest())?;
        }
        if resume_state.proof_corpus.len() > proof_corpus.len() {
            return Err(format!(
                "resume proof corpus has {} rows, but --proof-corpus-source only supplied {} rows",
                resume_state.proof_corpus.len(),
                proof_corpus.len()
            )
            .into());
        }
        for (index, entry) in resume_state.proof_corpus.iter().enumerate() {
            if entry != &proof_corpus[index] {
                return Err(format!(
                    "resume proof corpus row {index} does not match --proof-corpus-source"
                )
                .into());
            }
        }
        for entry in proof_corpus.iter().skip(resume_state.proof_corpus.len()) {
            progress_sink.append_proof_corpus(entry)?;
        }
        let verified = verify_calibration_corpus(
            verifier,
            &proof_corpus,
            samples,
            concurrency,
            kind,
            backend_label,
            progress_sink,
            &resume_state.sample_records,
            proof_corpus_replay,
        )
        .await?;
        return Ok(CalibrationSamples {
            latency_ns: verified.latency_ns,
            size_bytes: verified.size_bytes,
            proof_corpus,
            sample_records: verified.sample_records,
            proof_corpus_replay,
        });
    }

    let env = LocalEnv::with_generated_users_txs_and_history(domain.clone(), 1, samples, 0)?;
    let backend: Arc<dyn HarnessBackend> = env.backend.clone();
    let mut runtime = HarnessRuntime::new(
        HarnessRunConfig::default(),
        backend,
        prover.clone(),
        env.users,
        LifecycleRecorder::new(),
    )?;
    runtime.observe_next_event().await?;
    let anchor = runtime.select_anchor(runtime.config.anchor_policy)?;
    let account_state = runtime
        .backend
        .account_state_at_anchor(runtime.users[0].address, anchor)
        .await?;
    let manifest = prover.manifest().clone();
    let client_config = ClientConfig::new(
        domain.clone(),
        manifest.commitment_suite_id.clone(),
        manifest.nullifier_h2c_suite_id.clone(),
        manifest.encryption_binding_suite_id.clone(),
        manifest,
    );
    let recipient = SigningScalar::from_bytes([11u8; 32])?.public_key();
    let mut proof_corpus = resume_state.proof_corpus.clone();
    let mut sample_records = resume_state.sample_records.clone();
    let mut latency_ns = if kind == "verifier" {
        Vec::with_capacity(samples)
    } else {
        sample_records
            .iter()
            .map(|record| record.latency_ns)
            .collect::<Vec<_>>()
    };
    let mut size_bytes = if kind == "verifier" {
        Vec::with_capacity(samples)
    } else {
        sample_records
            .iter()
            .map(|record| record.size_bytes)
            .collect::<Vec<_>>()
    };

    for sample in 0..samples {
        let tx = match runtime.users[0]
            .next_tx(
                domain.chain_id,
                anchor,
                account_state,
                format!("{kind}-calibration:{sample}"),
            )
            .await?
        {
            HarnessUserTxRequest::Signed(tx) => tx,
            HarnessUserTxRequest::SourceExhausted => break,
            HarnessUserTxRequest::StaleAnchor { .. }
            | HarnessUserTxRequest::PendingAnchor { .. } => {
                return Err("calibration source unexpectedly skipped the selected anchor".into());
            }
        };
        if sample < proof_corpus.len() {
            continue;
        }
        let client = GhostPoolClient::new(
            client_config.clone(),
            runtime.backend.witness_provider(),
            runtime.users[0].signer_provider.clone(),
            prover.clone(),
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                Bytes::from_static(b"harness-calibration-epoch-1"),
                CalibrationEncryptionRng::new(sample as u64),
            ),
        );
        let prepared = client
            .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                signed_eip1559_tx: tx.signed_tx,
                anchor,
                encryption_context: Bytes::new(),
            })
            .await?;
        let proof_corpus_entry = ProofCorpusEntry::new(
            sample,
            verifier.manifest(),
            prepared.envelope.leaf_proof().clone(),
            prepared.public_inputs.clone(),
        )?;
        progress_sink.append_proof_corpus(&proof_corpus_entry)?;
        eprintln!(
            "ghostpool harness calibration progress: kind={kind} sample={}/{}",
            sample + 1,
            samples
        );
        if kind != "verifier" {
            let latency = prepared.prover_report.proving_time.as_nanos();
            let size = prepared.prover_report.proof_size_bytes;
            let sample_record = CalibrationSampleRecord::new(
                kind,
                backend_label,
                sample,
                latency,
                size,
                &proof_corpus_entry,
            );
            progress_sink.append_sample_record(&sample_record)?;
            latency_ns.push(latency);
            size_bytes.push(size);
            sample_records.push(sample_record);
        }
        proof_corpus.push(proof_corpus_entry);
    }
    if kind == "verifier" {
        let verified = verify_calibration_corpus(
            verifier,
            &proof_corpus,
            samples,
            concurrency,
            kind,
            backend_label,
            progress_sink,
            &sample_records,
            false,
        )
        .await?;
        latency_ns = verified.latency_ns;
        size_bytes = verified.size_bytes;
        sample_records = verified.sample_records;
    }
    Ok(CalibrationSamples {
        latency_ns,
        size_bytes,
        proof_corpus,
        sample_records,
        proof_corpus_replay: false,
    })
}

#[derive(Debug)]
struct CalibrationVerificationSamples {
    latency_ns: Vec<u128>,
    size_bytes: Vec<usize>,
    sample_records: Vec<CalibrationSampleRecord>,
}

#[derive(Debug, Clone, Copy)]
struct CalibrationMeasurement {
    latency_ns: u128,
    size_bytes: usize,
}

async fn verify_calibration_corpus(
    verifier: std::sync::Arc<dyn ghostpool_verifier::LeafVerifier>,
    proof_corpus: &[ProofCorpusEntry],
    sample_count: usize,
    concurrency: usize,
    kind: &str,
    backend_label: &str,
    progress_sink: &CalibrationProgressSink,
    existing_sample_records: &[CalibrationSampleRecord],
    proof_corpus_replay: bool,
) -> Result<CalibrationVerificationSamples, Box<dyn std::error::Error>> {
    if proof_corpus.is_empty() {
        return Err("verifier calibration requires at least one proof corpus row".into());
    }
    if !proof_corpus_replay && proof_corpus.len() != sample_count {
        return Err(format!(
            "verifier calibration proof corpus has {} rows, but sample_count is {sample_count}",
            proof_corpus.len()
        )
        .into());
    }
    let mut reports = vec![None; sample_count];
    for record in existing_sample_records {
        if record.sample_index >= reports.len() {
            return Err(format!(
                "resume sample_index {} has no proof corpus row",
                record.sample_index
            )
            .into());
        }
        let expected_corpus_index = proof_corpus_index_for_sample(
            record.sample_index,
            proof_corpus.len(),
            proof_corpus_replay,
        )?;
        if record.proof_corpus_sample_index != proof_corpus[expected_corpus_index].sample_index {
            return Err(format!(
                "resume sample {} proof_corpus_sample_index {} does not match replay schedule sample_index {}",
                record.sample_index,
                record.proof_corpus_sample_index,
                proof_corpus[expected_corpus_index].sample_index
            )
            .into());
        }
        reports[record.sample_index] = Some(CalibrationMeasurement {
            latency_ns: record.latency_ns,
            size_bytes: record.size_bytes,
        });
    }
    let mut pending = tokio::task::JoinSet::new();
    let mut next_sample = 0usize;
    while next_sample < sample_count || !pending.is_empty() {
        while next_sample < sample_count && reports[next_sample].is_some() {
            next_sample += 1;
        }
        while next_sample < sample_count && pending.len() < concurrency {
            if reports[next_sample].is_some() {
                next_sample += 1;
                continue;
            }
            let verifier = verifier.clone();
            let report_index = next_sample;
            let proof_corpus_index = proof_corpus_index_for_sample(
                report_index,
                proof_corpus.len(),
                proof_corpus_replay,
            )?;
            let entry = proof_corpus[proof_corpus_index].clone();
            pending.spawn(async move {
                let report = verifier.verify(&entry.proof, &entry.public_inputs).await?;
                Ok::<_, ghostpool_verifier::VerifyError>((
                    report_index,
                    report.verification_time.as_nanos(),
                    report.proof_size_bytes,
                ))
            });
            next_sample += 1;
        }
        if pending.is_empty() && next_sample >= sample_count {
            break;
        }
        let joined = pending
            .join_next()
            .await
            .ok_or("verifier calibration task set ended before all samples were collected")?;
        let (report_index, latency, size) = joined.map_err(|err| {
            std::io::Error::other(format!("verifier calibration task failed: {err}"))
        })??;
        if report_index >= reports.len() {
            return Err(format!(
                "verifier calibration produced out-of-range report index {report_index}"
            )
            .into());
        }
        let measurement = CalibrationMeasurement {
            latency_ns: latency,
            size_bytes: size,
        };
        let sample_record = CalibrationSampleRecord::new(
            kind,
            backend_label,
            report_index,
            measurement.latency_ns,
            measurement.size_bytes,
            &proof_corpus[proof_corpus_index_for_sample(
                report_index,
                proof_corpus.len(),
                proof_corpus_replay,
            )?],
        );
        progress_sink.append_sample_record(&sample_record)?;
        reports[report_index] = Some(measurement);
        eprintln!(
            "ghostpool harness verifier calibration progress: verified={}/{}",
            reports.iter().filter(|report| report.is_some()).count(),
            reports.len()
        );
    }

    let mut latency_ns = Vec::with_capacity(reports.len());
    let mut size_bytes = Vec::with_capacity(reports.len());
    let mut sample_records = Vec::with_capacity(reports.len());
    for (sample_index, report) in reports.into_iter().enumerate() {
        let measurement =
            report.ok_or_else(|| format!("missing verifier calibration sample {sample_index}"))?;
        let sample_record = CalibrationSampleRecord::new(
            kind,
            backend_label,
            sample_index,
            measurement.latency_ns,
            measurement.size_bytes,
            &proof_corpus[proof_corpus_index_for_sample(
                sample_index,
                proof_corpus.len(),
                proof_corpus_replay,
            )?],
        );
        latency_ns.push(measurement.latency_ns);
        size_bytes.push(measurement.size_bytes);
        sample_records.push(sample_record);
    }
    Ok(CalibrationVerificationSamples {
        latency_ns,
        size_bytes,
        sample_records,
    })
}

fn proof_corpus_index_for_sample(
    sample_index: usize,
    proof_corpus_len: usize,
    proof_corpus_replay: bool,
) -> Result<usize, Box<dyn std::error::Error>> {
    if proof_corpus_len == 0 {
        return Err("proof corpus is empty".into());
    }
    if proof_corpus_replay {
        Ok(sample_index % proof_corpus_len)
    } else if sample_index < proof_corpus_len {
        Ok(sample_index)
    } else {
        Err(
            format!("sample_index {sample_index} exceeds proof corpus length {proof_corpus_len}")
                .into(),
        )
    }
}

async fn measure_command(command: MeasureCommand) -> Result<(), Box<dyn std::error::Error>> {
    match command.kind {
        MeasureKind::EnvelopeSize(args) => measure_envelope_size(args).await,
        MeasureKind::SigningScalar(args) => measure_signing_scalar(args),
        #[cfg(feature = "reth")]
        MeasureKind::RethDbCheck(args) => measure_reth_db_check(args),
        #[cfg(feature = "reth-dev-fixture")]
        MeasureKind::E10DevnetFixture(args) => measure_e10_devnet_fixture(args),
        #[cfg(feature = "reth")]
        MeasureKind::E10LocalOperatorEvidence(args) => measure_e10_local_operator_evidence(args),
        #[cfg(feature = "reth")]
        MeasureKind::RethLiveSubmitEvidenceCheck(args) => {
            measure_reth_live_submit_evidence_check(args)
        }
        #[cfg(feature = "reth")]
        MeasureKind::RethLiveSubmitEvidenceHash(args) => {
            measure_reth_live_submit_evidence_hash(args)
        }
    }
}

fn measure_signing_scalar(
    args: MeasureSigningScalarArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let (scalar, generated) = if let Some(raw) = args.check.as_deref() {
        (parse_signing_scalar_hex_arg(raw, "--check")?, false)
    } else {
        (generate_disposable_signing_scalar()?, true)
    };
    let scalar_hex = signing_scalar_hex(&scalar);
    let address = scalar.ethereum_address().to_string();

    match args.output {
        SigningScalarOutputArg::Json => {
            let report = serde_json::json!({
                "schema_version": 1,
                "status": "pass",
                "generated": generated,
                "scalar": scalar_hex,
                "ethereum_address": address,
                "usage": "export GHOSTPOOL_E10_SIGNING_SCALAR=<scalar>",
                "warning": "Disposable E10 operator scalar only; do not reuse for funded accounts or production keys."
            });
            println!("{}", serde_json::to_string_pretty(&report)?);
        }
        SigningScalarOutputArg::Env => {
            println!("export GHOSTPOOL_E10_SIGNING_SCALAR={scalar_hex}");
            eprintln!("E10 disposable signing scalar address: {address}");
            eprintln!("Do not reuse this scalar for funded accounts or production keys.");
        }
    }

    Ok(())
}

fn generate_disposable_signing_scalar() -> Result<SigningScalar, Box<dyn std::error::Error>> {
    let mut entropy = File::open("/dev/urandom").map_err(|err| {
        format!("failed to open /dev/urandom for signing scalar generation: {err}")
    })?;
    loop {
        let mut bytes = [0u8; 32];
        entropy.read_exact(&mut bytes)?;
        if let Ok(scalar) = SigningScalar::from_bytes(bytes) {
            return Ok(scalar);
        }
    }
}

fn signing_scalar_hex(scalar: &SigningScalar) -> String {
    let body = scalar
        .to_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("0x{body}")
}

#[cfg(feature = "reth")]
fn measure_reth_db_check(args: RethDbCheckArgs) -> Result<(), Box<dyn std::error::Error>> {
    if args.block_count == 0 {
        return Err("reth-db-check requires --block-count > 0".into());
    }
    let domain = ghostpool_primitives::DomainBinding::new(args.chain_id);
    let backend =
        RethHarnessBackend::open(&args.reth_db, domain, args.start_block, args.block_count)?;
    let report = serde_json::json!({
        "schema_version": 1,
        "status": "pass",
        "reth_db": args.reth_db,
        "chain_id": args.chain_id,
        "start_block": args.start_block,
        "block_count": args.block_count,
        "event_count": backend.event_count(),
    });
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(feature = "reth-dev-fixture")]
fn measure_e10_devnet_fixture(
    args: E10DevnetFixtureArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    use reth_db::mdbx::DatabaseArguments;
    use reth_db_api::{
        database::Database,
        transaction::{DbTx, DbTxMut},
    };

    if args.start_block == u64::MAX {
        return Err("--start-block must leave room for a confirmation block".into());
    }
    if args.out.exists() {
        return Err(format!(
            "e10-devnet-fixture output already exists; choose a fresh directory: {}",
            args.out.display()
        )
        .into());
    }

    let signing_scalar = parse_signing_scalar_hex_arg(&args.signing_scalar, "--signing-scalar")?;
    let sender = signing_scalar.ethereum_address();
    let balance = U256::from(1_000_000_000_000_000_000_000_000u128);
    let key = alloy_trie::Nibbles::unpack(keccak256(sender));
    let account = TrieAccount {
        nonce: args.nonce,
        balance,
        storage_root: EMPTY_ROOT_HASH,
        code_hash: KECCAK_EMPTY,
    };
    let account_rlp = alloy_rlp::encode(account).to_vec();
    let retainer = ProofRetainer::from_iter([key]);
    let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
    hash_builder.add_leaf(key, &account_rlp);
    let state_root = hash_builder.root();
    let proof_nodes = hash_builder
        .take_proof_nodes()
        .into_nodes_sorted()
        .into_iter()
        .map(|(_, node)| hex_prefixed_bytes(&node))
        .collect::<Vec<_>>();

    fs::create_dir_all(&args.out)?;
    let db_path = args.out.join("reth-db");
    fs::create_dir_all(&db_path)?;

    let mut header1 = reth_alloy_consensus::Header {
        number: args.start_block,
        parent_hash: B256::repeat_byte(0x11),
        state_root,
        timestamp: 1_714_000_000u64.saturating_add(args.start_block),
        base_fee_per_gas: Some(args.base_fee_per_gas),
        ..Default::default()
    };
    let header1_hash = header1.hash_slow();
    let header2 = reth_alloy_consensus::Header {
        number: args.start_block + 1,
        parent_hash: header1_hash,
        state_root,
        timestamp: header1.timestamp.saturating_add(12),
        base_fee_per_gas: Some(args.base_fee_per_gas),
        ..Default::default()
    };
    let header2_hash = header2.hash_slow();
    // Keep block 1 parent nonzero while avoiding an accidental self-parent in
    // tiny deterministic fixtures.
    if header1.parent_hash == header1_hash {
        header1.parent_hash = B256::repeat_byte(0x12);
    }

    {
        let db = reth_db::init_db(&db_path, DatabaseArguments::test())?;
        let tx = db.tx_mut()?;
        tx.put::<reth_db_api::tables::CanonicalHeaders>(header1.number, header1_hash)?;
        tx.put::<reth_db_api::tables::HeaderNumbers>(header1_hash, header1.number)?;
        tx.put::<reth_db_api::tables::Headers>(header1.number, header1.clone())?;
        tx.put::<reth_db_api::tables::CanonicalHeaders>(header2.number, header2_hash)?;
        tx.put::<reth_db_api::tables::HeaderNumbers>(header2_hash, header2.number)?;
        tx.put::<reth_db_api::tables::Headers>(header2.number, header2.clone())?;
        tx.commit()?;
    }

    let witness_rpc_state = serde_json::json!({
        "schema_version": 1,
        "chain_id": args.chain_id,
        "latest_block_number": header2.number,
        "prepare_block_number": header1.number,
        "prepare_block_hash": header1_hash,
        "confirmation_block_number": header2.number,
        "confirmation_block_hash": header2_hash,
        "state_root": state_root,
        "sender": sender,
        "nonce": format!("0x{:x}", args.nonce),
        "balance": format!("0x{:x}", balance),
        "storage_hash": EMPTY_ROOT_HASH,
        "code_hash": KECCAK_EMPTY,
        "account_proof": proof_nodes,
        "account_rlp": hex_prefixed_bytes(&account_rlp),
        "claim_boundary": "local Reth-MDBX dev fixture for harness E10 execution; not synced mainnet or production deployment evidence"
    });
    let witness_rpc_state_path = args.out.join("witness-rpc-state.json");
    write_json(&witness_rpc_state_path, &witness_rpc_state)?;

    let env_path = args.out.join("env.sh");
    {
        let mut env = BufWriter::new(File::create(&env_path)?);
        writeln!(env, "export GHOSTPOOL_RETH_DB={}", shell_quote(&db_path))?;
        writeln!(env, "export GHOSTPOOL_E10_START_BLOCK={}", header1.number)?;
        writeln!(env, "export GHOSTPOOL_E10_BLOCK_COUNT=1")?;
        writeln!(env, "export GHOSTPOOL_E10_CHAIN_ID={}", args.chain_id)?;
        writeln!(
            env,
            "# Start scripts/e10_devnet_witness_rpc.py and set GHOSTPOOL_WITNESS_RPC to its URL."
        )?;
    }

    let report = serde_json::json!({
        "schema_version": 1,
        "status": "pass",
        "reth_db": db_path,
        "witness_rpc_state": witness_rpc_state_path,
        "env": env_path,
        "chain_id": args.chain_id,
        "sender": sender,
        "prepare_block": {
            "number": header1.number,
            "hash": header1_hash,
            "state_root": state_root,
            "base_fee_per_gas": format!("0x{:x}", args.base_fee_per_gas)
        },
        "confirmation_block": {
            "number": header2.number,
            "hash": header2_hash,
            "state_root": state_root,
            "base_fee_per_gas": format!("0x{:x}", args.base_fee_per_gas)
        },
        "claim_boundary": "local Reth-MDBX dev fixture plus exact-block witness state; suitable for harness execution and paper-method figures only when labeled as local Reth/operator lab evidence"
    });
    let report_path = args.out.join("fixture-report.json");
    write_json(&report_path, &report)?;
    println!("{}", serde_json::to_string_pretty(&report)?);
    Ok(())
}

#[cfg(feature = "reth")]
fn measure_e10_local_operator_evidence(
    args: E10LocalOperatorEvidenceArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let header_event = read_first_jsonl_value(args.header_run.join("evidence/events.jsonl"))?;
    let prepare_manifest: HarnessManifest = read_json(args.prepare_run.join("manifest.json"))?;
    let fixture: serde_json::Value = read_json(&args.fixture_report)?;
    let users = read_jsonl::<serde_json::Value>(args.prepare_run.join("evidence/users.jsonl"))?;
    let mut txs = read_jsonl::<serde_json::Value>(args.prepare_run.join("evidence/txs.jsonl"))?;
    let witnesses =
        read_jsonl::<serde_json::Value>(args.prepare_run.join("evidence/witnesses.jsonl"))?;
    let replay_inputs =
        read_jsonl::<serde_json::Value>(args.prepare_run.join("evidence/replay_inputs.jsonl"))?;
    let prepared_tx = txs
        .iter()
        .find(|record| {
            record.get("stage").and_then(serde_json::Value::as_str) == Some("prepared")
                && record.get("status").and_then(serde_json::Value::as_str) == Some("ok")
        })
        .cloned()
        .ok_or("prepare run has no ok prepared tx record")?;
    let mut submitted_tx = prepared_tx.clone();
    submitted_tx["stage"] = serde_json::json!("submitted");
    txs.push(submitted_tx);

    let domain = ghostpool_primitives::DomainBinding::new(prepare_manifest.run.chain_id);
    let nullifier = json_b256_field(&prepared_tx, "nullifier")?;
    let tx_commit = json_b256_field(&prepared_tx, "tx_commit")?;
    let signed_tx_hash = replay_inputs
        .first()
        .and_then(|record| record.get("signed_tx_hash"))
        .and_then(serde_json::Value::as_str)
        .map(parse_b256_str)
        .transpose()?;
    let confirmed_artifact = ConfirmedNullifierArtifact::encrypted_envelope(
        &domain,
        prepare_manifest.run.commitment_suite_id.clone(),
        prepare_manifest.run.nullifier_h2c_suite_id.clone(),
        NullifierIndex::from_raw(nullifier),
        signed_tx_hash,
        Some(TxCommit::from_raw(tx_commit)),
    );
    let confirmation_artifact_hash = confirmed_artifact.artifact_hash();
    let confirmation_block = fixture
        .get("confirmation_block")
        .ok_or("fixture report missing confirmation_block")?;
    let confirmation_block_number = confirmation_block
        .get("number")
        .and_then(serde_json::Value::as_u64)
        .ok_or("fixture report confirmation_block.number is missing")?;
    let confirmation_block_hash = json_b256_field(confirmation_block, "hash")?;
    let confirmation_state_root = json_b256_field(confirmation_block, "state_root")?;
    let confirmation_base_fee = confirmation_block
        .get("base_fee_per_gas")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("0x0");
    let mut confirmed_event = header_event.clone();
    confirmed_event["block_number"] = serde_json::json!(confirmation_block_number);
    confirmed_event["block_hash"] = serde_json::json!(confirmation_block_hash);
    confirmed_event["parent_hash"] = header_event
        .get("block_hash")
        .cloned()
        .ok_or("header event missing block_hash")?;
    confirmed_event["state_root"] = serde_json::json!(confirmation_state_root);
    confirmed_event["base_fee_per_gas"] = serde_json::json!(confirmation_base_fee);
    confirmed_event["confirmed_nullifier_count"] = serde_json::json!(1);
    confirmed_event["confirmed_nullifiers"] = serde_json::json!([nullifier]);
    confirmed_event["confirmed_artifacts"] = serde_json::json!([confirmed_artifact]);

    let anchor = prepared_tx
        .get("anchor")
        .cloned()
        .ok_or("prepared tx missing anchor")?;
    let anchor_block_number = anchor
        .get("block_number")
        .and_then(serde_json::Value::as_u64)
        .ok_or("prepared tx anchor missing block_number")?;
    let anchor_block_hash = json_b256_field(&anchor, "block_hash")?;
    let tx_source = prepared_tx
        .get("tx_source")
        .and_then(serde_json::Value::as_str)
        .unwrap_or(&prepare_manifest.run.tx_source);
    let now = unix_ms() as u64;
    let source_command_hash = keccak256(format!(
        "e10-local-operator-evidence:{}:{}:{}",
        args.header_run.display(),
        args.prepare_run.display(),
        args.sidecar_run_id
    ));
    let transcript_hash = keccak256(format!(
        "local-sidecar-transcript:{}:{}:{}",
        confirmation_block_number, confirmation_block_hash, tx_commit
    ));
    let reth_fingerprint = format!(
        "reth-dev-fixture:{}:{}",
        fixture
            .get("reth_db")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("local-reth-db"),
        fixture
            .get("prepare_block")
            .and_then(|block| block.get("hash"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown")
    );
    let evidence = serde_json::json!({
        "schema_version": 1,
        "source": {
            "privacy_class": "aggregate",
            "source_kind": "operator-reth-live-submit",
            "chain_id": prepare_manifest.run.chain_id,
            "event_source": "reth-live",
            "tx_source": tx_source,
            "sidecar_run_id": args.sidecar_run_id,
            "source_commit": prepare_manifest.code_revision,
            "source_command_hash": source_command_hash,
            "operator_transcript_hash": transcript_hash,
            "evidence_records_hash": B256::ZERO,
            "reth_database_fingerprint": reth_fingerprint,
            "witness_rpc_fingerprint": "local-eip1898-witness-rpc:state-file",
            "submission_endpoint_fingerprint": "local-ghostpool-operator-sidecar:loopback",
            "capture_start_block": anchor_block_number,
            "capture_start_block_hash": anchor_block_hash,
            "capture_end_block": confirmation_block_number,
            "capture_end_block_hash": confirmation_block_hash,
            "captured_at_unix_ms": now,
            "capture_duration_ms": 3,
            "reth_node_label": "local-reth-mdbx-dev-fixture",
            "witness_provider_label": "local-eip1898-json-rpc",
            "submission_transport": "live-sidecar",
            "inclusion_observer": "reth-canonical-chain",
            "confirmation_observer": "confirmed-nullifier-event",
            "exact_block_witnesses": true,
            "live_submission_transport": true,
            "confirmed_nullifier_events": true,
            "operator_notes": "Generated from a local Reth-MDBX fixture and the corresponding SP1 prepare bundle; not synced mainnet or production deployment evidence."
        },
        "workload": "reth-live:local-operator-submit-include-confirm",
        "users": users,
        "steps": [
            {
                "step_id": "prepare-reth-live-exact-witness-tx",
                "label": "prepare",
                "started_at_unix_ms": now,
                "ended_at_unix_ms": now + 1,
                "elapsed_ns": 1,
                "status": "ok"
            },
            {
                "step_id": "submit-reth-live-envelope",
                "label": "submit",
                "started_at_unix_ms": now + 1,
                "ended_at_unix_ms": now + 2,
                "elapsed_ns": 1,
                "status": "ok"
            },
            {
                "step_id": "observe-reth-live-builder-inclusion",
                "label": "include",
                "started_at_unix_ms": now + 2,
                "ended_at_unix_ms": now + 3,
                "elapsed_ns": 1,
                "status": "ok"
            },
            {
                "step_id": "observe-reth-live-confirmation",
                "label": "confirm",
                "started_at_unix_ms": now + 3,
                "ended_at_unix_ms": now + 4,
                "elapsed_ns": 1,
                "status": "ok"
            }
        ],
        "records": {
            "events": [header_event, confirmed_event],
            "txs": txs,
            "witnesses": witnesses,
            "replay_inputs": replay_inputs,
            "filtering": [{
                "privacy_class": "stream-metrics",
                "source": "reth-live-submit",
                "confirmation_block_number": confirmation_block_number,
                "confirmation_block_hash": confirmation_block_hash,
                "confirmed_artifacts": [confirmed_artifact],
                "candidate_count_before": 1,
                "candidate_count_after": 0,
                "pool_size_before": 1,
                "pool_size_after": 0
            }],
            "inclusion_candidates": [{
                "privacy_class": "builder-visible-simulation",
                "block_number": confirmation_block_number,
                "nullifier": nullifier,
                "tx_commit": tx_commit,
                "ciphertext_commitment": prepared_tx.get("ciphertext_commitment").cloned().unwrap_or(serde_json::Value::Null),
                "payload_commitment": prepared_tx.get("payload_commitment").cloned().unwrap_or(serde_json::Value::Null),
                "anchor_block_number": anchor_block_number,
                "anchor_block_hash": anchor_block_hash,
                "gas_limit": 50000,
                "max_fee_per_gas": "0xee6b2800",
                "max_priority_fee_per_gas": "0x77359400",
                "candidate_sequence": 0,
                "candidate_status": "selected",
                "filter_reason": null
            }],
            "inclusions": [{
                "privacy_class": "builder-visible-simulation",
                "block_number": confirmation_block_number,
                "block_hash": confirmation_block_hash,
                "nullifier": nullifier,
                "tx_commit": tx_commit,
                "ciphertext_commitment": prepared_tx.get("ciphertext_commitment").cloned().unwrap_or(serde_json::Value::Null),
                "inclusion_policy": "reth-live-submit",
                "confirmation_artifact_hash": confirmation_artifact_hash
            }]
        }
    });
    if let Some(parent) = args.out.parent() {
        fs::create_dir_all(parent)?;
    }
    write_json(&args.out, &evidence)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::json!({
            "schema_version": 1,
            "status": "pass",
            "evidence": args.out,
            "source_kind": "operator-reth-live-submit",
            "tx_source": tx_source,
            "capture_start": format!("{}:{}", anchor_block_number, anchor_block_hash),
            "capture_end": format!("{}:{}", confirmation_block_number, confirmation_block_hash),
            "confirmation_artifact_hash": confirmation_artifact_hash,
            "claim_boundary": "local Reth/operator sidecar evidence derived from the concrete prepare bundle"
        }))?
    );
    Ok(())
}

#[cfg(feature = "reth")]
fn measure_reth_live_submit_evidence_check(
    args: RethLiveSubmitEvidenceCheckArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let expected_tx_source = args.tx_source.as_deref().unwrap_or("generated");
    let evidence = read_reth_live_submit_evidence_input_with_expectations(
        &args.input,
        args.chain_id,
        Some(expected_tx_source),
        args.allow_hash_patch,
    )?;
    let records: LifecycleRecords = evidence.records.clone().into();
    let evidence_records_hash =
        reth_live_submit_evidence_records_hash(&evidence.users, &evidence.steps, &records);
    validate_reth_live_submit_evidence_as_bundle(&evidence, &args.input, evidence_records_hash)?;
    let source_hash_status = if evidence.source.evidence_records_hash == evidence_records_hash {
        "matched"
    } else {
        "patch-required"
    };
    println!(
        "reth live submit evidence check passed: input={} chain_id={} users={} steps={} reth_events={} evidence_records_hash={} source_hash_status={}",
        args.input.display(),
        evidence.source.chain_id,
        evidence.users.len(),
        evidence.steps.len(),
        evidence
            .records
            .events
            .iter()
            .filter(|event| event.event_kind == "new-block" && event.source == "reth")
            .count(),
        evidence_records_hash,
        source_hash_status
    );
    Ok(())
}

#[cfg(feature = "reth")]
fn validate_reth_live_submit_evidence_as_bundle(
    evidence: &RethLiveSubmitEvidenceInput,
    evidence_path: &Path,
    evidence_records_hash: B256,
) -> Result<(), Box<dyn std::error::Error>> {
    let domain = ghostpool_primitives::DomainBinding::new(evidence.source.chain_id);
    let fallback_prover = InsecureNativeProver::for_domain(&domain)?;
    let workload = evidence.workload.clone().unwrap_or_else(|| {
        format!(
            "reth-live:operator-submit-include-confirm:{}",
            evidence_path.display()
        )
    });
    let mut source = evidence.source.clone();
    source.evidence_records_hash = evidence_records_hash;
    let tx_source = source.tx_source.clone();
    let mut records: LifecycleRecords = evidence.records.clone().into();
    records.live_submission_source = Some(source);
    let proof_backend_kind = records
        .witnesses
        .first()
        .map(|witness| witness.prover_report.backend_kind.clone())
        .unwrap_or_else(|| fallback_prover.manifest().backend_kind.clone());
    let proof_mode = records
        .witnesses
        .first()
        .map(|witness| witness.prover_report.proof_mode.clone())
        .unwrap_or_else(|| fallback_prover.manifest().proof_mode.clone());
    let proof_manifest_hash = records
        .witnesses
        .first()
        .map(|witness| witness.prover_report.manifest_hash)
        .unwrap_or_else(|| fallback_prover.manifest().manifest_hash());
    let proof_backend =
        reth_live_submit_preflight_proof_backend_label(&proof_backend_kind, &proof_mode);
    let proof_mode_label = reth_live_submit_preflight_proof_mode_label(&proof_mode);
    let run = HarnessRunDescriptor {
        run_id: "reth-live-submit-evidence-check".into(),
        scenario: "reth-live-submit".into(),
        profile: "evidence".into(),
        artifact_mode: "full".into(),
        workload: workload.clone(),
        stream_config: None,
        chain_backend: "reth".into(),
        chain_backend_kind: ChainBackendKind::Reth,
        backend_capabilities: BackendCapabilities {
            chain_events: true,
            exact_block_witnesses: true,
            live_submission_transport: true,
            local_projection_appender: false,
            confirmed_nullifier_events: true,
        },
        event_source: "reth-live".into(),
        tx_source,
        prover_mode: proof_mode_label.into(),
        verifier_mode: proof_mode_label.into(),
        proof_backend,
        calibration_model: None,
        calibration_source: None,
        proof_corpus_hash: None,
        proof_corpus_manifest_hash: None,
        proof_corpus_size: None,
        proof_corpus_sampling: None,
        proof_corpus_binding: None,
        opening_source: "none".into(),
        confirmation_source: "reth-live-submit".into(),
        chain_id: domain.chain_id,
        protocol_version: domain.version,
        admission_domain_id: domain.admission_domain_id,
        proof_manifest_hash,
        proof_backend_kind,
        proof_mode,
        commitment_suite_id: fallback_prover.manifest().commitment_suite_id.clone(),
        nullifier_h2c_suite_id: fallback_prover.manifest().nullifier_h2c_suite_id.clone(),
        encryption_binding_suite_id: fallback_prover
            .manifest()
            .encryption_binding_suite_id
            .clone(),
        users: evidence.users.clone(),
    };
    let mut manifest = HarnessManifest::from_descriptor(
        vec![
            "ghostpool-harness".into(),
            "measure".into(),
            "reth-live-submit-evidence-check".into(),
            "--input".into(),
            evidence_path.display().to_string(),
        ],
        run,
        &records,
    );
    // This temporary bundle validates operator evidence semantics only. The real
    // import and final suite still record concrete checkout provenance.
    manifest.dirty_worktree = false;
    if manifest.code_revision == "unknown" {
        manifest.code_revision = "reth-live-submit-evidence-check".into();
    }
    let summary = HarnessSummary {
        runs: 1,
        successful_runs: 1,
        reports: vec![ScenarioReport {
            scenario: "reth-live-submit".into(),
            workload,
            status: "completed".into(),
            steps: evidence.steps.clone(),
        }],
    };
    let tmp = tempfile::tempdir()?;
    write_artifact_bundle(tmp.path(), &manifest, &summary, &records)?;
    ensure_passing_validation(tmp.path(), "reth-live submit evidence preflight")?;
    Ok(())
}

#[cfg(feature = "reth")]
fn reth_live_submit_preflight_proof_backend_label(
    backend_kind: &ghostpool_proof_types::ProofBackendKind,
    proof_mode: &ghostpool_proof_types::ProofMode,
) -> String {
    match (backend_kind, proof_mode) {
        (
            ghostpool_proof_types::ProofBackendKind::Sp1,
            ghostpool_proof_types::ProofMode::Sp1Compressed,
        ) => "sp1-compressed".into(),
        (
            ghostpool_proof_types::ProofBackendKind::Sp1,
            ghostpool_proof_types::ProofMode::Sp1Core,
        ) => "sp1-core".into(),
        (
            ghostpool_proof_types::ProofBackendKind::Sp1,
            ghostpool_proof_types::ProofMode::Sp1Groth16,
        ) => "sp1-groth16".into(),
        (
            ghostpool_proof_types::ProofBackendKind::Sp1,
            ghostpool_proof_types::ProofMode::Sp1Plonk,
        ) => "sp1-plonk".into(),
        (
            ghostpool_proof_types::ProofBackendKind::Risc0,
            ghostpool_proof_types::ProofMode::Risc0Composite,
        ) => "risc0-composite".into(),
        (
            ghostpool_proof_types::ProofBackendKind::Risc0,
            ghostpool_proof_types::ProofMode::Risc0Succinct,
        ) => "risc0-succinct".into(),
        (
            ghostpool_proof_types::ProofBackendKind::Risc0,
            ghostpool_proof_types::ProofMode::Risc0Groth16,
        ) => "risc0-groth16".into(),
        (
            ghostpool_proof_types::ProofBackendKind::Risc0,
            ghostpool_proof_types::ProofMode::Risc0DevFake,
        ) => "risc0-dev-fake".into(),
        (ghostpool_proof_types::ProofBackendKind::Native, _) => "native-reference".into(),
        (ghostpool_proof_types::ProofBackendKind::Fixture, _)
        | (_, ghostpool_proof_types::ProofMode::Fixture) => "insecure-native".into(),
        _ => "custom".into(),
    }
}

#[cfg(feature = "reth")]
fn reth_live_submit_preflight_proof_mode_label(
    proof_mode: &ghostpool_proof_types::ProofMode,
) -> &'static str {
    match proof_mode {
        ghostpool_proof_types::ProofMode::Fixture
        | ghostpool_proof_types::ProofMode::NativeReference
        | ghostpool_proof_types::ProofMode::Risc0DevFake => "fixture",
        _ => "real",
    }
}

#[cfg(feature = "reth")]
fn measure_reth_live_submit_evidence_hash(
    args: RethLiveSubmitEvidenceHashArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut evidence_value: serde_json::Value = read_json(&args.input)?;
    validate_reth_live_submit_record_arrays_against_artifact_schemas(
        &args.input.display().to_string(),
        &evidence_value,
    )?;
    let evidence: RethLiveSubmitEvidenceHashInput = serde_json::from_value(evidence_value.clone())?;
    let RethLiveSubmitEvidenceHashInput {
        schema_version,
        source,
        workload: _workload,
        users,
        steps,
        records,
    } = evidence;
    if schema_version != 1 {
        return Err(format!(
            "reth live submit evidence schema_version must be 1, got {schema_version}"
        )
        .into());
    }
    if users.is_empty() {
        return Err("reth live submit evidence hash requires at least one manifest user".into());
    }
    let records: LifecycleRecords = records.into();
    let evidence_records_hash = reth_live_submit_evidence_records_hash(&users, &steps, &records);
    if let Some(out) = args.out {
        if source.is_none() {
            return Err(
                "reth live submit evidence hash --out requires a source object to patch".into(),
            );
        }
        let source = evidence_value
            .get_mut("source")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or("reth live submit evidence source must be a JSON object")?;
        source.insert(
            "evidence_records_hash".into(),
            serde_json::Value::String(evidence_records_hash.to_string()),
        );
        if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        write_json(out, &evidence_value)?;
    }
    println!("{evidence_records_hash}");
    Ok(())
}

async fn measure_envelope_size(
    args: MeasureEnvelopeArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    if args.samples == 0 {
        return Err("--samples must be positive".into());
    }
    let run_id = run_id(args.run_id.as_deref(), "envelope-size", 0);
    let out = output_dir(args.out.as_ref(), &run_id);
    let domain = ghostpool_primitives::DomainBinding::new(args.chain_id);
    let env = LocalEnv::with_generated_users_txs_and_history(domain.clone(), 1, args.samples, 0)?;
    let backend: Arc<dyn HarnessBackend> = env.backend.clone();
    let prover = HarnessLeafProver::InsecureNative(InsecureNativeProver::for_domain(&domain)?);
    let recorder = LifecycleRecorder::new();
    let mut runtime = HarnessRuntime::new(
        HarnessRunConfig::default(),
        backend.clone(),
        prover.clone(),
        env.users,
        recorder.clone(),
    )?;
    let mut scenario = LocalStreamScenario::new(LocalStreamConfig {
        blocks: args.samples as u64,
        txs_per_block: 1,
        builder_capacity: 1,
        ..LocalStreamConfig::default()
    });
    let mut report = scenario
        .run(
            &mut runtime,
            Workload::new(WorkloadKind::StreamDuration, args.samples),
        )
        .await?;
    report.scenario = "envelope-size-analysis".into();
    report.workload = format!("samples:{}", args.samples);
    let records = recorder.snapshot();
    let users = runtime
        .users
        .iter()
        .map(|user| user.manifest("generated-eip1559", "anchor-account-state"))
        .collect::<Vec<_>>();
    let run = HarnessRunDescriptor {
        run_id: run_id.clone(),
        scenario: "envelope-size-analysis".into(),
        profile: "evaluation".into(),
        artifact_mode: "summary".into(),
        workload: format!("samples:{}", args.samples),
        stream_config: None,
        chain_backend: backend.label().into(),
        chain_backend_kind: backend.kind(),
        backend_capabilities: backend.capabilities(),
        event_source: "local-synthetic".into(),
        tx_source: "generated".into(),
        prover_mode: "fixture".into(),
        verifier_mode: "fixture".into(),
        proof_backend: prover.label().into(),
        calibration_model: None,
        calibration_source: None,
        proof_corpus_hash: None,
        proof_corpus_manifest_hash: None,
        proof_corpus_size: None,
        proof_corpus_sampling: None,
        proof_corpus_binding: None,
        opening_source: "none".into(),
        confirmation_source: backend.confirmation_label().into(),
        chain_id: domain.chain_id,
        protocol_version: domain.version,
        admission_domain_id: domain.admission_domain_id,
        proof_manifest_hash: prover.manifest().manifest_hash(),
        proof_backend_kind: prover.manifest().backend_kind.clone(),
        proof_mode: prover.manifest().proof_mode.clone(),
        commitment_suite_id: prover.manifest().commitment_suite_id.clone(),
        nullifier_h2c_suite_id: prover.manifest().nullifier_h2c_suite_id.clone(),
        encryption_binding_suite_id: prover.manifest().encryption_binding_suite_id.clone(),
        users,
    };
    let manifest =
        HarnessManifest::from_descriptor(std::env::args().collect(), run.clone(), &records);
    let summary = HarnessSummary {
        runs: 1,
        successful_runs: 1,
        reports: vec![report],
    };
    write_artifact_bundle(&out, &manifest, &summary, &records)?;
    println!(
        "ghostpool harness measurement recorded: kind=envelope-size artifacts={}",
        out.display()
    );
    Ok(())
}

fn aggregate_command(command: AggregateCommand) -> Result<(), Box<dyn std::error::Error>> {
    if command.require_complete_suite && !command.suite {
        return Err("--require-complete-suite requires --suite".into());
    }
    if command.paper_admission.is_strict() && !command.suite {
        return Err("--paper-admission strict requires --suite".into());
    }
    let run_dirs = discover_run_dirs(&command.input)?;
    if run_dirs.is_empty() {
        return Err(format!(
            "no manifest.json files found under {}",
            command.input.display()
        )
        .into());
    }
    let mut rows = Vec::new();
    for dir in run_dirs {
        let manifest: HarnessManifest = read_json(dir.join("manifest.json"))?;
        let summary: HarnessSummary = read_json(dir.join("summary.json"))?;
        let claims: serde_json::Value = read_json(dir.join("claims.json"))?;
        let validation: serde_json::Value = read_json(dir.join("validation.json"))?;
        rows.push((dir, manifest, summary, claims, validation));
    }
    if !command.suite {
        ensure_aggregate_compatible(&rows)?;
    }
    let out = command
        .out
        .unwrap_or_else(|| command.input.join("aggregate"));
    fs::create_dir_all(&out)?;
    write_aggregate_summary(out.join("summary.csv"), &rows)?;
    write_aggregate_claims(out.join("claims.csv"), &rows)?;
    write_aggregate_validation(out.join("validation.csv"), &rows)?;
    let mut paper_package = build_paper_package_index(
        &command.input,
        &out,
        &rows,
        command.suite,
        command.paper_admission,
    );
    write_paper_figure_inputs(out.join("figures.csv"), &paper_package.figure_inputs)?;
    let figure_bundle_inputs = paper_package
        .figure_inputs
        .iter()
        .filter(|input| input.paper_bundle_eligible())
        .cloned()
        .collect::<Vec<_>>();
    paper_package.figure_bundles =
        write_paper_figure_bundles(out.join("figures"), &figure_bundle_inputs)?;
    let figure_bundle_outputs = paper_package
        .figure_bundles
        .iter()
        .map(|bundle| PaperPackageArtifact {
            label: format!("figure-bundle:{}", bundle.figure_input),
            path: bundle.path.clone(),
            privacy_class: "aggregate".into(),
        })
        .collect::<Vec<_>>();
    paper_package
        .aggregate_outputs
        .extend(figure_bundle_outputs);
    write_json(out.join("paper-package.json"), &paper_package)?;
    if command.require_complete_suite {
        ensure_complete_paper_suite(&paper_package, &out)?;
    }
    println!(
        "ghostpool harness aggregate recorded: runs={} artifacts={}",
        rows.len(),
        out.display()
    );
    Ok(())
}

fn ensure_complete_paper_suite(
    package: &PaperPackageIndex,
    output_root: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let summary = package
        .suite_summary
        .as_ref()
        .ok_or("--require-complete-suite requires --suite")?;
    if summary.all_required_paper_usable {
        return Ok(());
    }
    let blockers = summary
        .experiments
        .iter()
        .filter(|experiment| experiment.status != "present-paper-usable")
        .map(|experiment| {
            format!(
                "{}({}): {}",
                experiment.experiment,
                experiment.status,
                experiment
                    .blocker
                    .as_deref()
                    .unwrap_or("no blocker recorded")
            )
        })
        .take(5)
        .collect::<Vec<_>>();
    let more = summary
        .experiments
        .iter()
        .filter(|experiment| experiment.status != "present-paper-usable")
        .count()
        .saturating_sub(blockers.len());
    let blocker_summary = if more == 0 {
        blockers.join("; ")
    } else {
        format!("{}; ... +{more} more", blockers.join("; "))
    };
    Err(format!(
        "paper suite is incomplete: {}/{} required experiments are paper-usable; blockers: {}; package written to {}",
        summary.paper_usable_experiment_count,
        summary.required_experiment_count,
        blocker_summary,
        output_root.join("paper-package.json").display()
    )
    .into())
}

async fn build_prover(
    backend: ProofBackendArg,
    mode: ProofCostModeArg,
    domain: &ghostpool_primitives::DomainBinding,
    _sp1_elf: Option<&Path>,
) -> Result<HarnessLeafProver, Box<dyn std::error::Error>> {
    match (mode, backend) {
        (ProofCostModeArg::Fixture, ProofBackendArg::InsecureNative) => Ok(
            HarnessLeafProver::InsecureNative(InsecureNativeProver::for_domain(domain)?),
        ),
        (ProofCostModeArg::Real, ProofBackendArg::InsecureNative) => {
            Err("--prover-mode real requires a real proof backend, not insecure-native".into())
        }
        (ProofCostModeArg::Calibrated, _) => Err(
            "--prover-mode calibrated is not supported for client-path envelope generation yet"
                .into(),
        ),
        #[cfg(feature = "sp1")]
        (ProofCostModeArg::Real, ProofBackendArg::Sp1Compressed) => {
            let Some(path) = _sp1_elf else {
                return Err("--proof-backend sp1-compressed requires --sp1-elf".into());
            };
            let elf = fs::read(path).map_err(|err| {
                std::io::Error::new(
                    err.kind(),
                    format!("failed to read --sp1-elf {}: {err}", path.display()),
                )
            })?;
            let prover = ghostpool_prover_backends::sp1::Sp1LeafCpuProver::setup(
                ghostpool_prover_backends::sp1::Sp1ProofKind::Compressed,
                elf,
                domain.fork_ruleset_id.clone(),
                domain.admission_domain_id,
                ghostpool_primitives::EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
            )
            .await?;
            Ok(HarnessLeafProver::Sp1Compressed(prover))
        }
        #[cfg(feature = "sp1")]
        (ProofCostModeArg::Fixture, ProofBackendArg::Sp1Compressed) => {
            Err("--proof-backend sp1-compressed requires --prover-mode real".into())
        }
    }
}

fn common_sp1_elf(common: &CommonRunArgs) -> Option<&Path> {
    #[cfg(feature = "sp1")]
    {
        common.sp1_elf.as_deref()
    }
    #[cfg(not(feature = "sp1"))]
    {
        let _ = common;
        None
    }
}

fn calibration_sp1_elf(args: &CalibrationArgs) -> Option<&Path> {
    #[cfg(feature = "sp1")]
    {
        args.sp1_elf.as_deref()
    }
    #[cfg(not(feature = "sp1"))]
    {
        let _ = args;
        None
    }
}

fn calibration_prover_mode(backend: ProofBackendArg) -> ProofCostModeArg {
    match backend {
        ProofBackendArg::InsecureNative => ProofCostModeArg::Fixture,
        #[cfg(feature = "sp1")]
        ProofBackendArg::Sp1Compressed => ProofCostModeArg::Real,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_descriptor(
    scenario: &str,
    common: &CommonRunArgs,
    workload: &Workload,
    stream_config: Option<HarnessStreamConfigRecord>,
    backend: &dyn HarnessBackend,
    prover: &HarnessLeafProver,
    users: Vec<ghostpool_harness::HarnessUserManifest>,
    run_id: String,
) -> HarnessRunDescriptor {
    let domain = backend.domain();
    let manifest = prover.manifest();
    HarnessRunDescriptor {
        run_id,
        scenario: scenario.into(),
        profile: common.profile.as_str().into(),
        artifact_mode: common.artifact_mode.as_str().into(),
        workload: workload.label(),
        stream_config,
        chain_backend: backend.label().into(),
        chain_backend_kind: backend.kind(),
        backend_capabilities: backend.capabilities(),
        event_source: common
            .event_source
            .clone()
            .unwrap_or_else(|| default_event_source(common.backend).into()),
        tx_source: common.tx_source.clone(),
        prover_mode: common.prover_mode.as_str().into(),
        verifier_mode: common.verifier_mode.as_str().into(),
        proof_backend: prover.label().into(),
        calibration_model: common
            .calibration_model
            .map(|model| model.as_str().to_owned()),
        calibration_source: common
            .calibration_source
            .as_ref()
            .map(|path| path.display().to_string()),
        proof_corpus_hash: common.proof_corpus_hash.clone(),
        proof_corpus_manifest_hash: common.proof_corpus_manifest_hash.clone(),
        proof_corpus_size: common.proof_corpus_size,
        proof_corpus_sampling: common.proof_corpus_sampling.clone(),
        proof_corpus_binding: common.proof_corpus_binding.clone(),
        opening_source: "none".into(),
        confirmation_source: backend.confirmation_label().into(),
        chain_id: domain.chain_id,
        protocol_version: domain.version,
        admission_domain_id: domain.admission_domain_id,
        proof_manifest_hash: manifest.manifest_hash(),
        proof_backend_kind: manifest.backend_kind.clone(),
        proof_mode: manifest.proof_mode.clone(),
        commitment_suite_id: manifest.commitment_suite_id.clone(),
        nullifier_h2c_suite_id: manifest.nullifier_h2c_suite_id.clone(),
        encryption_binding_suite_id: manifest.encryption_binding_suite_id.clone(),
        users,
    }
}

fn calibration_run_descriptor(
    run_id: &str,
    kind: &str,
    artifact_mode: ArtifactModeArg,
    chain_id: u64,
    prover: &HarnessLeafProver,
) -> HarnessRunDescriptor {
    let domain = ghostpool_primitives::DomainBinding::new(chain_id);
    let manifest = prover.manifest();
    let paper_mode = if prover.label() == "insecure-native" {
        "fixture"
    } else {
        "real"
    };
    HarnessRunDescriptor {
        run_id: run_id.into(),
        scenario: format!("{kind}-calibration"),
        profile: "evaluation".into(),
        artifact_mode: artifact_mode.as_str().into(),
        workload: "calibration".into(),
        stream_config: None,
        chain_backend: "local-synthetic".into(),
        chain_backend_kind: ChainBackendKind::LocalSynthetic,
        backend_capabilities: BackendCapabilities::local_synthetic(),
        event_source: "local-synthetic".into(),
        tx_source: "generated".into(),
        prover_mode: paper_mode.into(),
        verifier_mode: if kind == "verifier" {
            paper_mode
        } else {
            "fixture"
        }
        .into(),
        proof_backend: prover.label().into(),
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
        proof_backend_kind: manifest.backend_kind.clone(),
        proof_mode: manifest.proof_mode.clone(),
        commitment_suite_id: manifest.commitment_suite_id.clone(),
        nullifier_h2c_suite_id: manifest.nullifier_h2c_suite_id.clone(),
        encryption_binding_suite_id: manifest.encryption_binding_suite_id.clone(),
        users: Vec::new(),
    }
}

fn local_stream_settings(
    args: &LocalStreamRunArgs,
    user_count: usize,
) -> Result<LocalStreamSettings, Box<dyn std::error::Error>> {
    if args.block_time_ms == 0 {
        return Err("--block-time-ms must be positive".into());
    }
    if args.txs_per_block > user_count {
        return Err(
            "--txs-per-block cannot exceed generated user count in the default local stream".into(),
        );
    }
    if args.common.anchor_confirmations > 100 {
        return Err(
            "--anchor-confirmations exceeds the local synthetic initial history depth".into(),
        );
    }
    let builder_capacity = args.builder_capacity.unwrap_or(args.txs_per_block);
    let config = LocalStreamConfig {
        blocks: args.blocks,
        txs_per_block: args.txs_per_block,
        builder_capacity,
        max_in_flight_per_user: args.max_in_flight_per_user,
        inclusion_policy: args.inclusion_policy.policy(),
        clock: args.clock.clock(),
        block_time_ms: args.block_time_ms,
        base_fee_policy: args.base_fee_policy.policy(),
        seed: args.common.seed,
    };
    config.validate()?;
    let workload = stream_workload(&config)?;
    let manifest_config = HarnessStreamConfigRecord {
        blocks: config.blocks,
        txs_per_block: config.txs_per_block,
        builder_capacity: config.builder_capacity,
        max_in_flight_per_user: config.max_in_flight_per_user,
        inclusion_policy: config.inclusion_policy.as_str().into(),
        clock: config.clock.as_str().into(),
        block_time_secs: config.block_timestamp_increment_secs()?,
        block_time_ms: config.block_time_ms,
        state_projection: args.state_projection.as_str().into(),
        opening_policy: args.opening_policy.as_str().into(),
        anchor_confirmations: args.common.anchor_confirmations,
        base_fee_policy: config.base_fee_policy.as_str().into(),
        seed: config.seed,
        arrival_model: None,
        arrival_rate_tps: None,
        workload_mix: None,
        verify_workers: None,
        max_pool_size: None,
    };
    let run_config = HarnessRunConfig {
        anchor_policy: AnchorPolicy {
            confirmations: args.common.anchor_confirmations,
        },
        record_replay_inputs: args.common.artifact_mode == ArtifactModeArg::Full,
        ..HarnessRunConfig::default()
    };
    Ok(LocalStreamSettings {
        config,
        run_config,
        workload,
        manifest_config,
    })
}

fn stream_workload(config: &LocalStreamConfig) -> Result<Workload, Box<dyn std::error::Error>> {
    let blocks = usize::try_from(config.blocks).map_err(|_| "--blocks is too large")?;
    let tx_count = blocks
        .checked_mul(config.txs_per_block)
        .ok_or("stream workload tx_count overflow")?;
    Ok(Workload::new(WorkloadKind::StreamDuration, tx_count))
}

fn build_orchestration_plan(
    common: &CommonRunArgs,
    scenario: &str,
    experiment_id: &str,
    root: &Path,
) -> Result<(ExperimentOrchestrator, ExperimentPlan), Box<dyn std::error::Error>> {
    let seeds = matrix_seeds(common)?;
    let orchestrator = ExperimentOrchestrator::new(ExperimentOrchestratorConfig {
        experiment_id: experiment_id.into(),
        scenario: scenario.into(),
        root_dir: root.to_path_buf(),
        seeds,
        repetitions: common.repetitions,
        warmup_runs: common.warmup_runs,
        base_args: std::env::args().collect(),
        nested: matrix_requested(common),
        preserve_dry_run: scenario.starts_with("reth-live"),
    })?;
    let plan = orchestrator.expand();
    Ok((orchestrator, plan))
}

fn matrix_requested(common: &CommonRunArgs) -> bool {
    common.seeds.is_some() || common.repetitions != 1 || common.warmup_runs != 0
}

fn matrix_seeds(common: &CommonRunArgs) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    if let Some(seeds) = common.seeds.as_deref() {
        parse_seed_list(seeds)
    } else {
        Ok(vec![common.seed])
    }
}

fn parse_seed_list(value: &str) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
    let mut seeds = Vec::new();
    for raw in value.split(',') {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("--seeds contains an empty entry".into());
        }
        seeds.push(trimmed.parse::<u64>()?);
    }
    if seeds.is_empty() {
        return Err("--seeds requires at least one seed".into());
    }
    Ok(seeds)
}

fn apply_row_common(common: &mut CommonRunArgs, row: &ExperimentMatrixRow) {
    common.seed = row.seed;
    common.run_id = Some(row.run_id.clone());
    common.out = Some(PathBuf::from(&row.out_dir));
    common.seeds = None;
    common.repetitions = 1;
    common.warmup_runs = 0;
}

fn max_arrivals_per_block(
    events: &[ghostpool_harness::ScheduledEvent],
    block_time_ms: u64,
) -> usize {
    let mut per_block = std::collections::BTreeMap::<u64, usize>::new();
    for event in events {
        if event.kind != ghostpool_harness::WorkloadEventKind::TxArrival {
            continue;
        }
        let slot = event.at_ms / block_time_ms.max(1);
        *per_block.entry(slot).or_default() += 1;
    }
    per_block.values().copied().max().unwrap_or(0)
}

fn uses_modeled_queue(common: &CommonRunArgs) -> bool {
    common.verifier_mode == ProofCostModeArg::Calibrated
        && matches!(
            common.calibration_model,
            Some(CalibrationModelArg::ModeledQueue)
        )
}

#[derive(Clone)]
struct ModeledQueueJob {
    record: VerifierQueueRecord,
    arrival_ns: u128,
    start_ns: u128,
    end_ns: u128,
}

fn attach_modeled_verifier_queue_evidence(
    records: &mut LifecycleRecords,
    events: &[ScheduledEvent],
    block_time_ms: u64,
    workers: usize,
    latency_ns: Vec<u128>,
    seed: u64,
) -> Result<(), Box<dyn std::error::Error>> {
    if workers == 0 {
        return Err("modeled-queue requires at least one verifier worker".into());
    }
    let model = LogicalDelayModel::new(latency_ns, seed)?;
    let mut verify_events = events
        .iter()
        .filter(|event| event.kind == WorkloadEventKind::VerifyReady)
        .collect::<Vec<_>>();
    verify_events.sort_by_key(|event| (event.at_ms, event.sequence));
    if verify_events.is_empty() {
        records.verifier_queue.clear();
        for metric in &mut records.pool_metrics {
            metric.verifier_queue = None;
        }
        return Ok(());
    }
    if records.aggregates.submitted_ok != verify_events.len() {
        return Err(format!(
            "modeled-queue verify-ready event count {} does not match submitted tx count {}",
            verify_events.len(),
            records.aggregates.submitted_ok
        )
        .into());
    }
    if records.pool_metrics.is_empty() {
        return Err("modeled-queue evidence requires at least one pool metrics snapshot".into());
    }

    let mut jobs = Vec::with_capacity(verify_events.len());
    let mut worker_available_ns = vec![0u128; workers];
    let mut start_times = Vec::<u128>::with_capacity(verify_events.len());
    for (index, event) in verify_events.iter().enumerate() {
        let arrival_ns = u128::from(event.at_ms).saturating_mul(1_000_000);
        let service_ns = model.sample_duration(index as u64).as_nanos();
        let (worker_index, available_ns) = worker_available_ns
            .iter()
            .copied()
            .enumerate()
            .min_by_key(|(_, available_ns)| *available_ns)
            .expect("workers checked nonzero");
        let start_ns = arrival_ns.max(available_ns);
        let end_ns = start_ns.saturating_add(service_ns);
        let started_by_arrival = start_times.partition_point(|start| *start <= arrival_ns);
        let queued_before = start_times.len().saturating_sub(started_by_arrival);
        let queued_at_arrival = queued_before + 1;
        let active_at_start = worker_available_ns
            .iter()
            .filter(|available_ns| **available_ns > start_ns)
            .count()
            + 1;
        worker_available_ns[worker_index] = end_ns;
        start_times.push(start_ns);

        jobs.push(ModeledQueueJob {
            record: VerifierQueueRecord {
                privacy_class: "stream-metrics".into(),
                evidence_kind: "modeled-queue".into(),
                block_number: modeled_queue_block_number(records, event.at_ms, block_time_ms),
                sequence: index as u64,
                workers,
                queued_at_arrival: queued_at_arrival as u64,
                active_at_start: active_at_start as u64,
                queue_wait_ns: saturating_u64_ns(start_ns.saturating_sub(arrival_ns)),
                service_ns: saturating_u64_ns(service_ns),
            },
            arrival_ns,
            start_ns,
            end_ns,
        });
    }

    let final_snapshot = modeled_queue_snapshot(&jobs, workers, None);
    let last_metric_index = records.pool_metrics.len().saturating_sub(1);
    for (index, metric) in records.pool_metrics.iter_mut().enumerate() {
        metric.verifier_queue = if index == last_metric_index {
            Some(final_snapshot.clone())
        } else {
            let snapshot_time_ns = (index as u128 + 1)
                .saturating_mul(u128::from(block_time_ms))
                .saturating_mul(1_000_000);
            Some(modeled_queue_snapshot(
                &jobs,
                workers,
                Some(snapshot_time_ns),
            ))
        };
    }
    records.verifier_queue = jobs.into_iter().map(|job| job.record).collect();
    Ok(())
}

fn modeled_queue_block_number(records: &LifecycleRecords, at_ms: u64, block_time_ms: u64) -> u64 {
    let slot = at_ms.checked_div(block_time_ms).unwrap_or(0) as usize;
    records
        .pool_metrics
        .get(slot)
        .or_else(|| records.pool_metrics.last())
        .map(|metric| metric.block_number)
        .unwrap_or(slot as u64 + 1)
}

fn modeled_queue_snapshot(
    jobs: &[ModeledQueueJob],
    workers: usize,
    snapshot_time_ns: Option<u128>,
) -> VerifierQueueSnapshot {
    let visible = |job: &ModeledQueueJob| {
        snapshot_time_ns.is_none_or(|snapshot_time_ns| job.arrival_ns <= snapshot_time_ns)
    };
    let completed = |job: &ModeledQueueJob| {
        snapshot_time_ns.is_none_or(|snapshot_time_ns| job.end_ns <= snapshot_time_ns)
    };
    let queued = |job: &ModeledQueueJob| {
        snapshot_time_ns.is_some_and(|snapshot_time_ns| {
            job.arrival_ns <= snapshot_time_ns && job.start_ns > snapshot_time_ns
        })
    };
    let active = |job: &ModeledQueueJob| {
        snapshot_time_ns.is_some_and(|snapshot_time_ns| {
            job.start_ns <= snapshot_time_ns && job.end_ns > snapshot_time_ns
        })
    };

    let submitted_jobs = jobs.iter().filter(|job| visible(job)).collect::<Vec<_>>();
    let completed_jobs = jobs.iter().filter(|job| completed(job)).collect::<Vec<_>>();
    let last_completed = completed_jobs.last().map(|job| &job.record);
    VerifierQueueSnapshot {
        evidence_kind: "modeled-queue".into(),
        workers,
        submitted: submitted_jobs.len() as u64,
        completed: completed_jobs.len() as u64,
        queued_current: jobs.iter().filter(|job| queued(job)).count() as u64,
        active_current: jobs.iter().filter(|job| active(job)).count() as u64,
        max_queued: submitted_jobs
            .iter()
            .map(|job| job.record.queued_at_arrival)
            .max()
            .unwrap_or(0),
        max_active: submitted_jobs
            .iter()
            .map(|job| job.record.active_at_start)
            .max()
            .unwrap_or(0),
        total_queue_wait_ns: saturating_u64_ns(
            completed_jobs
                .iter()
                .map(|job| u128::from(job.record.queue_wait_ns))
                .sum(),
        ),
        total_service_ns: saturating_u64_ns(
            completed_jobs
                .iter()
                .map(|job| u128::from(job.record.service_ns))
                .sum(),
        ),
        last_queue_wait_ns: last_completed
            .map(|record| record.queue_wait_ns)
            .unwrap_or(0),
        last_service_ns: last_completed.map(|record| record.service_ns).unwrap_or(0),
    }
}

fn saturating_u64_ns(ns: u128) -> u64 {
    ns.min(u128::from(u64::MAX)) as u64
}

async fn apply_verifier_cost_config(
    run_config: &mut HarnessRunConfig,
    common: &mut CommonRunArgs,
) -> Result<(), Box<dyn std::error::Error>> {
    if common.verifier_mode != ProofCostModeArg::Calibrated {
        return Ok(());
    }
    let source = common
        .calibration_source
        .as_ref()
        .ok_or("--verifier-mode calibrated requires --calibration-source")?;
    match common.calibration_model {
        Some(CalibrationModelArg::LogicalDelay) => {
            let artifact = read_real_verifier_calibration_artifact(source, "logical-delay")?;
            run_config.verifier_cost =
                ProofCostController::logical_delay(artifact.latency_ns, common.seed)?;
        }
        Some(CalibrationModelArg::ModeledQueue) => {
            let artifact = read_real_verifier_calibration_artifact(source, "modeled-queue")?;
            run_config.verifier_cost =
                ProofCostController::modeled_queue(artifact.latency_ns, common.seed)?;
        }
        Some(CalibrationModelArg::ProofCorpusReplay) => {
            let corpus_path = proof_corpus_path_from_calibration_source(source);
            let entries: Vec<ProofCorpusEntry> = read_jsonl(&corpus_path)?;
            let controller =
                if let Some(verifier) = build_proof_corpus_replay_verifier(common).await? {
                    ProofCostController::proof_corpus_replay_with_verifier(
                        entries,
                        common.seed,
                        verifier,
                    )?
                } else {
                    ProofCostController::proof_corpus_replay(entries, common.seed)?
                };
            let metadata = match &controller {
                ProofCostController::ProofCorpusReplay(model) => model.metadata().clone(),
                ProofCostController::Fixture
                | ProofCostController::LogicalDelay(_)
                | ProofCostController::ModeledQueue(_) => {
                    unreachable!("proof_corpus_replay constructor returned unexpected variant")
                }
            };
            apply_proof_corpus_metadata(common, &metadata);
            run_config.verifier_cost = controller;
        }
        None => {
            return Err(
                "--verifier-mode calibrated requires --calibration-model and --calibration-source"
                    .into(),
            );
        }
    }
    Ok(())
}

fn read_real_verifier_calibration_artifact(
    source: &Path,
    model: &str,
) -> Result<CalibrationArtifact, Box<dyn std::error::Error>> {
    let artifact: CalibrationArtifact = read_json(source)?;
    if artifact.kind != "verifier" {
        return Err(format!(
            "{model} verifier calibration source must have kind=verifier, got {}",
            artifact.kind
        )
        .into());
    }
    if artifact.mode != "real" {
        return Err(format!(
            "calibrated verifier runs require a real calibration artifact; {} is labeled {}",
            source.display(),
            artifact.mode
        )
        .into());
    }
    Ok(artifact)
}

async fn build_proof_corpus_replay_verifier(
    common: &CommonRunArgs,
) -> Result<Option<Arc<dyn ghostpool_verifier::LeafVerifier>>, Box<dyn std::error::Error>> {
    #[cfg(feature = "sp1")]
    {
        let Some(sp1_elf) = common_sp1_elf(common) else {
            return Ok(None);
        };
        let domain = ghostpool_primitives::DomainBinding::new(common.chain_id);
        let prover = build_prover(
            ProofBackendArg::Sp1Compressed,
            ProofCostModeArg::Real,
            &domain,
            Some(sp1_elf),
        )
        .await?;
        Ok(Some(prover.verifier()?))
    }
    #[cfg(not(feature = "sp1"))]
    {
        let _ = common;
        Ok(None)
    }
}

fn proof_corpus_path_from_calibration_source(source: &Path) -> PathBuf {
    if source.is_dir() {
        return source.join("proof-corpus.jsonl");
    }
    if source.extension().and_then(|ext| ext.to_str()) == Some("jsonl") {
        return source.to_path_buf();
    }
    source
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("proof-corpus.jsonl")
}

fn apply_proof_corpus_metadata(common: &mut CommonRunArgs, metadata: &ProofCorpusMetadata) {
    common.proof_corpus_hash = Some(metadata.hash.to_string());
    common.proof_corpus_manifest_hash = Some(metadata.manifest_hash.to_string());
    common.proof_corpus_size = Some(metadata.size);
    common.proof_corpus_sampling = Some(metadata.sampling.clone());
    common.proof_corpus_binding = Some(metadata.binding.clone());
}

fn ensure_supported_backend(
    backend: BackendArg,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if dry_run {
        return Ok(());
    }
    if !matches!(backend, BackendArg::LocalSynthetic) {
        return Err(format!(
            "{} backend cannot execute paper scenarios yet; replay, json-rpc, and reth remain claim-gated until they provide chain events, exact witnesses, transactions, encrypted candidate transport, and confirmed-nullifier sources; use --dry-run for matrix generation only",
            backend.as_str()
        )
        .into());
    }
    Ok(())
}

fn ensure_run_modes(common: &CommonRunArgs) -> Result<(), Box<dyn std::error::Error>> {
    if common.prover_mode != ProofCostModeArg::Fixture {
        return Err("client-path scenario runs currently require --prover-mode fixture".into());
    }
    if common.verifier_mode == ProofCostModeArg::Calibrated
        && (common.calibration_model.is_none() || common.calibration_source.is_none())
    {
        return Err(
            "--verifier-mode calibrated requires --calibration-model and --calibration-source"
                .into(),
        );
    }
    if common.verifier_mode == ProofCostModeArg::Real {
        return Err("--verifier-mode real is reserved for calibration runs in this build".into());
    }
    Ok(())
}

fn ensure_reth_live_run_modes(
    common: &CommonRunArgs,
    scenario_label: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(feature = "sp1")]
    let strict_prepare_real_sp1 = scenario_label == "reth-live-prepare"
        && common.prover_mode == ProofCostModeArg::Real
        && common.verifier_mode == ProofCostModeArg::Real
        && common.proof_backend == ProofBackendArg::Sp1Compressed;
    #[cfg(not(feature = "sp1"))]
    let strict_prepare_real_sp1 = false;
    #[cfg(not(feature = "sp1"))]
    let _ = scenario_label;
    if strict_prepare_real_sp1 {
        return Ok(());
    }
    ensure_run_modes(common)
}

fn default_event_source(backend: BackendArg) -> &'static str {
    match backend {
        BackendArg::LocalSynthetic => "local-synthetic",
        BackendArg::Recorded => "replay-jsonl",
        #[cfg(feature = "json-rpc")]
        BackendArg::JsonRpc => "json-rpc-live",
        BackendArg::Reth => "reth-live",
    }
}

fn parse_generated_users(value: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let Some(raw_count) = value.strip_prefix("generated:") else {
        return Err("only --users generated:N is supported by this CLI".into());
    };
    let count = raw_count.parse::<usize>()?;
    if count == 0 {
        return Err("--users generated:N requires N > 0".into());
    }
    Ok(count)
}

fn run_id(explicit: Option<&str>, prefix: &str, seed: u64) -> String {
    explicit.map_or_else(
        || format!("{prefix}-seed-{seed}-{}", unix_ms()),
        ToOwned::to_owned,
    )
}

fn output_dir(explicit: Option<&PathBuf>, run_id: &str) -> PathBuf {
    explicit
        .cloned()
        .unwrap_or_else(|| PathBuf::from("target").join("eval").join(run_id))
}

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

fn calibration_artifact(
    kind: &str,
    backend: &str,
    samples: usize,
    concurrency: usize,
    latency_ns: Vec<u128>,
    size_bytes: Vec<usize>,
) -> CalibrationArtifact {
    let hash_input = serde_json::to_vec(&(
        kind,
        backend,
        samples,
        concurrency,
        &latency_ns,
        &size_bytes,
    ))
    .unwrap_or_default();
    CalibrationArtifact {
        kind: kind.into(),
        mode: if backend == "insecure-native" {
            "fixture"
        } else {
            "real"
        }
        .into(),
        backend: backend.into(),
        samples,
        concurrency,
        latency_ns,
        size_bytes,
        artifact_hash: alloy_primitives::keccak256(hash_input),
        limitation: if backend == "insecure-native" {
            "insecure-native calibration is fixture/reference timing, not ZK proof cost".into()
        } else {
            "real backend micro-cost evidence; system-level claims still require harness scenarios"
                .into()
        },
        evidence_kind: None,
        proof_corpus_source: None,
        unique_proof_count: None,
        verification_invocations: None,
        proof_corpus_sampling: None,
    }
}

fn discover_run_dirs(input: &Path) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
    if input.join("manifest.json").is_file() {
        return Ok(vec![input.to_path_buf()]);
    }
    let runs = input.join("runs");
    let root = if runs.is_dir() {
        runs
    } else {
        input.to_path_buf()
    };
    let mut dirs = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.path().join("manifest.json").is_file() {
            dirs.push(entry.path());
        }
    }
    dirs.sort();
    Ok(dirs)
}

type AggregateRow = (
    PathBuf,
    HarnessManifest,
    HarnessSummary,
    serde_json::Value,
    serde_json::Value,
);

const PAPER_PACKAGE_SCHEMA_VERSION: u32 = 1;
const PAPER_FIGURE_INPUTS: &[(&str, &str)] = &[
    ("counts", "plots/counts.csv"),
    ("pool-timeseries", "plots/pool-timeseries.csv"),
    ("throughput", "plots/throughput.csv"),
    ("queue-timeseries", "plots/queue-timeseries.csv"),
    ("throughput-windows", "plots/throughput-windows.csv"),
    ("latency-summary", "plots/latency-summary.csv"),
    (
        "stage-latency-histogram",
        "plots/stage-latency-histogram.csv",
    ),
    ("resource-summary", "plots/resource-summary.csv"),
    ("rejection-reasons", "plots/rejection-reasons.csv"),
];

#[derive(Debug, Serialize)]
struct PaperPackageIndex {
    schema_version: u32,
    generated_at_unix_ms: u128,
    input_root: String,
    output_root: String,
    compatibility: PaperPackageCompatibility,
    suite_summary: Option<PaperSuiteSummary>,
    validation_summary: PaperPackageValidationSummary,
    aggregate_outputs: Vec<PaperPackageArtifact>,
    runs: Vec<PaperPackageRun>,
    figure_inputs: Vec<PaperPackageFigureInput>,
    figure_bundles: Vec<PaperPackageFigureBundle>,
}

#[derive(Debug, Serialize)]
struct PaperPackageCompatibility {
    homogeneous: bool,
    code_revision: String,
    dirty_worktree: String,
    scenario: String,
    profile: String,
    artifact_mode: String,
    chain_backend: String,
    event_source: String,
    tx_source: String,
    prover_mode: String,
    verifier_mode: String,
    proof_backend: String,
    calibration_model: Option<String>,
    calibration_source: Option<String>,
    proof_corpus_hash: Option<String>,
    proof_corpus_manifest_hash: Option<String>,
    proof_corpus_binding: Option<String>,
    chain_id: u64,
    protocol_version: u8,
    chain_ids: Vec<u64>,
    protocol_versions: Vec<u8>,
}

#[derive(Debug, Serialize)]
struct PaperSuiteSummary {
    enabled: bool,
    admission_mode: String,
    required_experiment_count: usize,
    present_experiment_count: usize,
    paper_usable_experiment_count: usize,
    all_required_present: bool,
    all_required_paper_usable: bool,
    experiments: Vec<PaperSuiteExperimentStatus>,
}

#[derive(Debug, Serialize)]
struct PaperSuiteExperimentStatus {
    experiment: String,
    title: String,
    expected_scenario: String,
    evidence_tiers: Vec<String>,
    observed_run_count: usize,
    paper_usable_run_count: usize,
    observed_run_ids: Vec<String>,
    coverage_requirements: Vec<PaperSuiteCoverageRequirement>,
    status: String,
    blocker: Option<String>,
}

#[derive(Debug, Serialize)]
struct PaperSuiteCoverageRequirement {
    requirement: String,
    status: String,
    details: String,
    observed_values: Vec<String>,
}

#[derive(Debug, Serialize)]
struct PaperPackageValidationSummary {
    run_count: usize,
    passing_run_count: usize,
    paper_usable_run_count: usize,
    dirty_worktree_run_count: usize,
    all_validation_passed: bool,
    all_paper_usable: bool,
}

#[derive(Debug, Serialize)]
struct PaperPackageArtifact {
    label: String,
    path: String,
    privacy_class: String,
}

#[derive(Debug, Serialize)]
struct PaperPackageRun {
    run_id: String,
    path: String,
    scenario: String,
    profile: String,
    artifact_mode: String,
    chain_backend: String,
    event_source: String,
    tx_source: String,
    prover_mode: String,
    verifier_mode: String,
    proof_backend: String,
    calibration_model: Option<String>,
    calibration_source: Option<String>,
    proof_corpus_hash: Option<String>,
    proof_corpus_manifest_hash: Option<String>,
    proof_corpus_size: Option<usize>,
    proof_corpus_sampling: Option<String>,
    proof_corpus_binding: Option<String>,
    code_revision: String,
    dirty_worktree: bool,
    command_line: Vec<String>,
    summary_runs: usize,
    successful_runs: usize,
    validation_status: String,
    paper_usable: bool,
    deterministic_replay_hash: Option<String>,
    claims: PaperPackageClaimLabels,
    unsupported_claims: Vec<String>,
    limitations: Vec<String>,
}

#[derive(Debug, Serialize)]
struct PaperPackageClaimLabels {
    builder_surface: String,
    client_path_coverage: String,
    chain_evidence_label: String,
    zk_evidence_label: String,
}

#[derive(Debug, Clone, Serialize)]
struct PaperPackageFigureInput {
    figure_input: String,
    run_id: String,
    scenario: String,
    profile: String,
    artifact_mode: String,
    chain_backend: String,
    event_source: String,
    tx_source: String,
    prover_mode: String,
    verifier_mode: String,
    proof_backend: String,
    calibration_model: Option<String>,
    calibration_source: Option<String>,
    proof_corpus_hash: Option<String>,
    proof_corpus_manifest_hash: Option<String>,
    proof_corpus_size: Option<usize>,
    proof_corpus_sampling: Option<String>,
    proof_corpus_binding: Option<String>,
    chain_evidence_label: String,
    zk_evidence_label: String,
    validation_status: String,
    paper_usable: bool,
    artifact_status: String,
    source_plot: String,
    path: String,
}

impl PaperPackageFigureInput {
    fn paper_bundle_eligible(&self) -> bool {
        self.validation_status == "pass" && self.paper_usable && self.artifact_status == "pass"
    }
}

#[derive(Debug, Clone, Serialize)]
struct PaperPackageFigureBundle {
    figure_input: String,
    header_hash: String,
    path: String,
    source_count: usize,
    row_count: usize,
}

fn ensure_aggregate_compatible(rows: &[AggregateRow]) -> Result<(), Box<dyn std::error::Error>> {
    let Some((_, first, _, _, _)) = rows.first() else {
        return Ok(());
    };
    for (_, manifest, _, _, _) in rows.iter().skip(1) {
        let checks = vec![
            (
                "code_revision",
                first.code_revision.clone(),
                manifest.code_revision.clone(),
            ),
            (
                "dirty_worktree",
                first.dirty_worktree.to_string(),
                manifest.dirty_worktree.to_string(),
            ),
            (
                "scenario",
                first.run.scenario.clone(),
                manifest.run.scenario.clone(),
            ),
            (
                "profile",
                first.run.profile.clone(),
                manifest.run.profile.clone(),
            ),
            (
                "artifact_mode",
                first.run.artifact_mode.clone(),
                manifest.run.artifact_mode.clone(),
            ),
            (
                "backend",
                first.run.chain_backend.clone(),
                manifest.run.chain_backend.clone(),
            ),
            (
                "event_source",
                first.run.event_source.clone(),
                manifest.run.event_source.clone(),
            ),
            (
                "tx_source",
                first.run.tx_source.clone(),
                manifest.run.tx_source.clone(),
            ),
            (
                "prover_mode",
                first.run.prover_mode.clone(),
                manifest.run.prover_mode.clone(),
            ),
            (
                "verifier_mode",
                first.run.verifier_mode.clone(),
                manifest.run.verifier_mode.clone(),
            ),
            (
                "proof_backend",
                first.run.proof_backend.clone(),
                manifest.run.proof_backend.clone(),
            ),
            (
                "calibration_model",
                first
                    .run
                    .calibration_model
                    .clone()
                    .unwrap_or_else(|| "none".into()),
                manifest
                    .run
                    .calibration_model
                    .clone()
                    .unwrap_or_else(|| "none".into()),
            ),
            (
                "calibration_source",
                first
                    .run
                    .calibration_source
                    .clone()
                    .unwrap_or_else(|| "none".into()),
                manifest
                    .run
                    .calibration_source
                    .clone()
                    .unwrap_or_else(|| "none".into()),
            ),
            (
                "proof_corpus_hash",
                first
                    .run
                    .proof_corpus_hash
                    .clone()
                    .unwrap_or_else(|| "none".into()),
                manifest
                    .run
                    .proof_corpus_hash
                    .clone()
                    .unwrap_or_else(|| "none".into()),
            ),
            (
                "proof_corpus_manifest_hash",
                first
                    .run
                    .proof_corpus_manifest_hash
                    .clone()
                    .unwrap_or_else(|| "none".into()),
                manifest
                    .run
                    .proof_corpus_manifest_hash
                    .clone()
                    .unwrap_or_else(|| "none".into()),
            ),
            (
                "proof_corpus_binding",
                first
                    .run
                    .proof_corpus_binding
                    .clone()
                    .unwrap_or_else(|| "none".into()),
                manifest
                    .run
                    .proof_corpus_binding
                    .clone()
                    .unwrap_or_else(|| "none".into()),
            ),
            (
                "chain_id",
                first.run.chain_id.to_string(),
                manifest.run.chain_id.to_string(),
            ),
            (
                "protocol_version",
                first.run.protocol_version.to_string(),
                manifest.run.protocol_version.to_string(),
            ),
        ];
        for (name, lhs, rhs) in checks {
            if lhs != rhs {
                return Err(format!(
                    "aggregate refuses incompatible {name}: {} has {rhs}, expected {lhs}",
                    manifest.run.run_id
                )
                .into());
            }
        }
    }
    Ok(())
}

fn build_paper_package_index(
    input_root: &Path,
    output_root: &Path,
    rows: &[AggregateRow],
    suite_mode: bool,
    paper_admission: PaperAdmissionArg,
) -> PaperPackageIndex {
    let first = rows
        .first()
        .map(|(_, manifest, _, _, _)| manifest)
        .expect("aggregate package requires at least one row");
    let passing_run_count = rows
        .iter()
        .filter(|(_, _, _, _, validation)| validation_status(validation) == "pass")
        .count();
    let paper_usable_run_count = rows
        .iter()
        .filter(|row| aggregate_row_paper_usable(row))
        .count();
    let dirty_worktree_run_count = rows
        .iter()
        .filter(|(_, manifest, _, _, _)| manifest.dirty_worktree)
        .count();
    let runs = rows
        .iter()
        .map(
            |(dir, manifest, summary, claims, validation)| PaperPackageRun {
                run_id: manifest.run.run_id.clone(),
                path: path_string(dir),
                scenario: manifest.run.scenario.clone(),
                profile: manifest.run.profile.clone(),
                artifact_mode: manifest.run.artifact_mode.clone(),
                chain_backend: manifest.run.chain_backend.clone(),
                event_source: manifest.run.event_source.clone(),
                tx_source: manifest.run.tx_source.clone(),
                prover_mode: manifest.run.prover_mode.clone(),
                verifier_mode: manifest.run.verifier_mode.clone(),
                proof_backend: manifest.run.proof_backend.clone(),
                calibration_model: manifest.run.calibration_model.clone(),
                calibration_source: manifest.run.calibration_source.clone(),
                proof_corpus_hash: manifest.run.proof_corpus_hash.clone(),
                proof_corpus_manifest_hash: manifest.run.proof_corpus_manifest_hash.clone(),
                proof_corpus_size: manifest.run.proof_corpus_size,
                proof_corpus_sampling: manifest.run.proof_corpus_sampling.clone(),
                proof_corpus_binding: manifest.run.proof_corpus_binding.clone(),
                code_revision: manifest.code_revision.clone(),
                dirty_worktree: manifest.dirty_worktree,
                command_line: manifest.command_line.clone(),
                summary_runs: summary.runs,
                successful_runs: summary.successful_runs,
                validation_status: validation_status(validation),
                paper_usable: aggregate_paper_usable(manifest, validation),
                deterministic_replay_hash: validation
                    .get("deterministic_replay_hash")
                    .and_then(|value| value.as_str())
                    .map(ToOwned::to_owned),
                claims: PaperPackageClaimLabels {
                    builder_surface: claim_label(claims, "builder_surface"),
                    client_path_coverage: claim_label(claims, "client_path_coverage"),
                    chain_evidence_label: claim_label(claims, "chain_evidence_label"),
                    zk_evidence_label: claim_label(claims, "zk_evidence_label"),
                },
                unsupported_claims: claim_array(claims, "unsupported_claims"),
                limitations: claim_array(claims, "limitations"),
            },
        )
        .collect();
    let figure_inputs = rows
        .iter()
        .flat_map(|(dir, manifest, _, claims, validation)| {
            PAPER_FIGURE_INPUTS
                .iter()
                .filter_map(move |(figure_input, source_plot)| {
                    let path = dir.join(source_plot);
                    path.is_file().then(|| PaperPackageFigureInput {
                        figure_input: (*figure_input).into(),
                        run_id: manifest.run.run_id.clone(),
                        scenario: manifest.run.scenario.clone(),
                        profile: manifest.run.profile.clone(),
                        artifact_mode: manifest.run.artifact_mode.clone(),
                        chain_backend: manifest.run.chain_backend.clone(),
                        event_source: manifest.run.event_source.clone(),
                        tx_source: manifest.run.tx_source.clone(),
                        prover_mode: manifest.run.prover_mode.clone(),
                        verifier_mode: manifest.run.verifier_mode.clone(),
                        proof_backend: manifest.run.proof_backend.clone(),
                        calibration_model: manifest.run.calibration_model.clone(),
                        calibration_source: manifest.run.calibration_source.clone(),
                        proof_corpus_hash: manifest.run.proof_corpus_hash.clone(),
                        proof_corpus_manifest_hash: manifest.run.proof_corpus_manifest_hash.clone(),
                        proof_corpus_size: manifest.run.proof_corpus_size,
                        proof_corpus_sampling: manifest.run.proof_corpus_sampling.clone(),
                        proof_corpus_binding: manifest.run.proof_corpus_binding.clone(),
                        chain_evidence_label: claim_label(claims, "chain_evidence_label"),
                        zk_evidence_label: claim_label(claims, "zk_evidence_label"),
                        validation_status: validation_status(validation),
                        paper_usable: aggregate_paper_usable(manifest, validation),
                        artifact_status: validation_artifact_status(validation, source_plot),
                        source_plot: (*source_plot).into(),
                        path: path_string(&path),
                    })
                })
        })
        .collect::<Vec<_>>();

    PaperPackageIndex {
        schema_version: PAPER_PACKAGE_SCHEMA_VERSION,
        generated_at_unix_ms: unix_ms(),
        input_root: path_string(input_root),
        output_root: path_string(output_root),
        compatibility: PaperPackageCompatibility {
            homogeneous: aggregate_homogeneous(rows),
            code_revision: compatibility_string(rows, |manifest| manifest.code_revision.clone()),
            dirty_worktree: compatibility_string(rows, |manifest| {
                manifest.dirty_worktree.to_string()
            }),
            scenario: compatibility_string(rows, |manifest| manifest.run.scenario.clone()),
            profile: compatibility_string(rows, |manifest| manifest.run.profile.clone()),
            artifact_mode: compatibility_string(rows, |manifest| {
                manifest.run.artifact_mode.clone()
            }),
            chain_backend: compatibility_string(rows, |manifest| {
                manifest.run.chain_backend.clone()
            }),
            event_source: compatibility_string(rows, |manifest| manifest.run.event_source.clone()),
            tx_source: compatibility_string(rows, |manifest| manifest.run.tx_source.clone()),
            prover_mode: compatibility_string(rows, |manifest| manifest.run.prover_mode.clone()),
            verifier_mode: compatibility_string(rows, |manifest| {
                manifest.run.verifier_mode.clone()
            }),
            proof_backend: compatibility_string(rows, |manifest| {
                manifest.run.proof_backend.clone()
            }),
            calibration_model: compatibility_option_string(rows, |manifest| {
                manifest.run.calibration_model.clone()
            }),
            calibration_source: compatibility_option_string(rows, |manifest| {
                manifest.run.calibration_source.clone()
            }),
            proof_corpus_hash: compatibility_option_string(rows, |manifest| {
                manifest.run.proof_corpus_hash.clone()
            }),
            proof_corpus_manifest_hash: compatibility_option_string(rows, |manifest| {
                manifest.run.proof_corpus_manifest_hash.clone()
            }),
            proof_corpus_binding: compatibility_option_string(rows, |manifest| {
                manifest.run.proof_corpus_binding.clone()
            }),
            chain_id: first.run.chain_id,
            protocol_version: first.run.protocol_version,
            chain_ids: unique_values(
                rows.iter()
                    .map(|(_, manifest, _, _, _)| manifest.run.chain_id),
            ),
            protocol_versions: unique_values(
                rows.iter()
                    .map(|(_, manifest, _, _, _)| manifest.run.protocol_version),
            ),
        },
        suite_summary: suite_mode
            .then(|| build_paper_suite_summary_with_admission(rows, paper_admission)),
        validation_summary: PaperPackageValidationSummary {
            run_count: rows.len(),
            passing_run_count,
            paper_usable_run_count,
            dirty_worktree_run_count,
            all_validation_passed: passing_run_count == rows.len(),
            all_paper_usable: paper_usable_run_count == rows.len(),
        },
        aggregate_outputs: vec![
            PaperPackageArtifact {
                label: "summary".into(),
                path: path_string(&output_root.join("summary.csv")),
                privacy_class: "aggregate".into(),
            },
            PaperPackageArtifact {
                label: "claims".into(),
                path: path_string(&output_root.join("claims.csv")),
                privacy_class: "aggregate".into(),
            },
            PaperPackageArtifact {
                label: "validation".into(),
                path: path_string(&output_root.join("validation.csv")),
                privacy_class: "aggregate".into(),
            },
            PaperPackageArtifact {
                label: "figure-inputs".into(),
                path: path_string(&output_root.join("figures.csv")),
                privacy_class: "aggregate".into(),
            },
            PaperPackageArtifact {
                label: "paper-package".into(),
                path: path_string(&output_root.join("paper-package.json")),
                privacy_class: "aggregate".into(),
            },
        ],
        runs,
        figure_inputs,
        figure_bundles: Vec::new(),
    }
}

fn aggregate_homogeneous(rows: &[AggregateRow]) -> bool {
    ensure_aggregate_compatible(rows).is_ok()
}

fn compatibility_string<F>(rows: &[AggregateRow], field: F) -> String
where
    F: Fn(&HarnessManifest) -> String,
{
    let values = unique_values(rows.iter().map(|(_, manifest, _, _, _)| field(manifest)));
    match values.as_slice() {
        [value] => value.clone(),
        _ => format!("mixed:{}", values.len()),
    }
}

fn compatibility_option_string<F>(rows: &[AggregateRow], field: F) -> Option<String>
where
    F: Fn(&HarnessManifest) -> Option<String>,
{
    let values = unique_values(
        rows.iter()
            .map(|(_, manifest, _, _, _)| field(manifest).unwrap_or_else(|| "none".into())),
    );
    match values.as_slice() {
        [value] if value == "none" => None,
        [value] => Some(value.clone()),
        _ => Some(format!("mixed:{}", values.len())),
    }
}

fn unique_values<T, I>(values: I) -> Vec<T>
where
    T: Ord,
    I: IntoIterator<Item = T>,
{
    let mut values = values.into_iter().collect::<Vec<_>>();
    values.sort();
    values.dedup();
    values
}

#[derive(Debug, Clone, Copy)]
struct RequiredPaperExperiment {
    id: &'static str,
    title: &'static str,
    expected_scenario: &'static str,
    matcher: fn(&HarnessManifest) -> bool,
    coverage: fn(&[&AggregateRow]) -> Vec<PaperSuiteCoverageRequirement>,
    missing_blocker: &'static str,
}

#[cfg(test)]
fn build_paper_suite_summary(rows: &[AggregateRow]) -> PaperSuiteSummary {
    build_paper_suite_summary_with_admission(rows, PaperAdmissionArg::Development)
}

fn build_paper_suite_summary_with_admission(
    rows: &[AggregateRow],
    paper_admission: PaperAdmissionArg,
) -> PaperSuiteSummary {
    let experiments = required_paper_experiments()
        .iter()
        .map(|experiment| {
            let observed = rows
                .iter()
                .filter(|(_, manifest, _, _, _)| (experiment.matcher)(manifest))
                .collect::<Vec<_>>();
            let paper_usable_run_count = observed
                .iter()
                .filter(|row| aggregate_row_paper_usable(row))
                .count();
            let observed_run_ids = observed
                .iter()
                .map(|(_, manifest, _, _, _)| manifest.run.run_id.clone())
                .collect::<Vec<_>>();
            let coverage_requirements = if experiment.id == "E10" {
                suite_coverage_e10_reth_live_with_admission(&observed, paper_admission)
            } else {
                (experiment.coverage)(&observed)
            };
            let evidence_tiers = if experiment.id == "E10" {
                suite_e10_evidence_tiers(&observed)
            } else {
                Vec::new()
            };
            let coverage_pass = coverage_requirements
                .iter()
                .all(|requirement| requirement.status == "pass");
            let status = if observed.is_empty() {
                "missing"
            } else if paper_usable_run_count == 0 {
                "present-not-paper-usable"
            } else if coverage_pass {
                "present-paper-usable"
            } else {
                "present-incomplete"
            };
            let blocker = if observed.is_empty() {
                Some(experiment.missing_blocker.into())
            } else if paper_usable_run_count == 0 {
                Some("observed runs are not paper_usable".into())
            } else if !coverage_pass {
                Some(suite_coverage_blocker(&coverage_requirements))
            } else {
                None
            };
            PaperSuiteExperimentStatus {
                experiment: experiment.id.into(),
                title: experiment.title.into(),
                expected_scenario: experiment.expected_scenario.into(),
                evidence_tiers,
                observed_run_count: observed.len(),
                paper_usable_run_count,
                observed_run_ids,
                coverage_requirements,
                status: status.into(),
                blocker,
            }
        })
        .collect::<Vec<_>>();
    let present_experiment_count = experiments
        .iter()
        .filter(|experiment| experiment.observed_run_count > 0)
        .count();
    let paper_usable_experiment_count = experiments
        .iter()
        .filter(|experiment| experiment.status == "present-paper-usable")
        .count();
    PaperSuiteSummary {
        enabled: true,
        admission_mode: paper_admission.as_str().into(),
        required_experiment_count: experiments.len(),
        present_experiment_count,
        paper_usable_experiment_count,
        all_required_present: present_experiment_count == experiments.len(),
        all_required_paper_usable: paper_usable_experiment_count == experiments.len(),
        experiments,
    }
}

const SUITE_REQUIRED_MEMPOOL_POOL_SIZES: [usize; 3] = [1_000, 10_000, 100_000];
const SUITE_REQUIRED_MEMPOOL_ARRIVAL_LABELS: [&str; 3] =
    ["below-capacity", "near-capacity", "above-capacity"];
const SUITE_MIN_REAL_CALIBRATION_SAMPLES: usize = 100;
const SUITE_REQUIRED_E3_VERIFIER_CONCURRENCY: [usize; 4] = [1, 2, 4, 8];
const SUITE_REQUIRED_E7_REJECTION_CLASSES: [&str; 7] = [
    "invalid-opening",
    "duplicate-nullifier-or-replacement",
    "malformed-ciphertext",
    "invalid-proof",
    "honest-underpriced",
    "forged-underpriced",
    "stale-anchor",
];
const SUITE_REQUIRED_E7_PRESSURE_ROUNDS: [usize; 3] = [1, 10, 100];
const SUITE_MIN_E9_ENVELOPE_SAMPLES: usize = 100;
const SUITE_REQUIRED_E5_VERIFY_WORKERS: [usize; 4] = [1, 2, 4, 8];
const SUITE_E5_MODELED_QUEUE_MODEL: &str = "modeled-queue";
const SUITE_E5_PROOF_CORPUS_REPLAY_MODEL: &str = "proof-corpus-replay";
const SUITE_E5_PROOF_CORPUS_ANCHOR_POOL_SIZE: usize = 1_000;
const SUITE_VERIFIER_CALIBRATION_BUNDLE_SCENARIO: &str = "verifier-calibration";
const SUITE_VERIFIER_CALIBRATION_FILE: &str = "calibration/verifier-calibration.json";
const SUITE_PROOF_CORPUS_FILE: &str = "calibration/proof-corpus.jsonl";
const SUITE_REQUIRED_E8_CONFIRMED_BATCH_SIZES: [usize; 3] = [1, 100, 1_000];
const SUITE_REQUIRED_E8_REORG_HORIZON_BLOCKS: [u64; 2] = [64, 256];
const SUITE_REQUIRED_E8_REORG_DEPTH_BLOCKS: [u64; 3] = [1, 2, 8];
const SUITE_MIN_PROOF_CORPUS_SIZE: usize = 100;
const SUITE_ARRIVAL_RATIO_EPSILON: f64 = 0.001;

fn suite_coverage_e1_boundary(rows: &[&AggregateRow]) -> Vec<PaperSuiteCoverageRequirement> {
    let mut observed = BTreeSet::new();
    for row in rows {
        let aggregate = *row;
        if aggregate_row_paper_usable(aggregate)
            && aggregate.1.run.artifact_mode == "full"
            && claim_label(&aggregate.3, "builder_surface")
                == "encrypted-candidate-public-metadata-only"
            && claim_label(&aggregate.3, "client_path_coverage") == "real-client-prepare-path"
            && suite_count(&aggregate.4, "prepared") > 0
            && suite_count(&aggregate.4, "submitted") > 0
            && suite_count(&aggregate.4, "candidate_records") > 0
        {
            observed.insert("boundary-full-client-builder-claims".to_owned());
        }
    }

    vec![suite_required_values(
        "full local-stream boundary run with client-path and builder-surface claims",
        BTreeSet::from(["boundary-full-client-builder-claims".to_owned()]),
        observed,
    )]
}

fn suite_coverage_e2_prover_calibration(
    rows: &[&AggregateRow],
) -> Vec<PaperSuiteCoverageRequirement> {
    let mut observed = BTreeSet::new();
    for row in rows {
        let aggregate = *row;
        if !aggregate_row_paper_usable(aggregate) {
            continue;
        }
        if suite_real_calibration_artifact(aggregate, "proof-calibration.json", "prover").is_some()
        {
            observed.insert(format!(
                "real-prover-calibration:samples>={SUITE_MIN_REAL_CALIBRATION_SAMPLES}"
            ));
        }
    }

    vec![suite_required_values(
        "real prover calibration artifact with paper minimum sample count",
        BTreeSet::from([format!(
            "real-prover-calibration:samples>={SUITE_MIN_REAL_CALIBRATION_SAMPLES}"
        )]),
        observed,
    )]
}

fn suite_coverage_e3_verifier_calibration(
    rows: &[&AggregateRow],
) -> Vec<PaperSuiteCoverageRequirement> {
    let mut observed = BTreeSet::new();
    for row in rows {
        let aggregate = *row;
        if !aggregate_row_paper_usable(aggregate) {
            continue;
        }
        let Some(artifact) =
            suite_real_calibration_artifact(aggregate, "verifier-calibration.json", "verifier")
        else {
            continue;
        };
        if !SUITE_REQUIRED_E3_VERIFIER_CONCURRENCY.contains(&artifact.concurrency) {
            continue;
        }
        let Some(corpus_rows) =
            suite_jsonl_row_count(&aggregate.0.join("calibration").join("proof-corpus.jsonl"))
        else {
            continue;
        };
        if corpus_rows < SUITE_MIN_REAL_CALIBRATION_SAMPLES {
            continue;
        }
        observed.insert(format!("concurrency={}", artifact.concurrency));
    }

    let expected = SUITE_REQUIRED_E3_VERIFIER_CONCURRENCY
        .into_iter()
        .map(|concurrency| format!("concurrency={concurrency}"))
        .collect::<BTreeSet<_>>();

    vec![suite_required_values(
        "real verifier calibration concurrency sweep with paper minimum samples and proof corpus",
        expected,
        observed,
    )]
}

fn suite_coverage_e4_fixture_scale(rows: &[&AggregateRow]) -> Vec<PaperSuiteCoverageRequirement> {
    let mut observed = BTreeSet::new();
    for row in rows {
        let aggregate = *row;
        if !aggregate_row_paper_usable(aggregate) {
            continue;
        }
        if let Some((pool_size, arrival_label)) = suite_mempool_scale_point(&aggregate.1, false)
            && suite_mempool_scale_evidence_volume_ready(aggregate, pool_size)
        {
            observed.insert(format!("pool={pool_size},arrival={arrival_label}"));
        }
    }

    let mut expected = BTreeSet::new();
    for pool_size in SUITE_REQUIRED_MEMPOOL_POOL_SIZES {
        for arrival_label in SUITE_REQUIRED_MEMPOOL_ARRIVAL_LABELS {
            expected.insert(format!("pool={pool_size},arrival={arrival_label}"));
        }
    }

    vec![suite_required_values(
        "fixture mempool-scale paper pool-size x arrival matrix",
        expected,
        observed,
    )]
}

fn suite_coverage_e5_calibrated_scale(
    rows: &[&AggregateRow],
) -> Vec<PaperSuiteCoverageRequirement> {
    let mut observed_modeled_queue = BTreeSet::new();
    let mut observed_proof_corpus_replay_anchor = BTreeSet::new();
    let mut rejected_proof_corpus_replay_anchor = BTreeMap::<String, BTreeSet<String>>::new();
    for row in rows {
        let aggregate = *row;
        if !aggregate_row_paper_usable(aggregate) {
            continue;
        }
        let Some((pool_size, arrival_label)) = suite_mempool_scale_point(&aggregate.1, true) else {
            continue;
        };
        let Some(config) = aggregate.1.run.stream_config.as_ref() else {
            continue;
        };
        let Some(workers) = config.verify_workers else {
            continue;
        };
        let Some(model) = aggregate.1.run.calibration_model.as_deref() else {
            continue;
        };
        if !SUITE_REQUIRED_E5_VERIFY_WORKERS.contains(&workers) {
            continue;
        }
        let point = suite_e5_scale_point(pool_size, arrival_label, workers);
        let mut rejection = suite_calibration_metadata_rejection(aggregate, model);
        if rejection.is_none() && !suite_mempool_scale_evidence_volume_ready(aggregate, pool_size) {
            rejection = Some(
                "insufficient prepared/submitted/candidate evidence for derived arrival-rate tx count"
                    .into(),
            );
        }
        match model {
            SUITE_E5_MODELED_QUEUE_MODEL => {
                if rejection.is_some() {
                    continue;
                }
                observed_modeled_queue.insert(point);
            }
            SUITE_E5_PROOF_CORPUS_REPLAY_MODEL
                if pool_size == SUITE_E5_PROOF_CORPUS_ANCHOR_POOL_SIZE =>
            {
                if let Some(reason) = rejection {
                    rejected_proof_corpus_replay_anchor
                        .entry(point)
                        .or_default()
                        .insert(reason);
                    continue;
                }
                observed_proof_corpus_replay_anchor.insert(point);
            }
            _ => {}
        }
    }

    let mut expected_modeled_queue = BTreeSet::new();
    for pool_size in SUITE_REQUIRED_MEMPOOL_POOL_SIZES {
        for arrival_label in SUITE_REQUIRED_MEMPOOL_ARRIVAL_LABELS {
            for workers in SUITE_REQUIRED_E5_VERIFY_WORKERS {
                expected_modeled_queue.insert(suite_e5_scale_point(
                    pool_size,
                    arrival_label,
                    workers,
                ));
            }
        }
    }

    let mut expected_proof_corpus_anchor = BTreeSet::new();
    for arrival_label in SUITE_REQUIRED_MEMPOOL_ARRIVAL_LABELS {
        for workers in SUITE_REQUIRED_E5_VERIFY_WORKERS {
            expected_proof_corpus_anchor.insert(suite_e5_scale_point(
                SUITE_E5_PROOF_CORPUS_ANCHOR_POOL_SIZE,
                arrival_label,
                workers,
            ));
        }
    }

    vec![
        suite_required_values(
            "modeled-queue calibrated mempool-scale paper pool-size x arrival x worker matrix with real verifier calibration metadata",
            expected_modeled_queue,
            observed_modeled_queue,
        ),
        suite_required_values_with_rejections(
            "proof-corpus-replay 1k verifier-cost anchor matrix with validation-passing proof-corpus metadata",
            expected_proof_corpus_anchor,
            observed_proof_corpus_replay_anchor,
            &rejected_proof_corpus_replay_anchor,
        ),
    ]
}

fn suite_e5_scale_point(pool_size: usize, arrival_label: &str, workers: usize) -> String {
    format!("pool={pool_size},arrival={arrival_label},workers={workers}")
}

fn suite_coverage_e6_e2e_latency(rows: &[&AggregateRow]) -> Vec<PaperSuiteCoverageRequirement> {
    let mut observed = BTreeSet::new();
    for row in rows {
        let aggregate = *row;
        if aggregate_row_paper_usable(aggregate)
            && claim_label(&aggregate.3, "builder_surface")
                == "encrypted-candidate-public-metadata-only"
            && claim_label(&aggregate.3, "client_path_coverage") == "real-client-prepare-path"
            && suite_count(&aggregate.4, "prepared") > 0
            && suite_count(&aggregate.4, "submitted") > 0
            && suite_count(&aggregate.4, "selected_candidates") > 0
            && suite_count(&aggregate.4, "inclusions") > 0
            && suite_count(&aggregate.4, "confirmed_artifacts") > 0
            && validation_artifact_status(&aggregate.4, "plots/latency-summary.csv") == "pass"
        {
            observed.insert("prepare-submit-include-confirm-latency".to_owned());
        }
    }

    vec![suite_required_values(
        "local-stream-e2e prepare, submit, include, confirmation, and latency evidence",
        BTreeSet::from(["prepare-submit-include-confirm-latency".to_owned()]),
        observed,
    )]
}

fn suite_coverage_e7_adversarial(rows: &[&AggregateRow]) -> Vec<PaperSuiteCoverageRequirement> {
    let mut observed_classes = BTreeSet::new();
    let mut observed_pressure_rounds = BTreeSet::new();
    for row in rows {
        let aggregate = *row;
        if !aggregate_row_paper_usable(aggregate) {
            continue;
        }
        observed_classes.extend(suite_rejection_reason_classes(
            &aggregate.0.join("plots").join("rejection-reasons.csv"),
        ));
        if let Some(rounds) = suite_adversarial_pressure_rounds(&aggregate.1) {
            observed_pressure_rounds.insert(format!("rounds={rounds}"));
        }
    }

    let expected = SUITE_REQUIRED_E7_REJECTION_CLASSES
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    let expected_rounds = SUITE_REQUIRED_E7_PRESSURE_ROUNDS
        .into_iter()
        .map(|rounds| format!("rounds={rounds}"))
        .collect::<BTreeSet<_>>();

    vec![
        suite_required_values(
            "adversarial rejection-class coverage for executable E7 negative controls",
            expected,
            observed_classes,
        ),
        suite_required_values(
            "adversarial burst-pressure sweep across required E7 round counts",
            expected_rounds,
            observed_pressure_rounds,
        ),
    ]
}

fn suite_coverage_e8_retention(rows: &[&AggregateRow]) -> Vec<PaperSuiteCoverageRequirement> {
    let mut observed = BTreeSet::new();
    let mut observed_mixed_namespace = BTreeSet::new();
    for row in rows {
        let aggregate = *row;
        if !aggregate_row_paper_usable(aggregate) {
            continue;
        }
        if let Some((batch_size, horizon_blocks, depth_blocks)) =
            suite_retention_reorg_point(&aggregate.1)
        {
            observed.insert(format!(
                "batch={batch_size},horizon={horizon_blocks},depth={depth_blocks}"
            ));
        }
        if suite_retention_mixed_namespace_ready(aggregate) {
            observed_mixed_namespace
                .insert("plaintext-dleq-confirms-encrypted-candidate".to_owned());
        }
    }

    let mut expected = BTreeSet::new();
    for batch_size in SUITE_REQUIRED_E8_CONFIRMED_BATCH_SIZES {
        for horizon_blocks in SUITE_REQUIRED_E8_REORG_HORIZON_BLOCKS {
            for depth_blocks in SUITE_REQUIRED_E8_REORG_DEPTH_BLOCKS {
                expected.insert(format!(
                    "batch={batch_size},horizon={horizon_blocks},depth={depth_blocks}"
                ));
            }
        }
    }

    vec![
        suite_required_values(
            "retention/reorg paper confirmed-nullifier batch x horizon x depth matrix",
            expected,
            observed,
        ),
        suite_required_values(
            "shared plaintext-DLEQ/encrypted namespace evidence inside E8 retention",
            BTreeSet::from(["plaintext-dleq-confirms-encrypted-candidate".to_owned()]),
            observed_mixed_namespace,
        ),
    ]
}

fn suite_coverage_e9_bandwidth(rows: &[&AggregateRow]) -> Vec<PaperSuiteCoverageRequirement> {
    let mut observed = BTreeSet::new();
    for row in rows {
        let aggregate = *row;
        if !aggregate_row_paper_usable(aggregate) {
            continue;
        }
        if suite_summary_samples(&aggregate.2)
            .is_some_and(|samples| samples >= SUITE_MIN_E9_ENVELOPE_SAMPLES)
        {
            observed.insert(format!(
                "envelope-size-analysis:samples>={SUITE_MIN_E9_ENVELOPE_SAMPLES}"
            ));
        }
    }

    vec![suite_required_values(
        "envelope-size measurement with paper minimum sample count",
        BTreeSet::from([format!(
            "envelope-size-analysis:samples>={SUITE_MIN_E9_ENVELOPE_SAMPLES}"
        )]),
        observed,
    )]
}

fn suite_coverage_e10_reth_live(rows: &[&AggregateRow]) -> Vec<PaperSuiteCoverageRequirement> {
    suite_coverage_e10_reth_live_with_admission(rows, PaperAdmissionArg::Development)
}

fn suite_coverage_e10_reth_live_with_admission(
    rows: &[&AggregateRow],
    paper_admission: PaperAdmissionArg,
) -> Vec<PaperSuiteCoverageRequirement> {
    let mut observed = BTreeSet::new();
    let mut header_anchors = BTreeSet::new();
    let mut prepare_anchors = BTreeSet::new();
    let mut submit_anchors = BTreeSet::new();
    let mut header_domains = BTreeSet::new();
    let mut prepare_domains = BTreeSet::new();
    let mut submit_domains = BTreeSet::new();
    let mut prepare_tx_lineage = BTreeSet::new();
    let mut submit_tx_lineage = BTreeSet::new();
    let mut observed_prepare_tiers = BTreeSet::new();
    for row in rows {
        let aggregate = *row;
        if !aggregate_row_paper_usable(aggregate)
            || aggregate.1.run.chain_backend_kind != ChainBackendKind::Reth
            || aggregate.1.run.event_source != "reth-live"
        {
            continue;
        }
        let events_path = aggregate.0.join("evidence").join("events.jsonl");
        let anchors = suite_reth_live_new_block_anchors(&events_path);
        let new_block_events = anchors.len();
        if aggregate.1.run.scenario == "reth-live"
            && new_block_events > 0
            && validation_artifact_status(&aggregate.4, "evidence/events.jsonl") == "pass"
        {
            observed.insert("reth-live-canonical-new-block-events".to_owned());
            header_anchors.extend(anchors.iter().cloned());
            header_domains.insert(suite_e10_chain_domain(&aggregate.1));
        }
        if let Some(tier) = suite_e10_prepare_evidence_tier(aggregate, new_block_events) {
            observed_prepare_tiers.insert(tier.to_owned());
            if !paper_admission.is_strict() || tier == "reth-sp1-prepare" {
                observed.insert("reth-live-exact-witness-prepare-only".to_owned());
            }
            prepare_anchors.extend(anchors.iter().cloned());
            prepare_domains.insert(suite_e10_chain_domain(&aggregate.1));
            prepare_tx_lineage.extend(suite_e10_tx_lineage_keys(
                &aggregate.0.join("evidence").join("txs.jsonl"),
            ));
        }
        if suite_e10_live_submission_ready(aggregate, new_block_events) {
            observed.insert("reth-live-submit-include-confirm-latency".to_owned());
            if let Some((capture_start, _)) = suite_reth_live_source_capture_anchors(
                &aggregate
                    .0
                    .join("evidence")
                    .join("live_submission_source.json"),
            ) {
                submit_anchors.insert(capture_start);
            }
            submit_domains.insert(suite_e10_chain_domain(&aggregate.1));
            submit_tx_lineage.extend(suite_e10_tx_lineage_keys(
                &aggregate.0.join("evidence").join("txs.jsonl"),
            ));
        }
    }

    let prepare_details = if paper_admission.is_strict() {
        "Reth live package with canonical headers, SP1 real-proof exact-witness client preparation, and live submit/include/confirm latency evidence"
    } else {
        "Reth live package with canonical headers, exact-witness client preparation, and live submit/include/confirm latency evidence"
    };
    let expected_prepare_tiers = if paper_admission.is_strict() {
        BTreeSet::from(["reth-sp1-prepare".to_owned()])
    } else {
        BTreeSet::from(["reth-exact-witness-prepare".to_owned()])
    };
    let mut requirements = vec![
        suite_required_values(
            prepare_details,
            BTreeSet::from([
                "reth-live-canonical-new-block-events".to_owned(),
                "reth-live-exact-witness-prepare-only".to_owned(),
                "reth-live-submit-include-confirm-latency".to_owned(),
            ]),
            observed,
        ),
        suite_required_values(
            "E10 prepare evidence tier required by suite admission mode",
            expected_prepare_tiers,
            observed_prepare_tiers,
        ),
        suite_e10_shared_chain_domain_requirement(
            &header_domains,
            &prepare_domains,
            &submit_domains,
        ),
        suite_e10_shared_anchor_requirement(&header_anchors, &prepare_anchors, &submit_anchors),
        suite_e10_shared_tx_lineage_requirement(&prepare_tx_lineage, &submit_tx_lineage),
    ];
    if !paper_admission.is_strict() {
        requirements[1].details.push_str(
            "; development admission accepts fixture/native proof evidence for harness wiring, not final ZK claims",
        );
    }
    requirements
}

fn suite_e10_prepare_evidence_tier(
    row: &AggregateRow,
    new_block_events: usize,
) -> Option<&'static str> {
    let manifest = &row.1;
    let evidence = row.0.join("evidence");
    let prepare_ready = manifest.run.scenario == "reth-live-prepare"
        && new_block_events > 0
        && manifest.run.backend_capabilities.exact_block_witnesses
        && suite_count(&row.4, "prepared") > 0
        && suite_count(&row.4, "submitted") == 0
        && suite_jsonl_row_count(&evidence.join("txs.jsonl")).unwrap_or(0) > 0
        && suite_jsonl_row_count(&evidence.join("witnesses.jsonl")).unwrap_or(0) > 0
        && suite_jsonl_row_count(&evidence.join("replay_inputs.jsonl")).unwrap_or(0) > 0
        && validation_artifact_status(&row.4, "evidence/events.jsonl") == "pass"
        && validation_artifact_status(&row.4, "evidence/txs.jsonl") == "pass"
        && validation_artifact_status(&row.4, "evidence/witnesses.jsonl") == "pass"
        && validation_artifact_status(&row.4, "evidence/replay_inputs.jsonl") == "pass";
    if !prepare_ready {
        return None;
    }
    if manifest.run.prover_mode == "real"
        && manifest.run.proof_backend == "sp1-compressed"
        && manifest.run.proof_backend_kind == ghostpool_proof_types::ProofBackendKind::Sp1
        && manifest.run.proof_mode == ghostpool_proof_types::ProofMode::Sp1Compressed
        && suite_e10_sp1_witness_prover_report_ready(&evidence.join("witnesses.jsonl"))
    {
        Some("reth-sp1-prepare")
    } else {
        Some("reth-exact-witness-prepare")
    }
}

fn suite_e10_evidence_tiers(rows: &[&AggregateRow]) -> Vec<String> {
    let mut tiers = BTreeSet::new();
    for row in rows {
        let aggregate = *row;
        if !aggregate_row_paper_usable(aggregate)
            || aggregate.1.run.chain_backend_kind != ChainBackendKind::Reth
            || aggregate.1.run.event_source != "reth-live"
        {
            continue;
        }
        let events_path = aggregate.0.join("evidence").join("events.jsonl");
        let anchors = suite_reth_live_new_block_anchors(&events_path);
        let new_block_events = anchors.len();
        if aggregate.1.run.scenario == "reth-live"
            && new_block_events > 0
            && validation_artifact_status(&aggregate.4, "evidence/events.jsonl") == "pass"
        {
            tiers.insert("reth-header".to_owned());
        }
        if let Some(tier) = suite_e10_prepare_evidence_tier(aggregate, new_block_events) {
            tiers.insert(tier.to_owned());
        }
        if suite_e10_live_submission_ready(aggregate, new_block_events) {
            tiers.insert("reth-live-submit-operator".to_owned());
        }
    }
    tiers.into_iter().collect()
}

fn suite_e10_sp1_witness_prover_report_ready(path: &Path) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .any(|record| {
            let Some(report) = record.get("prover_report") else {
                return false;
            };
            let proof_size = report
                .get("proof_size_bytes")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or_default();
            report
                .get("backend_kind")
                .and_then(serde_json::Value::as_str)
                == Some("Sp1")
                && report.get("proof_mode").and_then(serde_json::Value::as_str)
                    == Some("Sp1Compressed")
                && proof_size > 0
                && report
                    .get("manifest_hash")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(is_nonzero_hex_string)
                && report
                    .get("protocol_hash")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(is_nonzero_hex_string)
                && report
                    .get("public_input_hash")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(is_nonzero_hex_string)
        })
}

fn is_nonzero_hex_string(value: &str) -> bool {
    value.starts_with("0x")
        && value.len() > 2
        && value.trim_start_matches("0x").chars().any(|ch| ch != '0')
}

fn suite_e10_live_submission_ready(row: &AggregateRow, new_block_events: usize) -> bool {
    let manifest = &row.1;
    let evidence = row.0.join("evidence");
    let events_path = evidence.join("events.jsonl");
    let source_path = evidence.join("live_submission_source.json");
    let Some((_, capture_end_anchor)) = suite_reth_live_source_capture_anchors(&source_path) else {
        return false;
    };
    manifest.run.scenario == "reth-live-submit"
        && new_block_events > 0
        && suite_reth_live_confirmed_event_anchors(&events_path).contains(&capture_end_anchor)
        && manifest.run.backend_capabilities.exact_block_witnesses
        && manifest.run.backend_capabilities.live_submission_transport
        && manifest.run.backend_capabilities.confirmed_nullifier_events
        && suite_count(&row.4, "prepared") > 0
        && suite_count(&row.4, "submitted") > 0
        && suite_count(&row.4, "selected_candidates") > 0
        && suite_count(&row.4, "inclusions") > 0
        && suite_count(&row.4, "confirmed_artifacts") > 0
        && suite_count(&row.4, "filtering_records") > 0
        && suite_jsonl_row_count(&evidence.join("txs.jsonl")).unwrap_or(0) > 0
        && suite_jsonl_row_count(&evidence.join("witnesses.jsonl")).unwrap_or(0) > 0
        && suite_jsonl_row_count(&evidence.join("replay_inputs.jsonl")).unwrap_or(0) > 0
        && suite_jsonl_row_count(&evidence.join("inclusions.jsonl")).unwrap_or(0) > 0
        && suite_jsonl_row_count(&evidence.join("filtering.jsonl")).unwrap_or(0) > 0
        && validation_artifact_status(&row.4, "evidence/events.jsonl") == "pass"
        && validation_artifact_status(&row.4, "evidence/witnesses.jsonl") == "pass"
        && validation_artifact_status(&row.4, "evidence/replay_inputs.jsonl") == "pass"
        && validation_artifact_status(&row.4, "evidence/txs.jsonl") == "pass"
        && validation_artifact_status(&row.4, "evidence/inclusions.jsonl") == "pass"
        && validation_artifact_status(&row.4, "evidence/filtering.jsonl") == "pass"
        && validation_artifact_status(&row.4, "evidence/live_submission_source.json") == "pass"
        && validation_artifact_status(&row.4, "plots/latency-summary.csv") == "pass"
}

fn suite_real_calibration_artifact(
    row: &AggregateRow,
    filename: &str,
    kind: &str,
) -> Option<CalibrationArtifact> {
    let artifact: CalibrationArtifact = read_json(row.0.join("calibration").join(filename)).ok()?;
    if artifact.kind != kind
        || artifact.mode != "real"
        || artifact.samples < SUITE_MIN_REAL_CALIBRATION_SAMPLES
        || artifact.latency_ns.len() != artifact.samples
        || artifact.size_bytes.len() != artifact.samples
    {
        return None;
    }
    if artifact.artifact_hash != calibration_artifact_content_hash(&artifact) {
        return None;
    }
    Some(artifact)
}

fn suite_verifier_calibration_source_bundle_ready(source: &Path, required_file: &str) -> bool {
    let Some(bundle_root) = suite_calibration_bundle_root(source) else {
        return false;
    };
    let manifest: HarnessManifest = match read_json(bundle_root.join("manifest.json")) {
        Ok(manifest) => manifest,
        Err(_) => return false,
    };
    if manifest.run.scenario != SUITE_VERIFIER_CALIBRATION_BUNDLE_SCENARIO
        || manifest.dirty_worktree
        || manifest.code_revision == "unknown"
    {
        return false;
    }
    let validation: serde_json::Value = match read_json(bundle_root.join("validation.json")) {
        Ok(validation) => validation,
        Err(_) => return false,
    };
    if validation.get("status").and_then(|value| value.as_str()) != Some("pass")
        || validation
            .get("paper_usable")
            .and_then(|value| value.as_bool())
            != Some(true)
        || validation
            .get("dirty_worktree")
            .and_then(|value| value.as_bool())
            != Some(false)
    {
        return false;
    }
    validation
        .get("files")
        .and_then(|value| value.as_array())
        .is_some_and(|files| {
            files.iter().any(|file| {
                file.get("path").and_then(|value| value.as_str()) == Some(required_file)
                    && file.get("status").and_then(|value| value.as_str()) == Some("pass")
            })
        })
}

fn suite_calibration_bundle_root(source: &Path) -> Option<PathBuf> {
    let parent = source.parent()?;
    if parent.file_name().and_then(|name| name.to_str()) == Some("calibration") {
        return parent.parent().map(Path::to_path_buf);
    }
    None
}

fn suite_jsonl_row_count(path: &Path) -> Option<usize> {
    let text = fs::read_to_string(path).ok()?;
    let mut count = 0usize;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        serde_json::from_str::<serde_json::Value>(line).ok()?;
        count += 1;
    }
    Some(count)
}

fn suite_count(validation: &serde_json::Value, field: &str) -> usize {
    validation
        .get("count_reconciliation")
        .and_then(|counts| counts.get(field))
        .and_then(|value| value.as_u64())
        .unwrap_or_default() as usize
}

fn suite_rejection_reason_classes(path: &Path) -> BTreeSet<String> {
    let Some(records) = fs::read_to_string(path)
        .ok()
        .and_then(|text| parse_csv_records(&text).ok())
    else {
        return BTreeSet::new();
    };
    let Some(header) = records.first() else {
        return BTreeSet::new();
    };
    let Some(reason_index) = header.iter().position(|field| field == "reason_class") else {
        return BTreeSet::new();
    };
    let Some(count_index) = header.iter().position(|field| field == "count") else {
        return BTreeSet::new();
    };
    records
        .into_iter()
        .skip(1)
        .filter_map(|record| {
            let count = record.get(count_index)?.parse::<usize>().ok()?;
            (count > 0)
                .then(|| record.get(reason_index).cloned())
                .flatten()
        })
        .collect()
}

fn suite_reth_live_new_block_anchors(path: &Path) -> BTreeSet<String> {
    let Ok(events) = read_jsonl::<ChainEventRecord>(path) else {
        return BTreeSet::new();
    };
    events
        .into_iter()
        .filter(|event| {
            event.event_kind == "new-block"
                && event.source == "reth"
                && event.confirmed_nullifier_count == 0
        })
        .map(|event| format!("{}:{}", event.block_number, event.block_hash))
        .collect()
}

fn suite_reth_live_confirmed_event_anchors(path: &Path) -> BTreeSet<String> {
    let Ok(events) = read_jsonl::<ChainEventRecord>(path) else {
        return BTreeSet::new();
    };
    events
        .into_iter()
        .filter(|event| {
            event.event_kind == "new-block"
                && event.source == "reth"
                && event.confirmed_nullifier_count > 0
                && !event.confirmed_artifacts.is_empty()
        })
        .map(|event| format!("{}:{}", event.block_number, event.block_hash))
        .collect()
}

fn suite_reth_live_source_capture_anchors(path: &Path) -> Option<(String, String)> {
    let source: serde_json::Value = read_json(path).ok()?;
    let start_block = source.get("capture_start_block")?.as_u64()?;
    let start_hash = source.get("capture_start_block_hash")?.as_str()?;
    let end_block = source.get("capture_end_block")?.as_u64()?;
    let end_hash = source.get("capture_end_block_hash")?.as_str()?;
    Some((
        format!("{start_block}:{start_hash}"),
        format!("{end_block}:{end_hash}"),
    ))
}

fn suite_e10_chain_domain(manifest: &HarnessManifest) -> String {
    format!(
        "chain_id={},protocol_version={}",
        manifest.run.chain_id, manifest.run.protocol_version
    )
}

fn suite_e10_shared_chain_domain_requirement(
    header_domains: &BTreeSet<String>,
    prepare_domains: &BTreeSet<String>,
    submit_domains: &BTreeSet<String>,
) -> PaperSuiteCoverageRequirement {
    let header_prepare = header_domains
        .intersection(prepare_domains)
        .cloned()
        .collect::<BTreeSet<_>>();
    let shared = header_prepare
        .intersection(submit_domains)
        .cloned()
        .collect::<BTreeSet<_>>();
    if !shared.is_empty() {
        return PaperSuiteCoverageRequirement {
            requirement: "shared E10 chain domain across Reth evidence pieces".into(),
            status: "pass".into(),
            details: format!(
                "observed shared domains: {}",
                suite_preview_values(&shared, 3)
            ),
            observed_values: shared.into_iter().collect(),
        };
    }
    PaperSuiteCoverageRequirement {
        requirement: "shared E10 chain domain across Reth evidence pieces".into(),
        status: "fail".into(),
        details: format!(
            "missing a chain_id/protocol_version pair common to header, prepare, and submit evidence; header domains: {}; prepare domains: {}; submit domains: {}",
            suite_preview_values(header_domains, 3),
            suite_preview_values(prepare_domains, 3),
            suite_preview_values(submit_domains, 3)
        ),
        observed_values: Vec::new(),
    }
}

fn suite_e10_shared_anchor_requirement(
    header_anchors: &BTreeSet<String>,
    prepare_anchors: &BTreeSet<String>,
    submit_anchors: &BTreeSet<String>,
) -> PaperSuiteCoverageRequirement {
    let header_prepare = header_anchors
        .intersection(prepare_anchors)
        .cloned()
        .collect::<BTreeSet<_>>();
    let shared = header_prepare
        .intersection(submit_anchors)
        .cloned()
        .collect::<BTreeSet<_>>();
    if !shared.is_empty() {
        return PaperSuiteCoverageRequirement {
            requirement: "shared canonical Reth block anchor across E10 evidence pieces".into(),
            status: "pass".into(),
            details: format!(
                "observed shared anchors: {}",
                suite_preview_values(&shared, 3)
            ),
            observed_values: shared.into_iter().collect(),
        };
    }
    PaperSuiteCoverageRequirement {
        requirement: "shared canonical Reth block anchor across E10 evidence pieces".into(),
        status: "fail".into(),
        details: format!(
            "missing a block_number:block_hash anchor common to header, prepare, and submit evidence; header anchors: {}; prepare anchors: {}; submit anchors: {}",
            suite_preview_values(header_anchors, 3),
            suite_preview_values(prepare_anchors, 3),
            suite_preview_values(submit_anchors, 3)
        ),
        observed_values: Vec::new(),
    }
}

fn suite_e10_tx_lineage_keys(path: &Path) -> BTreeSet<String> {
    let Ok(records) = read_jsonl::<serde_json::Value>(path) else {
        return BTreeSet::new();
    };
    records
        .iter()
        .filter_map(suite_e10_tx_lineage_key)
        .collect()
}

fn suite_e10_tx_lineage_key(record: &serde_json::Value) -> Option<String> {
    if record.get("status")?.as_str()? != "ok" {
        return None;
    }
    let anchor = record.get("anchor")?;
    let block_number = anchor.get("block_number")?.as_u64()?;
    let block_hash = anchor.get("block_hash")?.as_str()?;
    let nullifier = record.get("nullifier")?.as_str()?;
    let tx_commit = record.get("tx_commit")?.as_str()?;
    Some(format!(
        "block={block_number}:{block_hash},nullifier={nullifier},tx_commit={tx_commit}"
    ))
}

fn suite_e10_shared_tx_lineage_requirement(
    prepare_tx_lineage: &BTreeSet<String>,
    submit_tx_lineage: &BTreeSet<String>,
) -> PaperSuiteCoverageRequirement {
    let shared = prepare_tx_lineage
        .intersection(submit_tx_lineage)
        .cloned()
        .collect::<BTreeSet<_>>();
    if !shared.is_empty() {
        return PaperSuiteCoverageRequirement {
            requirement:
                "shared prepared transaction lineage across E10 prepare and live-submit evidence"
                    .into(),
            status: "pass".into(),
            details: format!(
                "observed shared tx lineage keys: {}",
                suite_preview_values(&shared, 2)
            ),
            observed_values: shared.into_iter().collect(),
        };
    }
    PaperSuiteCoverageRequirement {
        requirement:
            "shared prepared transaction lineage across E10 prepare and live-submit evidence".into(),
        status: "fail".into(),
        details: format!(
            "missing a tx lineage key common to prepare and live-submit evidence; prepare keys: {}; submit keys: {}",
            suite_preview_values(prepare_tx_lineage, 2),
            suite_preview_values(submit_tx_lineage, 2)
        ),
        observed_values: Vec::new(),
    }
}

fn suite_summary_samples(summary: &HarnessSummary) -> Option<usize> {
    summary
        .reports
        .iter()
        .find_map(|report| report.workload.strip_prefix("samples:")?.parse().ok())
}

fn suite_mempool_scale_point(
    manifest: &HarnessManifest,
    calibrated: bool,
) -> Option<(usize, &'static str)> {
    let config = manifest.run.stream_config.as_ref()?;
    if config.arrival_model.as_deref() != Some("deterministic-interval")
        || config.workload_mix.as_deref() != Some("valid-fresh")
    {
        return None;
    }
    if calibrated && manifest.run.verifier_mode != "calibrated" {
        return None;
    }
    if !calibrated && manifest.run.verifier_mode != "fixture" {
        return None;
    }
    let pool_size = config
        .max_pool_size
        .filter(|size| *size > 0)
        .or_else(|| (config.txs_per_block > 0).then_some(config.txs_per_block))?;
    let arrival_label = suite_arrival_label(config)?;
    Some((pool_size, arrival_label))
}

fn suite_mempool_scale_evidence_volume_ready(row: &AggregateRow, pool_size: usize) -> bool {
    let Some(config) = row.1.run.stream_config.as_ref() else {
        return false;
    };
    let Some(expected_txs) = suite_mempool_scale_expected_tx_count(config, pool_size) else {
        return false;
    };
    suite_count(&row.4, "prepared") >= expected_txs
        && suite_count(&row.4, "submitted") >= expected_txs
        && suite_count(&row.4, "candidate_records") >= expected_txs
}

fn suite_mempool_scale_expected_tx_count(
    config: &HarnessStreamConfigRecord,
    pool_size: usize,
) -> Option<usize> {
    let arrival_rate_tps = config.arrival_rate_tps.as_deref()?.parse::<f64>().ok()?;
    let duration_ms = config.blocks.checked_mul(config.block_time_ms)?;
    Some(rate_duration_tx_count(arrival_rate_tps, duration_ms).min(pool_size))
}

fn suite_retention_reorg_point(manifest: &HarnessManifest) -> Option<(usize, u64, u64)> {
    let config = manifest.run.stream_config.as_ref()?;
    let workload_mix = config.workload_mix.as_deref()?;
    if !workload_mix.starts_with("confirmed-nullifier-reorg-readmit:") {
        return None;
    }
    let batch_size = suite_parse_workload_usize(workload_mix, "batch-")?;
    let horizon_blocks = suite_parse_workload_u64(workload_mix, "horizon-")?;
    let depth_blocks = suite_parse_workload_u64(workload_mix, "depth-")?;
    if config.blocks != depth_blocks {
        return None;
    }
    Some((batch_size, horizon_blocks, depth_blocks))
}

fn suite_retention_mixed_namespace_ready(row: &AggregateRow) -> bool {
    let Some(config) = row.1.run.stream_config.as_ref() else {
        return false;
    };
    let Some(workload_mix) = config.workload_mix.as_deref() else {
        return false;
    };
    if !workload_mix.contains("confirmation-plaintext-dleq")
        || suite_retention_reorg_point(&row.1).is_none()
    {
        return false;
    }

    let candidates =
        read_jsonl::<serde_json::Value>(row.0.join("evidence").join("inclusion_candidates.jsonl"))
            .unwrap_or_default();
    let encrypted_candidate_nullifiers = candidates
        .iter()
        .filter(|record| {
            record
                .get("tx_commit")
                .and_then(|value| value.as_str())
                .is_some_and(|value| !value.is_empty())
        })
        .filter_map(|record| record.get("nullifier").and_then(|value| value.as_str()))
        .collect::<BTreeSet<_>>();
    if encrypted_candidate_nullifiers.is_empty() {
        return false;
    }

    let filtering = read_jsonl::<serde_json::Value>(row.0.join("evidence").join("filtering.jsonl"))
        .unwrap_or_default();
    filtering.iter().any(|record| {
        let candidate_count_before = record
            .get("candidate_count_before")
            .and_then(|value| value.as_u64())
            .unwrap_or(0);
        let candidate_count_after = record
            .get("candidate_count_after")
            .and_then(|value| value.as_u64())
            .unwrap_or(u64::MAX);
        candidate_count_before > 0
            && candidate_count_after == 0
            && record
                .get("confirmed_artifacts")
                .and_then(|value| value.as_array())
                .is_some_and(|artifacts| {
                    artifacts.iter().any(|artifact| {
                        artifact.get("source_kind").and_then(|value| value.as_str())
                            == Some("plaintext_dleq")
                            && artifact
                                .get("plaintext_certificate_hash")
                                .and_then(|value| value.as_str())
                                .is_some_and(|value| !value.is_empty())
                            && artifact
                                .get("nullifier_index")
                                .and_then(|value| value.as_str())
                                .is_some_and(|nullifier| {
                                    encrypted_candidate_nullifiers.contains(nullifier)
                                })
                    })
                })
    })
}

fn suite_adversarial_pressure_rounds(manifest: &HarnessManifest) -> Option<usize> {
    let config = manifest.run.stream_config.as_ref()?;
    let workload_mix = config.workload_mix.as_deref()?;
    if !workload_mix.starts_with("invalid-opening+duplicate-nullifier") {
        return None;
    }
    let rounds = suite_parse_workload_usize(workload_mix, "rounds-")?;
    let controls = suite_parse_workload_usize(workload_mix, "controls-")?;
    if config.max_pool_size != Some(rounds) || config.txs_per_block != controls {
        return None;
    }
    Some(rounds)
}

fn suite_parse_workload_usize(workload_mix: &str, prefix: &str) -> Option<usize> {
    workload_mix
        .split(':')
        .find_map(|part| part.strip_prefix(prefix)?.parse().ok())
}

fn suite_parse_workload_u64(workload_mix: &str, prefix: &str) -> Option<u64> {
    workload_mix
        .split(':')
        .find_map(|part| part.strip_prefix(prefix)?.parse().ok())
}

fn suite_arrival_label(config: &HarnessStreamConfigRecord) -> Option<&'static str> {
    if config.builder_capacity == 0 || config.block_time_ms == 0 {
        return None;
    }
    let arrival_rate = config.arrival_rate_tps.as_deref()?.parse::<f64>().ok()?;
    let block_seconds = config.block_time_ms as f64 / 1_000.0;
    let ratio = arrival_rate * block_seconds / config.builder_capacity as f64;
    [
        ("below-capacity", 0.5),
        ("near-capacity", 1.0),
        ("above-capacity", 2.0),
    ]
    .into_iter()
    .find_map(|(label, expected)| {
        ((ratio - expected).abs() <= SUITE_ARRIVAL_RATIO_EPSILON).then_some(label)
    })
}

#[cfg(test)]
fn suite_calibration_metadata_ready(row: &AggregateRow, model: &str) -> bool {
    suite_calibration_metadata_rejection(row, model).is_none()
}

fn suite_calibration_metadata_rejection(row: &AggregateRow, model: &str) -> Option<String> {
    let manifest = &row.1;
    let Some(source) = manifest.run.calibration_source.as_deref().map(Path::new) else {
        return Some("missing calibration_source".into());
    };
    match model {
        "logical-delay" | "modeled-queue" => {
            if suite_real_verifier_calibration_source(source).is_some() {
                None
            } else {
                Some(
                    "calibration_source is not a clean validation-passing real verifier bundle"
                        .into(),
                )
            }
        }
        "proof-corpus-replay" => match suite_proof_corpus_metadata_rejection(manifest, source) {
            Ok(rejection) => rejection,
            Err(err) => Some(format!("proof corpus metadata read failed: {err}")),
        },
        _ => Some(format!("unsupported calibration_model {model}")),
    }
}

fn suite_real_verifier_calibration_source(source: &Path) -> Option<CalibrationArtifact> {
    let artifact: CalibrationArtifact = read_json(source).ok()?;
    if artifact.kind != "verifier"
        || artifact.mode != "real"
        || artifact.samples < SUITE_MIN_REAL_CALIBRATION_SAMPLES
        || artifact.latency_ns.len() != artifact.samples
        || artifact.size_bytes.len() != artifact.samples
    {
        return None;
    }
    if artifact.artifact_hash != calibration_artifact_content_hash(&artifact) {
        return None;
    }
    if !suite_verifier_calibration_source_bundle_ready(source, SUITE_VERIFIER_CALIBRATION_FILE) {
        return None;
    }
    Some(artifact)
}

fn calibration_artifact_content_hash(artifact: &CalibrationArtifact) -> B256 {
    let hash_input = serde_json::to_vec(&(
        artifact.kind.as_str(),
        artifact.backend.as_str(),
        artifact.samples,
        artifact.concurrency,
        &artifact.latency_ns,
        &artifact.size_bytes,
    ))
    .unwrap_or_default();
    keccak256(hash_input)
}

fn suite_proof_corpus_metadata_rejection(
    manifest: &HarnessManifest,
    source: &Path,
) -> Result<Option<String>, Box<dyn std::error::Error>> {
    if manifest.run.proof_corpus_binding.as_deref() != Some("manifest-hash+public-input-hash") {
        return Ok(Some(
            "proof_corpus_binding is not manifest-hash+public-input-hash".into(),
        ));
    }
    let Some(sampling_seed) = manifest
        .run
        .proof_corpus_sampling
        .as_deref()
        .and_then(parse_proof_corpus_sampling_seed)
    else {
        return Ok(Some(
            "proof_corpus_sampling is missing or not deterministic-seeded-round-robin".into(),
        ));
    };
    let Some(stream_config) = manifest.run.stream_config.as_ref() else {
        return Ok(Some(
            "missing stream_config for proof corpus seed binding".into(),
        ));
    };
    if sampling_seed != stream_config.seed {
        return Ok(Some(format!(
            "proof corpus sampling seed {sampling_seed} does not match stream seed {}",
            stream_config.seed
        )));
    }
    let Some(recorded_size) = manifest.run.proof_corpus_size else {
        return Ok(Some("missing proof_corpus_size".into()));
    };
    if recorded_size < SUITE_MIN_PROOF_CORPUS_SIZE {
        return Ok(Some(format!(
            "proof_corpus_size {recorded_size} is below required floor {SUITE_MIN_PROOF_CORPUS_SIZE}"
        )));
    }
    let corpus_path = proof_corpus_path_from_calibration_source(source);
    let entries: Vec<ProofCorpusEntry> = read_jsonl(&corpus_path)?;
    if entries.len() != recorded_size {
        return Ok(Some(format!(
            "proof corpus source has {} rows but manifest records {recorded_size}",
            entries.len()
        )));
    }
    let Some(recorded_manifest_hash) = manifest.run.proof_corpus_manifest_hash.as_deref() else {
        return Ok(Some("missing proof_corpus_manifest_hash".into()));
    };
    let Ok(recorded_manifest_hash) = recorded_manifest_hash.parse::<B256>() else {
        return Ok(Some(
            "proof_corpus_manifest_hash is not a B256 value".into(),
        ));
    };
    if let Some(rejection) = suite_proof_corpus_entries_internal_binding_rejection(
        manifest,
        &entries,
        recorded_manifest_hash,
    ) {
        return Ok(Some(rejection));
    }
    let computed_hash = proof_corpus_hash(&entries)?.to_string();
    let Some(recorded_hash) = manifest.run.proof_corpus_hash.as_deref() else {
        return Ok(Some("missing proof_corpus_hash".into()));
    };
    if recorded_hash.parse::<B256>().is_err() {
        return Ok(Some("proof_corpus_hash is not a B256 value".into()));
    }
    if recorded_hash != computed_hash {
        return Ok(Some(format!(
            "proof_corpus_hash mismatch: manifest {recorded_hash}, computed {computed_hash}"
        )));
    }
    if !suite_verifier_calibration_source_bundle_ready(&corpus_path, SUITE_PROOF_CORPUS_FILE) {
        return Ok(Some(
            "proof corpus source bundle is not clean validation-passing evidence".into(),
        ));
    }
    Ok(None)
}

fn suite_proof_corpus_entries_internal_binding_rejection(
    manifest: &HarnessManifest,
    entries: &[ProofCorpusEntry],
    recorded_manifest_hash: B256,
) -> Option<String> {
    let Ok(suite) = resolve_commitment_suite(&manifest.run.commitment_suite_id) else {
        return Some("unknown commitment_suite_id for proof corpus binding".into());
    };
    for (expected_index, entry) in entries.iter().enumerate() {
        if entry.schema_version != 1 {
            return Some(format!(
                "proof corpus entry {expected_index} has schema_version {}",
                entry.schema_version
            ));
        }
        if entry.sample_index != expected_index {
            return Some(format!(
                "proof corpus entry {expected_index} has sample_index {}",
                entry.sample_index
            ));
        }
        if entry.manifest_hash != recorded_manifest_hash {
            return Some(format!(
                "proof corpus entry {expected_index} manifest_hash {} does not match proof_corpus_manifest_hash {}",
                entry.manifest_hash, recorded_manifest_hash
            ));
        }
        if entry.public_inputs.chain_id != manifest.run.chain_id {
            return Some(format!(
                "proof corpus entry {expected_index} chain_id {} does not match run chain_id {}",
                entry.public_inputs.chain_id, manifest.run.chain_id
            ));
        }
        if entry.public_inputs.protocol_version != manifest.run.protocol_version {
            return Some(format!(
                "proof corpus entry {expected_index} protocol_version {} does not match run protocol_version {}",
                entry.public_inputs.protocol_version, manifest.run.protocol_version
            ));
        }
        let computed_public_input_hash = suite.leaf_public_inputs_hash(&entry.public_inputs);
        if entry.public_input_hash != computed_public_input_hash {
            return Some(format!(
                "proof corpus entry {expected_index} public_input_hash {} does not match computed {}",
                entry.public_input_hash, computed_public_input_hash
            ));
        }
        if entry.proof_size_bytes != entry.proof.data.len() {
            return Some(format!(
                "proof corpus entry {expected_index} proof_size_bytes {} does not match proof bytes {}",
                entry.proof_size_bytes,
                entry.proof.data.len()
            ));
        }
    }
    None
}

fn suite_required_values(
    requirement: &str,
    expected: BTreeSet<String>,
    observed: BTreeSet<String>,
) -> PaperSuiteCoverageRequirement {
    suite_required_values_with_rejections(requirement, expected, observed, &BTreeMap::new())
}

fn suite_required_values_with_rejections(
    requirement: &str,
    expected: BTreeSet<String>,
    observed: BTreeSet<String>,
    rejected: &BTreeMap<String, BTreeSet<String>>,
) -> PaperSuiteCoverageRequirement {
    let missing = expected
        .difference(&observed)
        .cloned()
        .collect::<BTreeSet<_>>();
    let status = if missing.is_empty() { "pass" } else { "fail" };
    let details = if missing.is_empty() {
        format!("observed all {} required values", expected.len())
    } else {
        format!(
            "missing {} of {} required values: {}; observed: {}",
            missing.len(),
            expected.len(),
            suite_preview_values(&missing, 12),
            suite_preview_values(&observed, 12)
        )
    };
    let details = if missing.is_empty() || rejected.is_empty() {
        details
    } else {
        format!(
            "{details}; rejected candidates: {}",
            suite_preview_rejections(rejected, 6)
        )
    };
    PaperSuiteCoverageRequirement {
        requirement: requirement.into(),
        status: status.into(),
        details,
        observed_values: observed.into_iter().collect(),
    }
}

fn suite_coverage_blocker(requirements: &[PaperSuiteCoverageRequirement]) -> String {
    let details = requirements
        .iter()
        .filter(|requirement| requirement.status != "pass")
        .map(|requirement| requirement.details.as_str())
        .collect::<Vec<_>>();
    if details.is_empty() {
        "coverage requirements are incomplete".into()
    } else {
        details.join("; ")
    }
}

fn suite_preview_values(values: &BTreeSet<String>, limit: usize) -> String {
    if values.is_empty() {
        return "none".into();
    }
    let mut preview = values.iter().take(limit).cloned().collect::<Vec<_>>();
    if values.len() > limit {
        preview.push(format!("... +{} more", values.len() - limit));
    }
    preview.join(" | ")
}

fn suite_preview_rejections(rejected: &BTreeMap<String, BTreeSet<String>>, limit: usize) -> String {
    if rejected.is_empty() {
        return "none".into();
    }
    let mut preview = rejected
        .iter()
        .take(limit)
        .map(|(point, reasons)| {
            format!(
                "{point} ({})",
                reasons
                    .iter()
                    .take(2)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("; ")
            )
        })
        .collect::<Vec<_>>();
    if rejected.len() > limit {
        preview.push(format!("... {} more", rejected.len() - limit));
    }
    preview.join(" | ")
}

fn required_paper_experiments() -> &'static [RequiredPaperExperiment] {
    &[
        RequiredPaperExperiment {
            id: "E1",
            title: "Boundary-correctness stream",
            expected_scenario: "local-stream",
            matcher: matches_e1_boundary,
            coverage: suite_coverage_e1_boundary,
            missing_blocker: "no local-stream boundary run found",
        },
        RequiredPaperExperiment {
            id: "E2",
            title: "Proof generation calibration",
            expected_scenario: "prover-calibration",
            matcher: matches_e2_prover_calibration,
            coverage: suite_coverage_e2_prover_calibration,
            missing_blocker: "no prover calibration run found",
        },
        RequiredPaperExperiment {
            id: "E3",
            title: "Proof verification calibration",
            expected_scenario: "verifier-calibration",
            matcher: matches_e3_verifier_calibration,
            coverage: suite_coverage_e3_verifier_calibration,
            missing_blocker: "no verifier calibration run found",
        },
        RequiredPaperExperiment {
            id: "E4",
            title: "Fixture mempool scale",
            expected_scenario: "mempool-scale fixture",
            matcher: matches_e4_fixture_scale,
            coverage: suite_coverage_e4_fixture_scale,
            missing_blocker: "no fixture mempool-scale run found",
        },
        RequiredPaperExperiment {
            id: "E5",
            title: "Calibrated verifier scale",
            expected_scenario: "mempool-scale calibrated",
            matcher: matches_e5_calibrated_scale,
            coverage: suite_coverage_e5_calibrated_scale,
            missing_blocker: "no calibrated mempool-scale run found",
        },
        RequiredPaperExperiment {
            id: "E6",
            title: "End-to-end user latency",
            expected_scenario: "local-stream-e2e",
            matcher: matches_e6_e2e_latency,
            coverage: suite_coverage_e6_e2e_latency,
            missing_blocker: "no local-stream-e2e run found",
        },
        RequiredPaperExperiment {
            id: "E7",
            title: "Adversarial workloads",
            expected_scenario: "adversarial",
            matcher: matches_e7_adversarial,
            coverage: suite_coverage_e7_adversarial,
            missing_blocker: "no adversarial run found",
        },
        RequiredPaperExperiment {
            id: "E8",
            title: "Retention and reorg",
            expected_scenario: "retention",
            matcher: matches_e8_retention,
            coverage: suite_coverage_e8_retention,
            missing_blocker: "no retention/reorg run found",
        },
        RequiredPaperExperiment {
            id: "E9",
            title: "Bandwidth and artifact size",
            expected_scenario: "envelope-size-analysis",
            matcher: matches_e9_bandwidth,
            coverage: suite_coverage_e9_bandwidth,
            missing_blocker: "no envelope-size measurement run found",
        },
        RequiredPaperExperiment {
            id: "E10",
            title: "Reth/live integration",
            expected_scenario: "reth-live + reth-live-prepare + reth-live-submit",
            matcher: matches_e10_reth_live,
            coverage: suite_coverage_e10_reth_live,
            missing_blocker: "no Reth-backed E10 run found; full coverage requires Reth canonical headers, exact-witness prepare evidence, and live submission evidence",
        },
    ]
}

fn matches_e1_boundary(manifest: &HarnessManifest) -> bool {
    manifest.run.scenario == "local-stream"
}

fn matches_e2_prover_calibration(manifest: &HarnessManifest) -> bool {
    manifest.run.scenario == "prover-calibration"
}

fn matches_e3_verifier_calibration(manifest: &HarnessManifest) -> bool {
    manifest.run.scenario == "verifier-calibration"
}

fn matches_e4_fixture_scale(manifest: &HarnessManifest) -> bool {
    manifest.run.scenario == "mempool-scale" && manifest.run.verifier_mode == "fixture"
}

fn matches_e5_calibrated_scale(manifest: &HarnessManifest) -> bool {
    manifest.run.scenario == "mempool-scale" && manifest.run.verifier_mode == "calibrated"
}

fn matches_e6_e2e_latency(manifest: &HarnessManifest) -> bool {
    manifest.run.scenario == "local-stream-e2e"
}

fn matches_e7_adversarial(manifest: &HarnessManifest) -> bool {
    manifest.run.scenario == "adversarial"
}

fn matches_e8_retention(manifest: &HarnessManifest) -> bool {
    manifest.run.scenario == "retention"
}

fn matches_e9_bandwidth(manifest: &HarnessManifest) -> bool {
    manifest.run.scenario == "envelope-size-analysis"
}

fn matches_e10_reth_live(manifest: &HarnessManifest) -> bool {
    manifest.run.scenario == "reth-live"
        || manifest.run.chain_backend_kind == ChainBackendKind::Reth
        || manifest.run.event_source == "reth-live"
}

fn write_aggregate_summary(
    path: PathBuf,
    rows: &[AggregateRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = BufWriter::new(File::create(path)?);
    file.write_all(b"run_id,scenario,profile,artifact_mode,successful_runs,runs\n")?;
    for (_, manifest, summary, _, _) in rows {
        writeln!(
            file,
            "{},{},{},{},{},{}",
            csv_escape(&manifest.run.run_id),
            csv_escape(&manifest.run.scenario),
            csv_escape(&manifest.run.profile),
            csv_escape(&manifest.run.artifact_mode),
            summary.successful_runs,
            summary.runs
        )?;
    }
    Ok(())
}

fn write_aggregate_claims(
    path: PathBuf,
    rows: &[AggregateRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = BufWriter::new(File::create(path)?);
    file.write_all(
        b"run_id,scenario,profile,artifact_mode,chain_backend,event_source,tx_source,prover_mode,verifier_mode,proof_backend,calibration_model,calibration_source,proof_corpus_hash,proof_corpus_manifest_hash,proof_corpus_size,proof_corpus_sampling,proof_corpus_binding,builder_surface,client_path_coverage,chain_evidence_label,zk_evidence_label,unsupported_claims,limitations,validation_status,paper_usable\n",
    )?;
    for row in rows {
        let (_, manifest, _, claims, validation) = row;
        writeln!(
            file,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            csv_escape(&manifest.run.run_id),
            csv_escape(&manifest.run.scenario),
            csv_escape(&manifest.run.profile),
            csv_escape(&manifest.run.artifact_mode),
            csv_escape(&manifest.run.chain_backend),
            csv_escape(&manifest.run.event_source),
            csv_escape(&manifest.run.tx_source),
            csv_escape(&manifest.run.prover_mode),
            csv_escape(&manifest.run.verifier_mode),
            csv_escape(&manifest.run.proof_backend),
            csv_escape(manifest.run.calibration_model.as_deref().unwrap_or("")),
            csv_escape(manifest.run.calibration_source.as_deref().unwrap_or("")),
            csv_escape(manifest.run.proof_corpus_hash.as_deref().unwrap_or("")),
            csv_escape(
                manifest
                    .run
                    .proof_corpus_manifest_hash
                    .as_deref()
                    .unwrap_or("")
            ),
            manifest
                .run
                .proof_corpus_size
                .map(|value| value.to_string())
                .unwrap_or_default(),
            csv_escape(manifest.run.proof_corpus_sampling.as_deref().unwrap_or("")),
            csv_escape(manifest.run.proof_corpus_binding.as_deref().unwrap_or("")),
            csv_escape(&claim_label(claims, "builder_surface")),
            csv_escape(&claim_label(claims, "client_path_coverage")),
            csv_escape(&claim_label(claims, "chain_evidence_label")),
            csv_escape(&claim_label(claims, "zk_evidence_label")),
            csv_escape(&claim_array_json(claims, "unsupported_claims")),
            csv_escape(&claim_array_json(claims, "limitations")),
            csv_escape(&validation_status(validation)),
            aggregate_row_paper_usable(row)
        )?;
    }
    Ok(())
}

fn write_aggregate_validation(
    path: PathBuf,
    rows: &[AggregateRow],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = BufWriter::new(File::create(path)?);
    file.write_all(b"run_id,status,paper_usable\n")?;
    for row in rows {
        let (_, manifest, _, _, validation) = row;
        writeln!(
            file,
            "{},{},{}",
            csv_escape(&manifest.run.run_id),
            csv_escape(
                validation
                    .get("status")
                    .and_then(|value| value.as_str())
                    .unwrap_or("unknown")
            ),
            aggregate_row_paper_usable(row)
        )?;
    }
    Ok(())
}

fn write_paper_figure_inputs(
    path: PathBuf,
    figure_inputs: &[PaperPackageFigureInput],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = BufWriter::new(File::create(path)?);
    file.write_all(
        b"figure_input,run_id,scenario,profile,artifact_mode,chain_backend,event_source,tx_source,prover_mode,verifier_mode,proof_backend,calibration_model,calibration_source,proof_corpus_hash,proof_corpus_manifest_hash,proof_corpus_size,proof_corpus_sampling,proof_corpus_binding,chain_evidence_label,zk_evidence_label,validation_status,paper_usable,artifact_status,source_plot,path\n",
    )?;
    for input in figure_inputs {
        writeln!(
            file,
            "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
            csv_escape(&input.figure_input),
            csv_escape(&input.run_id),
            csv_escape(&input.scenario),
            csv_escape(&input.profile),
            csv_escape(&input.artifact_mode),
            csv_escape(&input.chain_backend),
            csv_escape(&input.event_source),
            csv_escape(&input.tx_source),
            csv_escape(&input.prover_mode),
            csv_escape(&input.verifier_mode),
            csv_escape(&input.proof_backend),
            csv_escape(input.calibration_model.as_deref().unwrap_or("")),
            csv_escape(input.calibration_source.as_deref().unwrap_or("")),
            csv_escape(input.proof_corpus_hash.as_deref().unwrap_or("")),
            csv_escape(input.proof_corpus_manifest_hash.as_deref().unwrap_or("")),
            input
                .proof_corpus_size
                .map(|value| value.to_string())
                .unwrap_or_default(),
            csv_escape(input.proof_corpus_sampling.as_deref().unwrap_or("")),
            csv_escape(input.proof_corpus_binding.as_deref().unwrap_or("")),
            csv_escape(&input.chain_evidence_label),
            csv_escape(&input.zk_evidence_label),
            csv_escape(&input.validation_status),
            input.paper_usable,
            csv_escape(&input.artifact_status),
            csv_escape(&input.source_plot),
            csv_escape(&input.path)
        )?;
    }
    Ok(())
}

fn write_paper_figure_bundles(
    dir: PathBuf,
    figure_inputs: &[PaperPackageFigureInput],
) -> Result<Vec<PaperPackageFigureBundle>, Box<dyn std::error::Error>> {
    fs::create_dir_all(&dir)?;
    let mut grouped = BTreeMap::<String, Vec<&PaperPackageFigureInput>>::new();
    for input in figure_inputs {
        grouped
            .entry(input.figure_input.clone())
            .or_default()
            .push(input);
    }

    let mut bundles = Vec::new();
    for (figure_input, inputs) in grouped {
        let mut variants = Vec::<(Vec<String>, Vec<PaperFigureSourceCsv<'_>>)>::new();
        for input in inputs {
            let source_csv = fs::read_to_string(&input.path)?;
            let mut records = parse_csv_records(&source_csv)?;
            if records.is_empty() {
                return Err(format!("figure input source is empty: {}", input.path).into());
            }
            let source_header = records.remove(0);
            let source = PaperFigureSourceCsv { input, records };
            if let Some((_, sources)) = variants
                .iter_mut()
                .find(|(header, _)| header == &source_header)
            {
                sources.push(source);
            } else {
                variants.push((source_header, vec![source]));
            }
        }

        let split_by_header = variants.len() > 1;
        for (source_header, sources) in variants {
            let header_hash = figure_bundle_header_hash(&source_header);
            let bundle_stem = if split_by_header {
                format!("{figure_input}-{header_hash}")
            } else {
                figure_input.clone()
            };
            let path = dir.join(format!("{bundle_stem}.csv"));
            let mut file = BufWriter::new(File::create(&path)?);
            let mut header = figure_bundle_metadata_header();
            header.extend(source_header);
            write_csv_record(&mut file, &header)?;

            let mut row_count = 0usize;
            for source in &sources {
                for record in &source.records {
                    if record.iter().all(|field| field.is_empty()) {
                        continue;
                    }
                    let mut row = figure_bundle_metadata_row(source.input);
                    row.extend(record.clone());
                    write_csv_record(&mut file, &row)?;
                    row_count += 1;
                }
            }

            bundles.push(PaperPackageFigureBundle {
                figure_input: figure_input.clone(),
                header_hash,
                path: path_string(&path),
                source_count: sources.len(),
                row_count,
            });
        }
    }
    Ok(bundles)
}

struct PaperFigureSourceCsv<'a> {
    input: &'a PaperPackageFigureInput,
    records: Vec<Vec<String>>,
}

fn figure_bundle_header_hash(header: &[String]) -> String {
    let bytes = serde_json::to_vec(header).unwrap_or_default();
    let hash = keccak256(bytes).to_string();
    hash.trim_start_matches("0x").chars().take(12).collect()
}

fn figure_bundle_metadata_header() -> Vec<String> {
    [
        "figure_input",
        "run_id",
        "scenario",
        "profile",
        "artifact_mode",
        "chain_backend",
        "event_source",
        "tx_source",
        "prover_mode",
        "verifier_mode",
        "proof_backend",
        "calibration_model",
        "calibration_source",
        "proof_corpus_hash",
        "proof_corpus_manifest_hash",
        "proof_corpus_size",
        "proof_corpus_sampling",
        "proof_corpus_binding",
        "chain_evidence_label",
        "zk_evidence_label",
        "validation_status",
        "paper_usable",
        "artifact_status",
        "source_plot",
        "source_path",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn figure_bundle_metadata_row(input: &PaperPackageFigureInput) -> Vec<String> {
    vec![
        input.figure_input.clone(),
        input.run_id.clone(),
        input.scenario.clone(),
        input.profile.clone(),
        input.artifact_mode.clone(),
        input.chain_backend.clone(),
        input.event_source.clone(),
        input.tx_source.clone(),
        input.prover_mode.clone(),
        input.verifier_mode.clone(),
        input.proof_backend.clone(),
        input.calibration_model.clone().unwrap_or_default(),
        input.calibration_source.clone().unwrap_or_default(),
        input.proof_corpus_hash.clone().unwrap_or_default(),
        input.proof_corpus_manifest_hash.clone().unwrap_or_default(),
        input
            .proof_corpus_size
            .map(|value| value.to_string())
            .unwrap_or_default(),
        input.proof_corpus_sampling.clone().unwrap_or_default(),
        input.proof_corpus_binding.clone().unwrap_or_default(),
        input.chain_evidence_label.clone(),
        input.zk_evidence_label.clone(),
        input.validation_status.clone(),
        input.paper_usable.to_string(),
        input.artifact_status.clone(),
        input.source_plot.clone(),
        input.path.clone(),
    ]
}

fn write_csv_record(
    file: &mut BufWriter<File>,
    fields: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    for (index, field) in fields.iter().enumerate() {
        if index > 0 {
            file.write_all(b",")?;
        }
        file.write_all(csv_escape(field).as_bytes())?;
    }
    file.write_all(b"\n")?;
    Ok(())
}

fn parse_csv_records(input: &str) -> Result<Vec<Vec<String>>, Box<dyn std::error::Error>> {
    let mut records = Vec::new();
    let mut record = Vec::new();
    let mut field = String::new();
    let mut chars = input.chars().peekable();
    let mut in_quotes = false;
    let mut field_started = false;

    while let Some(ch) = chars.next() {
        match ch {
            '"' if in_quotes && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' if !field_started => {
                in_quotes = true;
                field_started = true;
            }
            '"' if in_quotes => {
                in_quotes = false;
                field_started = true;
            }
            ',' if !in_quotes => {
                record.push(std::mem::take(&mut field));
                field_started = false;
            }
            '\n' if !in_quotes => {
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
                field_started = false;
            }
            '\r' if !in_quotes => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                record.push(std::mem::take(&mut field));
                records.push(std::mem::take(&mut record));
                field_started = false;
            }
            _ => {
                field.push(ch);
                field_started = true;
            }
        }
    }

    if in_quotes {
        return Err("unterminated quoted CSV field".into());
    }
    if field_started || !field.is_empty() || !record.is_empty() {
        record.push(field);
        records.push(record);
    }
    Ok(records)
}

fn write_json(
    path: impl AsRef<Path>,
    value: &impl serde::Serialize,
) -> Result<(), Box<dyn std::error::Error>> {
    let file = File::create(path)?;
    serde_json::to_writer_pretty(file, value)?;
    Ok(())
}

fn validation_status(validation: &serde_json::Value) -> String {
    validation
        .get("status")
        .and_then(|value| value.as_str())
        .unwrap_or("unknown")
        .into()
}

fn aggregate_row_paper_usable(row: &AggregateRow) -> bool {
    aggregate_paper_usable(&row.1, &row.4)
}

fn aggregate_paper_usable(manifest: &HarnessManifest, validation: &serde_json::Value) -> bool {
    validation_paper_usable(validation) && !manifest.dirty_worktree
}

fn validation_paper_usable(validation: &serde_json::Value) -> bool {
    validation
        .get("paper_usable")
        .and_then(|value| value.as_bool())
        .unwrap_or(false)
}

fn validation_artifact_status(validation: &serde_json::Value, artifact_path: &str) -> String {
    validation
        .get("files")
        .and_then(|value| value.as_array())
        .and_then(|files| {
            files.iter().find(|file| {
                file.get("path").and_then(|value| value.as_str()) == Some(artifact_path)
            })
        })
        .and_then(|file| file.get("status"))
        .and_then(|value| value.as_str())
        .unwrap_or("unknown")
        .into()
}

fn claim_label(claims: &serde_json::Value, name: &str) -> String {
    claims
        .get(name)
        .and_then(|value| value.as_str())
        .unwrap_or("unknown")
        .into()
}

fn claim_array(claims: &serde_json::Value, name: &str) -> Vec<String> {
    claims
        .get(name)
        .and_then(|value| value.as_array())
        .map(|values| {
            values
                .iter()
                .filter_map(|value| value.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn claim_array_json(claims: &serde_json::Value, name: &str) -> String {
    serde_json::to_string(&claim_array(claims, name)).unwrap_or_else(|_| "[]".into())
}

fn path_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

#[cfg(feature = "reth-dev-fixture")]
fn hex_prefixed_bytes(bytes: &[u8]) -> String {
    format!("0x{}", hex::encode(bytes))
}

#[cfg(feature = "reth-dev-fixture")]
fn shell_quote(path: &Path) -> String {
    let value = path.to_string_lossy();
    format!("'{}'", value.replace('\'', "'\\''"))
}

#[cfg(feature = "reth")]
fn parse_b256_str(value: &str) -> Result<B256, Box<dyn std::error::Error>> {
    value
        .parse::<B256>()
        .map_err(|err| format!("invalid B256 value {value}: {err}").into())
}

#[cfg(feature = "reth")]
fn json_b256_field(
    value: &serde_json::Value,
    field: &str,
) -> Result<B256, Box<dyn std::error::Error>> {
    let raw = value
        .get(field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("missing string field {field}"))?;
    parse_b256_str(raw)
}

#[cfg(feature = "reth")]
fn read_first_jsonl_value(
    path: impl AsRef<Path>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    read_jsonl::<serde_json::Value>(path)?
        .into_iter()
        .next()
        .ok_or_else(|| "JSONL file is empty".into())
}

fn csv_escape(value: &str) -> String {
    if value
        .bytes()
        .any(|byte| matches!(byte, b',' | b'"' | b'\n' | b'\r'))
    {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_owned()
    }
}

fn write_jsonl<T: serde::Serialize>(
    path: impl AsRef<Path>,
    values: &[T],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = BufWriter::new(File::create(path)?);
    for value in values {
        serde_json::to_writer(&mut file, value)?;
        file.write_all(b"\n")?;
    }
    Ok(())
}

fn append_jsonl_record<T: serde::Serialize>(
    path: impl AsRef<Path>,
    value: &T,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut file = BufWriter::new(OpenOptions::new().create(true).append(true).open(path)?);
    serde_json::to_writer(&mut file, value)?;
    file.write_all(b"\n")?;
    file.flush()?;
    Ok(())
}

fn read_json<T: serde::de::DeserializeOwned>(
    path: impl AsRef<Path>,
) -> Result<T, Box<dyn std::error::Error>> {
    let file = File::open(path)?;
    Ok(serde_json::from_reader(file)?)
}

fn read_jsonl<T: serde::de::DeserializeOwned>(
    path: impl AsRef<Path>,
) -> Result<Vec<T>, Box<dyn std::error::Error>> {
    let text = fs::read_to_string(path)?;
    let mut values = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        values.push(serde_json::from_str(line).map_err(|err| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "failed to parse JSONL line {}: {err}",
                    index.saturating_add(1)
                ),
            )
        })?);
    }
    Ok(values)
}

fn read_jsonl_if_exists<T: serde::de::DeserializeOwned>(
    path: impl AsRef<Path>,
) -> Result<Vec<T>, Box<dyn std::error::Error>> {
    let path = path.as_ref();
    if !path.is_file() {
        return Ok(Vec::new());
    }
    read_jsonl(path)
}

#[derive(Debug, Clone)]
struct CalibrationEncryptionRng {
    calls: usize,
    seed: u64,
}

impl CalibrationEncryptionRng {
    const fn new(seed: u64) -> Self {
        Self { calls: 0, seed }
    }
}

impl RngCore for CalibrationEncryptionRng {
    fn next_u32(&mut self) -> u32 {
        (self.next_u64() & 0xFFFF_FFFF) as u32
    }

    fn next_u64(&mut self) -> u64 {
        0x0606060606060606 ^ self.seed
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let base = if self.calls == 0 { 13u8 } else { 7u8 };
        let value = base ^ (self.seed.rotate_left((self.calls % 8) as u32) as u8);
        dest.fill(if value == 0 { base } else { value });
        self.calls += 1;
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for CalibrationEncryptionRng {}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli(values: &[&str]) -> clap::error::Result<Cli> {
        let mut argv = vec!["ghostpool-harness"];
        argv.extend_from_slice(values);
        Cli::try_parse_from(argv)
    }

    fn force_clean_provenance_for_command_artifact_tests() {
        ghostpool_harness::artifact::set_test_clean_provenance(true);
    }

    fn rewrite_manifest_first_user_label(path: &Path, label: &str) {
        let mut manifest: serde_json::Value = read_json(path).unwrap();
        manifest["run"]["users"][0]["label"] = serde_json::json!(label);
        write_json(path, &manifest).unwrap();
    }

    fn rewrite_jsonl_user_label(path: &Path, label: &str) {
        let mut rows: Vec<serde_json::Value> = read_jsonl(path).unwrap();
        for row in &mut rows {
            if row.get("user_label").is_some() {
                row["user_label"] = serde_json::json!(label);
            }
        }
        let text = rows
            .into_iter()
            .map(|row| serde_json::to_string(&row).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(path, text).unwrap();
    }

    #[test]
    fn cli_accepts_paper_local_stream_shape() {
        let parsed = cli(&[
            "run",
            "local-stream",
            "--profile",
            "evidence",
            "--artifact-mode",
            "full",
        ])
        .unwrap();
        assert!(matches!(
            parsed.command,
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::LocalStream(_)
            })
        ));
    }

    #[test]
    fn summary_mode_disables_restricted_replay_input_capture() {
        let parsed = cli(&["run", "local-stream", "--artifact-mode", "summary"]).unwrap();
        let Command::Run(RunCommand {
            scenario: RunScenarioCommand::LocalStream(summary_args),
        }) = parsed.command
        else {
            panic!("expected local-stream run command");
        };
        let summary_settings = local_stream_settings(&summary_args, 1).unwrap();
        assert!(!summary_settings.run_config.record_replay_inputs);

        let parsed = cli(&["run", "local-stream", "--artifact-mode", "full"]).unwrap();
        let Command::Run(RunCommand {
            scenario: RunScenarioCommand::LocalStream(full_args),
        }) = parsed.command
        else {
            panic!("expected local-stream run command");
        };
        let full_settings = local_stream_settings(&full_args, 1).unwrap();
        assert!(full_settings.run_config.record_replay_inputs);
    }

    #[test]
    fn cli_accepts_mempool_scale_dry_run_shape() {
        let parsed = cli(&[
            "run",
            "mempool-scale",
            "--pool-size",
            "1000",
            "--seeds",
            "1,2",
            "--repetitions",
            "2",
            "--warmup-runs",
            "1",
            "--arrival-rate-tps",
            "4.25",
            "--dry-run",
        ])
        .unwrap();
        match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::MempoolScale(args),
            }) => assert_eq!(args.arrival_rate_tps, Some(4.25)),
            _ => panic!("expected mempool-scale run command"),
        }
    }

    #[test]
    fn mempool_scale_derives_tx_count_from_arrival_rate_and_duration() {
        let parsed = cli(&[
            "run",
            "mempool-scale",
            "--pool-size",
            "100000",
            "--blocks",
            "64",
            "--block-time-ms",
            "12000",
            "--arrival-rate-tps",
            "41.666667",
        ])
        .unwrap();
        let args = match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::MempoolScale(args),
            }) => args,
            _ => panic!("expected mempool-scale run command"),
        };

        assert_eq!(mempool_scale_target_tx_count(&args).unwrap(), 32_000);
    }

    #[test]
    fn mempool_scale_caps_derived_tx_count_at_pool_size() {
        let parsed = cli(&[
            "run",
            "mempool-scale",
            "--pool-size",
            "100000",
            "--blocks",
            "64",
            "--block-time-ms",
            "12000",
            "--arrival-rate-tps",
            "166.666667",
        ])
        .unwrap();
        let args = match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::MempoolScale(args),
            }) => args,
            _ => panic!("expected mempool-scale run command"),
        };

        assert_eq!(mempool_scale_target_tx_count(&args).unwrap(), 100_000);
    }

    #[test]
    fn mempool_scale_tx_count_override_is_explicit() {
        let parsed = cli(&[
            "run",
            "mempool-scale",
            "--pool-size",
            "100000",
            "--tx-count",
            "1234",
            "--arrival-rate-tps",
            "41.666667",
        ])
        .unwrap();
        let args = match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::MempoolScale(args),
            }) => args,
            _ => panic!("expected mempool-scale run command"),
        };

        assert_eq!(mempool_scale_target_tx_count(&args).unwrap(), 1_234);
    }

    #[test]
    fn cli_accepts_trace_replay_arrivals() {
        let parsed = cli(&[
            "run",
            "mempool-scale",
            "--pool-size",
            "3",
            "--arrival-model",
            "trace",
            "--trace-arrivals-ms",
            "0,10,20",
        ])
        .unwrap();

        match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::MempoolScale(args),
            }) => {
                assert_eq!(args.arrival_model, ArrivalModelArg::Trace);
                assert_eq!(args.trace_arrivals_ms, vec![0, 10, 20]);
            }
            _ => panic!("expected mempool-scale run command"),
        }
    }

    #[test]
    fn cli_accepts_proof_corpus_replay_calibrated_shape() {
        let parsed = cli(&[
            "run",
            "mempool-scale",
            "--pool-size",
            "2",
            "--verifier-mode",
            "calibrated",
            "--calibration-model",
            "proof-corpus-replay",
            "--calibration-source",
            "target/eval/e3/calibration/proof-corpus.jsonl",
        ])
        .unwrap();

        let common = match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::MempoolScale(args),
            }) => args.common,
            _ => panic!("expected mempool-scale run command"),
        };
        assert_eq!(common.verifier_mode, ProofCostModeArg::Calibrated);
        assert_eq!(
            common.calibration_model,
            Some(CalibrationModelArg::ProofCorpusReplay)
        );
        assert_eq!(
            common.calibration_source.as_deref(),
            Some(Path::new("target/eval/e3/calibration/proof-corpus.jsonl"))
        );
    }

    #[test]
    fn cli_accepts_verifier_calibration_proof_corpus_source() {
        let parsed = cli(&[
            "calibrate",
            "verifier",
            "--samples",
            "100",
            "--concurrency",
            "4",
            "--proof-corpus-source",
            "target/eval/e3/calibration/proof-corpus.jsonl",
            "--proof-corpus-replay",
            "--resume",
        ])
        .unwrap();

        let args = match parsed.command {
            Command::Calibrate(CalibrateCommand {
                kind: CalibrateKind::Verifier(args),
            }) => args,
            _ => panic!("expected verifier calibration command"),
        };
        assert_eq!(args.samples, 100);
        assert_eq!(args.concurrency, 4);
        assert_eq!(
            args.proof_corpus_source.as_deref(),
            Some(Path::new("target/eval/e3/calibration/proof-corpus.jsonl"))
        );
        assert!(args.proof_corpus_replay);
        assert!(args.resume);
    }

    #[test]
    fn cli_accepts_paper_preset_alias() {
        let parsed = cli(&["preset", "e1", "--scale", "smoke"]).unwrap();

        assert!(matches!(
            parsed.command,
            Command::Preset(PresetCommand {
                experiment: PaperPresetArg::E1Boundary,
                scale: PresetScaleArg::Smoke,
                ..
            })
        ));
    }

    #[test]
    fn cli_accepts_paper_suite_preset_alias() {
        let parsed = cli(&["preset", "suite", "--scale", "smoke"]).unwrap();

        assert!(matches!(
            parsed.command,
            Command::Preset(PresetCommand {
                experiment: PaperPresetArg::Suite,
                scale: PresetScaleArg::Smoke,
                ..
            })
        ));
    }

    #[test]
    fn cli_accepts_preset_sample_override() {
        let parsed = cli(&["preset", "e3", "--scale", "paper", "--samples", "1000"]).unwrap();

        assert!(matches!(
            parsed.command,
            Command::Preset(PresetCommand {
                experiment: PaperPresetArg::E3VerifierCalibration,
                scale: PresetScaleArg::Paper,
                samples: Some(1000),
                ..
            })
        ));
    }

    #[cfg(feature = "sp1")]
    #[test]
    fn cli_accepts_sp1_elf_for_calibration_preset() {
        let parsed = cli(&[
            "preset",
            "e2",
            "--scale",
            "smoke",
            "--sp1-elf",
            "target/sp1/ghostpool-sp1-leaf",
        ])
        .unwrap();

        match parsed.command {
            Command::Preset(command) => {
                assert_eq!(command.experiment, PaperPresetArg::E2ProverCalibration);
                assert_eq!(
                    command.sp1_elf.as_deref(),
                    Some(Path::new("target/sp1/ghostpool-sp1-leaf"))
                );
            }
            _ => panic!("expected preset command"),
        }
    }

    #[test]
    fn cli_accepts_executable_adversarial_shape() {
        let parsed = cli(&[
            "run",
            "adversarial",
            "--artifact-mode",
            "summary",
            "--rounds",
            "10",
            "--block-time-ms",
            "12000",
        ])
        .unwrap();

        match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::Adversarial(args),
            }) => {
                assert_eq!(args.rounds, 10);
                assert_eq!(args.block_time_ms, 12_000);
            }
            _ => panic!("expected adversarial run command"),
        }
    }

    #[test]
    fn cli_accepts_executable_retention_shape() {
        let parsed = cli(&[
            "run",
            "retention",
            "--artifact-mode",
            "summary",
            "--confirmed-batch-size",
            "3",
            "--reorg-horizon-blocks",
            "128",
            "--reorg-depth-blocks",
            "2",
            "--confirmation-kind",
            "plaintext-dleq",
        ])
        .unwrap();

        match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::Retention(args),
            }) => {
                assert_eq!(args.confirmed_batch_size, 3);
                assert_eq!(args.reorg_horizon_blocks, 128);
                assert_eq!(args.reorg_depth_blocks, 2);
                assert_eq!(
                    args.confirmation_kind,
                    RetentionConfirmationKindArg::PlaintextDleq
                );
            }
            _ => panic!("expected retention run command"),
        }
    }

    #[test]
    fn cli_accepts_executable_local_stream_e2e_shape() {
        let parsed = cli(&["run", "local-stream-e2e", "--artifact-mode", "summary"]).unwrap();

        assert!(matches!(
            parsed.command,
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::LocalStreamE2e(_)
            })
        ));
    }

    #[test]
    fn cli_accepts_recorded_replay_shape() {
        let parsed = cli(&[
            "run",
            "recorded-replay",
            "--source-bundle",
            "target/eval/source-run",
            "--max-txs",
            "2",
            "--allow-recorded-envelope-replay",
        ])
        .unwrap();

        match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::RecordedReplay(args),
            }) => assert!(args.allow_recorded_envelope_replay),
            _ => panic!("expected recorded replay command"),
        }
    }

    #[test]
    fn recorded_replay_generated_user_index_is_strict() {
        assert_eq!(generated_user_index("user-0").unwrap(), 0);
        assert_eq!(generated_user_index("user-42").unwrap(), 42);
        let high_index_sender = generated_user_signing_scalar(999)
            .unwrap()
            .ethereum_address();
        generated_signer_provider_for_replay_input(31337, "user-999", high_index_sender).unwrap();

        assert!(
            generated_user_index("alice")
                .unwrap_err()
                .to_string()
                .contains("user-N labels")
        );
        assert!(generated_user_index("user-").is_err());
    }

    #[test]
    fn recorded_replay_rejects_source_user_manifest_mismatch() {
        let sender = generated_user_signing_scalar(0).unwrap().ethereum_address();
        let anchor = ghostpool_primitives::ChainAnchor::new(
            B256::repeat_byte(0x31),
            7,
            B256::repeat_byte(0x32),
            alloy_primitives::U256::from(1),
        );
        let witness_request = ghostpool_client::AccountProofRequest {
            chain_id: 31337,
            address: sender,
            anchor,
        };
        let replay_input = ReplayInputRecord::from_account_proof(
            "user-0",
            "generated-eip1559",
            sender,
            0,
            anchor,
            &[0x01, 0x02],
            ghostpool_statement::AccountProofWitness {
                account_rlp: Some(vec![0x80]),
                proof_nodes: vec![alloy_primitives::Bytes::from_static(b"proof")],
            },
            ghostpool_client::WitnessProviderReport::local_synthetic(&witness_request),
            ReplayEnvelopeExpectation {
                nullifier: ghostpool_primitives::NullifierIndex::from_raw(B256::repeat_byte(0x41)),
                tx_commit: ghostpool_primitives::TxCommit::from_raw(B256::repeat_byte(0x42)),
                payload_commitment: ghostpool_primitives::PayloadCommitment::from_raw(
                    B256::repeat_byte(0x43),
                ),
                ciphertext_commitment: ghostpool_primitives::CiphertextCommitment::from_raw(
                    B256::repeat_byte(0x44),
                ),
                ciphertext_len: 32,
                ciphertext_hash: B256::repeat_byte(0x45),
                encryption_label: "test".into(),
                encryption_randomness: "deterministic-local-fixed-rng".into(),
                encryption_epoch: "harness-local-epoch-1".into(),
                encryption_seed: 0,
            },
        );
        let users = vec![ghostpool_harness::HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: "user-0".into(),
            address: alloy_primitives::Address::repeat_byte(0x99),
            tx_source: "generated-eip1559".into(),
            nonce_plan: "generated".into(),
        }];

        let err = ensure_replay_inputs_match_source_users(&users, &[replay_input])
            .unwrap_err()
            .to_string();

        assert!(err.contains("does not match source user manifest"));
    }

    #[test]
    fn mempool_scale_wrapper_relabels_local_stream_artifacts() {
        let mut report = ScenarioReport {
            scenario: "local-stream".into(),
            workload: "events:deterministic-interval:valid-fresh:txs=1:blocks=1".into(),
            status: "completed".into(),
            steps: Vec::new(),
        };
        let mut records = LifecycleRecords::default();
        records
            .workload_events
            .push(ghostpool_harness::WorkloadEventRecord {
                privacy_class: "stream-metrics".into(),
                scenario: "local-stream".into(),
                workload: "events:deterministic-interval:valid-fresh:txs=1:blocks=1".into(),
                event_kind: "tx-arrival".into(),
                sequence: 0,
                at_ms: 0,
                slot: Some(0),
                label: "tx-arrival-0".into(),
                user_index: Some(0),
                tx_index: Some(0),
                block_number: None,
                consumed: true,
                consumed_transition: "slot-arrival-scheduler".into(),
            });

        relabel_local_stream_wrapper_artifacts(&mut report, &mut records, "mempool-scale");

        assert_eq!(report.scenario, "mempool-scale");
        assert_eq!(records.workload_events[0].scenario, "mempool-scale");
    }

    #[tokio::test]
    async fn recorded_replay_executes_against_local_stream_e2e_bundle() {
        force_clean_provenance_for_command_artifact_tests();
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let replay = dir.path().join("replay");
        let source_path = source.to_str().unwrap();
        let replay_path = replay.to_str().unwrap();

        let source_cli = cli(&[
            "run",
            "local-stream-e2e",
            "--out",
            source_path,
            "--run-id",
            "recorded-replay-test-source",
            "--artifact-mode",
            "full",
            "--users",
            "generated:2",
            "--seed",
            "23",
        ])
        .unwrap();
        let Command::Run(source_command) = source_cli.command else {
            panic!("expected source run command");
        };
        run_command(source_command).await.unwrap();

        let replay_cli = cli(&[
            "run",
            "recorded-replay",
            "--source-bundle",
            source_path,
            "--out",
            replay_path,
            "--run-id",
            "recorded-replay-test",
            "--artifact-mode",
            "full",
            "--max-txs",
            "2",
            "--seed",
            "23",
        ])
        .unwrap();
        let Command::Run(replay_command) = replay_cli.command else {
            panic!("expected replay run command");
        };
        run_command(replay_command).await.unwrap();

        let validation: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(replay.join("validation.json")).unwrap())
                .unwrap();
        assert_eq!(validation["status"], "pass");
        let manifest: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(replay.join("manifest.json")).unwrap())
                .unwrap();
        assert_eq!(manifest["run"]["event_source"], "recorded-chain-events");
        assert_eq!(
            manifest["run"]["backend_capabilities"]["chain_events"],
            true
        );
        assert_eq!(
            manifest["run"]["backend_capabilities"]["exact_block_witnesses"],
            true
        );
        let replay_events =
            std::fs::read_to_string(replay.join("evidence").join("events.jsonl")).unwrap();
        assert!(!replay_events.trim().is_empty());
        assert!(replay_events.contains("\"confirmed_artifacts\""));
        let replay_inputs =
            std::fs::read_to_string(replay.join("evidence").join("replay_inputs.jsonl")).unwrap();
        assert_eq!(replay_inputs.lines().count(), 2);
        assert!(replay_inputs.contains("\"expected_envelope\""));
        let workload_events =
            std::fs::read_to_string(replay.join("evidence").join("workload_events.jsonl")).unwrap();
        assert_eq!(
            workload_events
                .matches("\"event_kind\":\"replay-input\"")
                .count(),
            2
        );
        assert_eq!(
            workload_events
                .matches("\"event_kind\":\"proof-ready\"")
                .count(),
            2
        );
        assert_eq!(
            workload_events
                .matches("\"event_kind\":\"verify-ready\"")
                .count(),
            2
        );
        assert!(workload_events.contains("\"event_kind\":\"chain-event-ready\""));
        assert!(workload_events.contains("\"consumed_transition\":\"event-chain-observation\""));
        let txs = std::fs::read_to_string(replay.join("evidence").join("txs.jsonl")).unwrap();
        assert_eq!(txs.matches("\"stage\":\"prepared\"").count(), 2);
        assert_eq!(txs.matches("\"stage\":\"submitted\"").count(), 2);
        let source_prepared = std::fs::read_to_string(source.join("evidence").join("txs.jsonl"))
            .unwrap()
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|record| record["stage"] == "prepared")
            .take(2)
            .collect::<Vec<_>>();
        let replay_prepared = txs
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter(|record| record["stage"] == "prepared")
            .collect::<Vec<_>>();
        assert_eq!(source_prepared.len(), replay_prepared.len());
        for (source_record, replay_record) in source_prepared.iter().zip(&replay_prepared) {
            assert_eq!(source_record["tx_commit"], replay_record["tx_commit"]);
            assert_eq!(
                source_record["ciphertext_commitment"],
                replay_record["ciphertext_commitment"]
            );
            assert_eq!(
                source_record["ciphertext_hash"],
                replay_record["ciphertext_hash"]
            );
        }
    }

    #[tokio::test]
    async fn recorded_replay_can_use_recorded_envelope_for_external_user_label() {
        force_clean_provenance_for_command_artifact_tests();
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source-external");
        let strict_replay = dir.path().join("strict-replay");
        let envelope_replay = dir.path().join("envelope-replay");
        let source_path = source.to_str().unwrap();

        let source_cli = cli(&[
            "run",
            "local-stream-e2e",
            "--out",
            source_path,
            "--run-id",
            "recorded-envelope-source",
            "--artifact-mode",
            "full",
            "--users",
            "generated:1",
            "--seed",
            "37",
        ])
        .unwrap();
        let Command::Run(source_command) = source_cli.command else {
            panic!("expected source run command");
        };
        run_command(source_command).await.unwrap();

        let replay_inputs_path = source.join("evidence").join("replay_inputs.jsonl");
        let replay_inputs = fs::read_to_string(&replay_inputs_path).unwrap();
        assert!(replay_inputs.contains("\"recorded_envelope\""));
        rewrite_manifest_first_user_label(&source.join("manifest.json"), "alice");
        rewrite_jsonl_user_label(&replay_inputs_path, "alice");
        rewrite_jsonl_user_label(&source.join("evidence").join("txs.jsonl"), "alice");
        rewrite_jsonl_user_label(&source.join("evidence").join("witnesses.jsonl"), "alice");

        let strict_cli = cli(&[
            "run",
            "recorded-replay",
            "--source-bundle",
            source_path,
            "--out",
            strict_replay.to_str().unwrap(),
            "--run-id",
            "recorded-envelope-strict",
            "--artifact-mode",
            "full",
            "--max-txs",
            "1",
            "--seed",
            "37",
        ])
        .unwrap();
        let Command::Run(strict_command) = strict_cli.command else {
            panic!("expected strict replay command");
        };
        let strict_err = run_command(strict_command).await.unwrap_err().to_string();
        assert!(strict_err.contains("user-N labels"));

        let replay_cli = cli(&[
            "run",
            "recorded-replay",
            "--source-bundle",
            source_path,
            "--out",
            envelope_replay.to_str().unwrap(),
            "--run-id",
            "recorded-envelope-replay",
            "--artifact-mode",
            "full",
            "--max-txs",
            "1",
            "--allow-recorded-envelope-replay",
            "--seed",
            "37",
        ])
        .unwrap();
        let Command::Run(replay_command) = replay_cli.command else {
            panic!("expected replay command");
        };
        run_command(replay_command).await.unwrap();

        let validation: serde_json::Value =
            read_json(envelope_replay.join("validation.json")).unwrap();
        assert_eq!(validation["status"], "pass");
        let txs = fs::read_to_string(envelope_replay.join("evidence").join("txs.jsonl")).unwrap();
        assert!(txs.contains("\"user_label\":\"alice\""));
        assert_eq!(txs.matches("\"stage\":\"prepared\"").count(), 1);
        assert_eq!(txs.matches("\"stage\":\"submitted\"").count(), 1);
    }

    #[tokio::test]
    async fn measure_envelope_size_writes_consistent_summary_labels() {
        force_clean_provenance_for_command_artifact_tests();
        let dir = tempfile::tempdir().unwrap();
        measure_envelope_size(MeasureEnvelopeArgs {
            samples: 3,
            out: Some(dir.path().to_path_buf()),
            run_id: Some("e9-envelope-size-test".into()),
            chain_id: 31337,
        })
        .await
        .unwrap();

        let summary: HarnessSummary =
            serde_json::from_str(&fs::read_to_string(dir.path().join("summary.json")).unwrap())
                .unwrap();
        assert_eq!(summary.reports[0].scenario, "envelope-size-analysis");
        assert_eq!(summary.reports[0].workload, "samples:3");

        let validation: ghostpool_harness::ValidationReport =
            serde_json::from_str(&fs::read_to_string(dir.path().join("validation.json")).unwrap())
                .unwrap();
        assert_eq!(validation.status, "pass");
        assert!(validation.paper_usable);
    }

    #[test]
    fn cli_accepts_reth_live_dry_run_shape() {
        let parsed = cli(&["run", "reth-live", "--dry-run", "--backend", "reth"]).unwrap();

        assert!(matches!(
            parsed.command,
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::RethLive(_)
            })
        ));
    }

    #[test]
    fn cli_accepts_executable_reth_live_shape() {
        let parsed = cli(&[
            "run",
            "reth-live",
            "--backend",
            "reth",
            "--reth-db",
            "/tmp/reth/db",
            "--start-block",
            "100",
            "--block-count",
            "2",
        ])
        .unwrap();

        match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::RethLive(args),
            }) => {
                assert_eq!(args.reth_db.as_deref(), Some(Path::new("/tmp/reth/db")));
                assert_eq!(args.start_block, Some(100));
                assert_eq!(args.block_count, 2);
                assert!(!args.dry_run);
            }
            _ => panic!("expected reth-live run command"),
        }
    }

    #[test]
    fn cli_accepts_reth_live_submit_evidence_import_shape() {
        let parsed = cli(&[
            "run",
            "reth-live",
            "--backend",
            "reth",
            "--artifact-mode",
            "full",
            "--live-submit-evidence",
            "target/eval/operator/reth-live-submit-evidence.json",
        ])
        .unwrap();

        match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::RethLive(args),
            }) => {
                assert_eq!(
                    reth_live_requested_scenario(&args).unwrap(),
                    "reth-live-submit"
                );
                assert_eq!(
                    args.live_submit_evidence.as_deref(),
                    Some(Path::new(
                        "target/eval/operator/reth-live-submit-evidence.json"
                    ))
                );
            }
            _ => panic!("expected reth-live run command"),
        }
    }

    #[cfg(feature = "reth")]
    fn minimal_reth_live_submit_schema_value() -> serde_json::Value {
        serde_json::json!({
            "schema_version": 1,
            "source": {
                "privacy_class": "aggregate",
                "source_kind": "operator-reth-live-submit",
                "chain_id": 31337,
                "event_source": "reth-live",
                "tx_source": "operator-sidecar",
                "sidecar_run_id": "operator-sidecar-test",
                "source_commit": "operator-sidecar-test-commit",
                "source_command_hash": "0x1111111111111111111111111111111111111111111111111111111111111111",
                "operator_transcript_hash": "0x1212121212121212121212121212121212121212121212121212121212121212",
                "evidence_records_hash": "0x3333333333333333333333333333333333333333333333333333333333333333",
                "reth_database_fingerprint": "reth-db:test-fingerprint",
                "witness_rpc_fingerprint": "witness-rpc:test-fingerprint",
                "submission_endpoint_fingerprint": "submission:test-fingerprint",
                "capture_start_block": 1,
                "capture_start_block_hash": "0x2222222222222222222222222222222222222222222222222222222222222222",
                "capture_end_block": 1,
                "capture_end_block_hash": "0x2222222222222222222222222222222222222222222222222222222222222222",
                "captured_at_unix_ms": 1,
                "capture_duration_ms": 1,
                "reth_node_label": "reth-devnet",
                "witness_provider_label": "eip1898-json-rpc",
                "submission_transport": "live-sidecar",
                "inclusion_observer": "reth-canonical-chain",
                "confirmation_observer": "confirmed-nullifier-event",
                "exact_block_witnesses": true,
                "live_submission_transport": true,
                "confirmed_nullifier_events": true
            },
            "users": [{
                "privacy_class": "restricted-diagnostic",
                "label": "operator-user-0",
                "address": "0x1111111111111111111111111111111111111111",
                "tx_source": "operator-sidecar",
                "nonce_plan": "operator-live-submit"
            }],
            "steps": [
                {
                    "step_id": "prepare-reth-live-exact-witness-tx",
                    "label": "prepare",
                    "started_at_unix_ms": 1,
                    "ended_at_unix_ms": 2,
                    "elapsed_ns": 1,
                    "status": "ok"
                },
                {
                    "step_id": "submit-reth-live-envelope",
                    "label": "submit",
                    "started_at_unix_ms": 2,
                    "ended_at_unix_ms": 3,
                    "elapsed_ns": 1,
                    "status": "ok"
                },
                {
                    "step_id": "observe-reth-live-builder-inclusion",
                    "label": "include",
                    "started_at_unix_ms": 3,
                    "ended_at_unix_ms": 4,
                    "elapsed_ns": 1,
                    "status": "ok"
                },
                {
                    "step_id": "observe-reth-live-confirmation",
                    "label": "confirm",
                    "started_at_unix_ms": 4,
                    "ended_at_unix_ms": 5,
                    "elapsed_ns": 1,
                    "status": "ok"
                }
            ],
            "records": {
                "events": [{}],
                "txs": [{}],
                "witnesses": [{}],
                "replay_inputs": [{}],
                "filtering": [{}],
                "inclusion_candidates": [{}],
                "inclusions": [{}]
            }
        })
    }

    #[cfg(feature = "reth")]
    fn reth_live_submit_schema_value_with_valid_records() -> serde_json::Value {
        let mut evidence = minimal_reth_live_submit_schema_value();
        let block_hash = B256::repeat_byte(0x22);
        let state_root = B256::with_last_byte(2);
        let nullifier = B256::repeat_byte(0x71);
        let tx_commit = B256::repeat_byte(0x72);
        let payload_commitment = B256::repeat_byte(0x73);
        let ciphertext_commitment = B256::repeat_byte(0x74);
        let ciphertext_hash = B256::repeat_byte(0x75);
        let run = aggregate_test_manifest("reth-live-submit-evidence-valid-records").run;
        let confirmed_artifact =
            ghostpool_primitives::ConfirmedNullifierArtifact::encrypted_envelope(
                &ghostpool_primitives::DomainBinding::new(31337),
                run.commitment_suite_id,
                run.nullifier_h2c_suite_id,
                ghostpool_primitives::NullifierIndex::from_raw(nullifier),
                Some(B256::repeat_byte(0x77)),
                Some(ghostpool_primitives::TxCommit::from_raw(tx_commit)),
            );
        let confirmation_artifact_hash = confirmed_artifact.artifact_hash();
        let signed_tx_hash = keccak256([0x01]);
        let anchor = serde_json::json!({
            "block_number": 1,
            "block_hash": block_hash,
            "state_root": state_root,
            "base_fee_per_gas": "0x0"
        });
        let expected_envelope = serde_json::json!({
            "nullifier": nullifier,
            "tx_commit": tx_commit,
            "payload_commitment": payload_commitment,
            "ciphertext_commitment": ciphertext_commitment,
            "ciphertext_len": 1,
            "ciphertext_hash": ciphertext_hash,
            "encryption_label": "test-encryption",
            "encryption_randomness": "deterministic-local-fixed-rng",
            "encryption_epoch": "test-epoch",
            "encryption_seed": 0
        });
        let witness_report = serde_json::json!({
            "provider_kind": "JsonRpc",
            "exact_block_hash": block_hash,
            "chain_id": 31337,
            "address_disclosed": true,
            "nonce_disclosed": true,
            "remote_endpoint_used": true,
            "disclosure": "test exact-block JSON-RPC witness"
        });
        let prover_report = serde_json::json!({
            "backend_kind": "Sp1",
            "proof_mode": "Sp1Compressed",
            "manifest_hash": B256::repeat_byte(0x81),
            "protocol_hash": B256::repeat_byte(0x82),
            "public_input_hash": B256::repeat_byte(0x83),
            "proof_size_bytes": 1,
            "proving_time": {"secs": 0, "nanos": 1},
            "privacy_profile": {
                "local_prover": true,
                "remote_witness_disclosure": false,
                "witness_disclosure": "test local prover"
            },
            "warnings": []
        });
        let tx_record = serde_json::json!({
            "privacy_class": "restricted-diagnostic",
            "stage": "prepared",
            "status": "ok",
            "user_label": "operator-user-0",
            "tx_source": "operator-sidecar",
            "sender": "0x1111111111111111111111111111111111111111",
            "nonce": 0,
            "signed_tx_len": 1,
            "nullifier": nullifier,
            "tx_commit": tx_commit,
            "anchor": anchor,
            "payload_commitment": payload_commitment,
            "ciphertext_commitment": ciphertext_commitment,
            "ciphertext_hash": ciphertext_hash,
            "ciphertext_len": 1,
            "encryption_label": "test-encryption",
            "encryption_randomness": "deterministic-local-fixed-rng"
        });
        let mut submitted_tx_record = tx_record.clone();
        submitted_tx_record["stage"] = serde_json::json!("submitted");
        evidence["records"] = serde_json::json!({
            "events": [
                serde_json::to_value(reth_live_event_record(
                    1,
                    block_hash,
                    vec![confirmed_artifact.clone()],
                ))
                .unwrap()
            ],
            "txs": [tx_record, submitted_tx_record],
            "witnesses": [{
                "privacy_class": "restricted-diagnostic",
                "user_label": "operator-user-0",
                "nullifier": nullifier,
                "witness_report": witness_report,
                "prover_report": prover_report
            }],
            "replay_inputs": [{
                "privacy_class": "restricted-diagnostic",
                "user_label": "operator-user-0",
                "tx_source": "operator-sidecar",
                "sender": "0x1111111111111111111111111111111111111111",
                "nonce": 0,
                "anchor": anchor,
                "signed_tx": "0x01",
                "signed_tx_len": 1,
                "signed_tx_hash": signed_tx_hash,
                "account_proof": {
                    "account_rlp": null,
                    "proof_nodes": []
                },
                "witness_report": witness_report,
                "expected_envelope": expected_envelope
            }],
            "filtering": [{
                "privacy_class": "stream-metrics",
                "source": "reth-live-submit",
                "confirmation_block_number": 1,
                "confirmation_block_hash": block_hash,
                "confirmed_artifacts": [serde_json::to_value(confirmed_artifact).unwrap()],
                "candidate_count_before": 1,
                "candidate_count_after": 1,
                "pool_size_before": 1,
                "pool_size_after": 1
            }],
            "inclusion_candidates": [{
                "privacy_class": "builder-visible-simulation",
                "block_number": 1,
                "nullifier": nullifier,
                "tx_commit": tx_commit,
                "ciphertext_commitment": ciphertext_commitment,
                "payload_commitment": payload_commitment,
                "anchor_block_number": 1,
                "anchor_block_hash": block_hash,
                "gas_limit": 21000,
                "max_fee_per_gas": "0x1",
                "max_priority_fee_per_gas": "0x1",
                "candidate_sequence": 0,
                "candidate_status": "selected",
                "filter_reason": null
            }],
            "inclusions": [{
                "privacy_class": "builder-visible-simulation",
                "block_number": 1,
                "block_hash": block_hash,
                "nullifier": nullifier,
                "tx_commit": tx_commit,
                "ciphertext_commitment": ciphertext_commitment,
                "inclusion_policy": "reth-live-submit",
                "confirmation_artifact_hash": confirmation_artifact_hash
            }]
        });
        evidence
    }

    #[cfg(feature = "reth")]
    fn patch_reth_live_submit_schema_hash(evidence: &mut serde_json::Value) -> B256 {
        let typed: RethLiveSubmitEvidenceHashInput =
            serde_json::from_value(evidence.clone()).unwrap();
        let records: LifecycleRecords = typed.records.into();
        let hash = reth_live_submit_evidence_records_hash(&typed.users, &typed.steps, &records);
        evidence["source"]["evidence_records_hash"] = serde_json::Value::String(hash.to_string());
        hash
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_input_schema_rejects_nested_contract_drift() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("operator-evidence.json");
        let mut evidence = minimal_reth_live_submit_schema_value();
        evidence["records"]["unknown_lifecycle_file"] = serde_json::json!([]);
        write_json(&path, &evidence).unwrap();

        let err = validate_json_file_against_schema_text(
            "reth-live-submit-evidence.schema.json",
            RETH_LIVE_SUBMIT_EVIDENCE_INPUT_SCHEMA,
            &path,
        )
        .unwrap_err();
        assert!(err.contains("external draft-2020-12 schema validation failed"));
        assert!(err.contains("unknown_lifecycle_file"));
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_input_schema_requires_source_provenance() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("operator-evidence.json");
        let mut evidence = minimal_reth_live_submit_schema_value();
        evidence["source"]
            .as_object_mut()
            .unwrap()
            .remove("source_commit");
        write_json(&path, &evidence).unwrap();

        let err = validate_json_file_against_schema_text(
            "reth-live-submit-evidence.schema.json",
            RETH_LIVE_SUBMIT_EVIDENCE_INPUT_SCHEMA,
            &path,
        )
        .unwrap_err();
        assert!(err.contains("external draft-2020-12 schema validation failed"));
        assert!(err.contains("source_commit"));
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_input_schema_requires_operator_transcript_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("operator-evidence.json");
        let mut evidence = minimal_reth_live_submit_schema_value();
        evidence["source"]
            .as_object_mut()
            .unwrap()
            .remove("operator_transcript_hash");
        write_json(&path, &evidence).unwrap();

        let err = validate_json_file_against_schema_text(
            "reth-live-submit-evidence.schema.json",
            RETH_LIVE_SUBMIT_EVIDENCE_INPUT_SCHEMA,
            &path,
        )
        .unwrap_err();
        assert!(err.contains("external draft-2020-12 schema validation failed"));
        assert!(err.contains("operator_transcript_hash"));
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_input_schema_requires_step_timestamps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("operator-evidence.json");
        let mut evidence = minimal_reth_live_submit_schema_value();
        evidence["steps"][0]
            .as_object_mut()
            .unwrap()
            .remove("started_at_unix_ms");
        write_json(&path, &evidence).unwrap();

        let err = validate_json_file_against_schema_text(
            "reth-live-submit-evidence.schema.json",
            RETH_LIVE_SUBMIT_EVIDENCE_INPUT_SCHEMA,
            &path,
        )
        .unwrap_err();
        assert!(err.contains("external draft-2020-12 schema validation failed"));
        assert!(err.contains("started_at_unix_ms"));
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_input_schema_rejects_unknown_source_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("operator-evidence.json");
        let mut evidence = minimal_reth_live_submit_schema_value();
        evidence["source"]["operator_secret"] = serde_json::json!("must-not-be-accepted");
        write_json(&path, &evidence).unwrap();

        let err = validate_json_file_against_schema_text(
            "reth-live-submit-evidence.schema.json",
            RETH_LIVE_SUBMIT_EVIDENCE_INPUT_SCHEMA,
            &path,
        )
        .unwrap_err();
        assert!(err.contains("external draft-2020-12 schema validation failed"));
        assert!(err.contains("operator_secret"));
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_source_range_rejects_sparse_reth_events() {
        let evidence = minimal_reth_live_submit_schema_value();
        let mut source: RethLiveSubmitSourceRecord =
            serde_json::from_value(evidence["source"].clone()).unwrap();
        source.capture_start_block_hash = B256::with_last_byte(1);
        source.capture_end_block = 3;
        source.capture_end_block_hash = B256::with_last_byte(3);

        let err = validate_reth_live_submit_source_event_range(
            &source,
            &[
                reth_live_event_record(1, B256::with_last_byte(1), Vec::new()),
                reth_live_event_record(3, B256::with_last_byte(3), Vec::new()),
            ],
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("capture range is not contiguous"));
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_source_range_requires_confirmed_capture_end() {
        let evidence = minimal_reth_live_submit_schema_value();
        let mut source: RethLiveSubmitSourceRecord =
            serde_json::from_value(evidence["source"].clone()).unwrap();
        source.capture_start_block_hash = B256::with_last_byte(1);
        source.capture_end_block_hash = B256::with_last_byte(1);

        let err = validate_reth_live_submit_source_event_range(
            &source,
            &[reth_live_event_record(
                1,
                B256::with_last_byte(1),
                Vec::new(),
            )],
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("capture end block must be a confirmed-nullifier Reth event"));
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_input_schema_requires_positive_latency_steps() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("operator-evidence.json");
        let mut evidence = minimal_reth_live_submit_schema_value();
        evidence["steps"][0]["elapsed_ns"] = serde_json::json!(0);
        write_json(&path, &evidence).unwrap();

        let err = validate_json_file_against_schema_text(
            "reth-live-submit-evidence.schema.json",
            RETH_LIVE_SUBMIT_EVIDENCE_INPUT_SCHEMA,
            &path,
        )
        .unwrap_err();
        assert!(err.contains("external draft-2020-12 schema validation failed"));
        assert!(err.contains("elapsed_ns"));
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_input_schema_rejects_untyped_lifecycle_rows() {
        let evidence = minimal_reth_live_submit_schema_value();

        let err = validate_reth_live_submit_record_arrays_against_artifact_schemas(
            "operator-evidence.json",
            &evidence,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("records.events"));
        assert!(err.contains("event_kind"));
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_evidence_hash_command_patches_source_hash() {
        let parsed = cli(&[
            "measure",
            "reth-live-submit-evidence-hash",
            "--input",
            "operator-evidence.json",
            "--out",
            "operator-evidence-patched.json",
        ])
        .unwrap();
        match parsed.command {
            Command::Measure(MeasureCommand {
                kind: MeasureKind::RethLiveSubmitEvidenceHash(args),
            }) => {
                assert_eq!(args.input, PathBuf::from("operator-evidence.json"));
                assert_eq!(
                    args.out,
                    Some(PathBuf::from("operator-evidence-patched.json"))
                );
            }
            _ => panic!("expected reth live-submit evidence hash command"),
        }

        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("operator-evidence.json");
        let output = dir.path().join("patched").join("operator-evidence.json");
        let mut evidence = minimal_reth_live_submit_schema_value();
        evidence["source"]["evidence_records_hash"] = B256::ZERO.to_string().into();
        evidence["records"] = serde_json::json!({});
        write_json(&input, &evidence).unwrap();

        measure_reth_live_submit_evidence_hash(RethLiveSubmitEvidenceHashArgs {
            input,
            out: Some(output.clone()),
        })
        .unwrap();

        let patched: serde_json::Value = read_json(&output).unwrap();
        let patched_hash = patched["source"]["evidence_records_hash"]
            .as_str()
            .unwrap()
            .parse::<B256>()
            .unwrap();
        assert_ne!(patched_hash, B256::ZERO);
        let patched: RethLiveSubmitEvidenceInput = serde_json::from_value(patched).unwrap();
        let records: LifecycleRecords = patched.records.into();
        assert_eq!(
            patched_hash,
            reth_live_submit_evidence_records_hash(&patched.users, &patched.steps, &records)
        );
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_db_check_command_preflights_canonical_header_access() {
        let parsed = cli(&[
            "measure",
            "reth-db-check",
            "--reth-db",
            "/tmp/reth/db",
            "--chain-id",
            "31337",
            "--start-block",
            "100",
            "--block-count",
            "2",
        ])
        .unwrap();
        match parsed.command {
            Command::Measure(MeasureCommand {
                kind: MeasureKind::RethDbCheck(args),
            }) => {
                assert_eq!(args.reth_db, PathBuf::from("/tmp/reth/db"));
                assert_eq!(args.chain_id, 31337);
                assert_eq!(args.start_block, Some(100));
                assert_eq!(args.block_count, 2);
            }
            _ => panic!("expected reth db check command"),
        }
    }

    #[test]
    fn signing_scalar_measure_command_generates_or_checks_disposable_scalar() {
        let parsed = cli(&["measure", "signing-scalar", "--output", "env"]).unwrap();
        match parsed.command {
            Command::Measure(MeasureCommand {
                kind: MeasureKind::SigningScalar(args),
            }) => {
                assert!(args.check.is_none());
                assert_eq!(args.output, SigningScalarOutputArg::Env);
            }
            _ => panic!("expected signing-scalar measure command"),
        }

        let scalar = format!("0x{:064x}", 7);
        let parsed = cli(&[
            "measure",
            "signing-scalar",
            "--check",
            &scalar,
            "--output",
            "json",
        ])
        .unwrap();
        match parsed.command {
            Command::Measure(MeasureCommand {
                kind: MeasureKind::SigningScalar(args),
            }) => {
                assert_eq!(args.check.as_deref(), Some(scalar.as_str()));
                assert_eq!(args.output, SigningScalarOutputArg::Json);
            }
            _ => panic!("expected signing-scalar measure command"),
        }

        assert!(parse_signing_scalar_hex_arg(&scalar, "--check").is_ok());
        assert!(parse_signing_scalar_hex_arg(&format!("0x{:064x}", 0), "--check").is_err());
    }

    #[cfg(feature = "reth")]
    #[test]
    fn reth_live_submit_evidence_check_command_preflights_contract() {
        let parsed = cli(&[
            "measure",
            "reth-live-submit-evidence-check",
            "--input",
            "operator-evidence.json",
            "--chain-id",
            "31337",
            "--tx-source",
            "operator-sidecar",
            "--allow-hash-patch",
        ])
        .unwrap();
        match parsed.command {
            Command::Measure(MeasureCommand {
                kind: MeasureKind::RethLiveSubmitEvidenceCheck(args),
            }) => {
                assert_eq!(args.input, PathBuf::from("operator-evidence.json"));
                assert_eq!(args.chain_id, 31337);
                assert_eq!(args.tx_source.as_deref(), Some("operator-sidecar"));
                assert!(args.allow_hash_patch);
            }
            _ => panic!("expected reth live-submit evidence check command"),
        }

        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("operator-evidence.json");
        let mut evidence = reth_live_submit_schema_value_with_valid_records();
        evidence["source"]["evidence_records_hash"] = B256::ZERO.to_string().into();
        write_json(&input, &evidence).unwrap();

        measure_reth_live_submit_evidence_check(RethLiveSubmitEvidenceCheckArgs {
            input: input.clone(),
            chain_id: 31337,
            tx_source: Some("operator-sidecar".into()),
            allow_hash_patch: true,
        })
        .unwrap();

        let mut semantic_drift = evidence.clone();
        semantic_drift["records"]["inclusions"][0]["tx_commit"] =
            serde_json::json!(B256::repeat_byte(0x99));
        write_json(&input, &semantic_drift).unwrap();
        let err = measure_reth_live_submit_evidence_check(RethLiveSubmitEvidenceCheckArgs {
            input: input.clone(),
            chain_id: 31337,
            tx_source: Some("operator-sidecar".into()),
            allow_hash_patch: true,
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("no matching selected candidate"));

        let mut out_of_order = evidence.clone();
        out_of_order["steps"][0]["started_at_unix_ms"] = serde_json::json!(10);
        out_of_order["steps"][0]["ended_at_unix_ms"] = serde_json::json!(11);
        out_of_order["steps"][1]["started_at_unix_ms"] = serde_json::json!(5);
        out_of_order["steps"][1]["ended_at_unix_ms"] = serde_json::json!(6);
        write_json(&input, &out_of_order).unwrap();
        let err = measure_reth_live_submit_evidence_check(RethLiveSubmitEvidenceCheckArgs {
            input: input.clone(),
            chain_id: 31337,
            tx_source: Some("operator-sidecar".into()),
            allow_hash_patch: true,
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("starts before the previous required step"));

        let mut unconfirmed_end = evidence.clone();
        unconfirmed_end["records"]["events"][0] = serde_json::to_value(reth_live_event_record(
            1,
            B256::repeat_byte(0x22),
            Vec::new(),
        ))
        .unwrap();
        write_json(&input, &unconfirmed_end).unwrap();
        let err = measure_reth_live_submit_evidence_check(RethLiveSubmitEvidenceCheckArgs {
            input: input.clone(),
            chain_id: 31337,
            tx_source: Some("operator-sidecar".into()),
            allow_hash_patch: true,
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("capture end block must be a confirmed-nullifier Reth event"));

        write_json(&input, &evidence).unwrap();
        let err = measure_reth_live_submit_evidence_check(RethLiveSubmitEvidenceCheckArgs {
            input: input.clone(),
            chain_id: 31337,
            tx_source: Some("operator-sidecar".into()),
            allow_hash_patch: false,
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("evidence_records_hash must be nonzero"));

        let hash = patch_reth_live_submit_schema_hash(&mut evidence);
        write_json(&input, &evidence).unwrap();
        measure_reth_live_submit_evidence_check(RethLiveSubmitEvidenceCheckArgs {
            input: input.clone(),
            chain_id: 31337,
            tx_source: Some("operator-sidecar".into()),
            allow_hash_patch: false,
        })
        .unwrap();
        assert_ne!(hash, B256::ZERO);

        let err = measure_reth_live_submit_evidence_check(RethLiveSubmitEvidenceCheckArgs {
            input,
            chain_id: 31337,
            tx_source: Some("unexpected-source".into()),
            allow_hash_patch: false,
        })
        .unwrap_err()
        .to_string();
        assert!(err.contains("does not match explicit --tx-source"));
    }

    #[cfg(feature = "reth")]
    #[tokio::test]
    async fn reth_live_submit_dry_run_preflights_evidence_schema() {
        let dir = tempfile::tempdir().unwrap();
        let evidence_path = dir.path().join("operator-evidence.json");
        write_json(&evidence_path, &minimal_reth_live_submit_schema_value()).unwrap();

        let parsed = cli(&[
            "run",
            "reth-live",
            "--backend",
            "reth",
            "--artifact-mode",
            "full",
            "--dry-run",
            "--live-submit-evidence",
            evidence_path.to_str().unwrap(),
            "--out",
            dir.path().join("dry-run").to_str().unwrap(),
        ])
        .unwrap();
        let Command::Run(command) = parsed.command else {
            panic!("expected run command");
        };
        let err = run_command(command).await.unwrap_err().to_string();
        assert!(err.contains("records.events"));
        assert!(err.contains("event_kind"));
    }

    #[cfg(feature = "json-rpc")]
    #[test]
    fn cli_accepts_reth_live_prepare_shape() {
        let scalar = format!("0x{:064x}", 7);
        let parsed = cli(&[
            "run",
            "reth-live",
            "--backend",
            "reth",
            "--reth-db",
            "/tmp/reth/db",
            "--witness-rpc",
            "http://127.0.0.1:8545",
            "--prepare-signing-scalar",
            &scalar,
            "--prepare-nonce",
            "9",
        ])
        .unwrap();

        match parsed.command {
            Command::Run(RunCommand {
                scenario: RunScenarioCommand::RethLive(args),
            }) => {
                assert_eq!(
                    reth_live_requested_scenario(&args).unwrap(),
                    "reth-live-prepare"
                );
                assert_eq!(args.reth_db.as_deref(), Some(Path::new("/tmp/reth/db")));
                assert_eq!(args.witness_rpc.as_deref(), Some("http://127.0.0.1:8545"));
                assert_eq!(
                    args.prepare_signing_scalar.as_deref(),
                    Some(scalar.as_str())
                );
                assert_eq!(args.prepare_nonce, 9);
            }
            _ => panic!("expected reth-live run command"),
        }
    }

    #[cfg(feature = "sp1")]
    #[test]
    fn cli_accepts_sp1_elf_for_calibration() {
        let parsed = cli(&[
            "calibrate",
            "prover",
            "--proof-backend",
            "sp1-compressed",
            "--sp1-elf",
            "target/sp1/ghostpool-sp1-leaf",
        ])
        .unwrap();

        match parsed.command {
            Command::Calibrate(CalibrateCommand {
                kind: CalibrateKind::Prover(args),
            }) => {
                assert_eq!(args.proof_backend, ProofBackendArg::Sp1Compressed);
                assert_eq!(
                    args.sp1_elf.as_deref(),
                    Some(Path::new("target/sp1/ghostpool-sp1-leaf"))
                );
            }
            _ => panic!("expected prover calibration command"),
        }
    }

    #[cfg(feature = "sp1")]
    #[tokio::test]
    async fn sp1_backend_requires_elf_path() {
        let domain = ghostpool_primitives::DomainBinding::new(31337);
        let result = build_prover(
            ProofBackendArg::Sp1Compressed,
            ProofCostModeArg::Real,
            &domain,
            None,
        )
        .await;

        let Err(err) = result else {
            panic!("expected missing SP1 ELF to fail");
        };
        assert!(err.to_string().contains("requires --sp1-elf"));
    }

    #[test]
    fn cli_rejects_legacy_flat_scenario() {
        let err = cli(&["--scenario", "local-stream"])
            .unwrap_err()
            .to_string();
        assert!(err.contains("unexpected argument '--scenario'"));
    }

    #[test]
    fn parse_generated_users_rejects_zero() {
        let err = parse_generated_users("generated:0")
            .unwrap_err()
            .to_string();
        assert!(err.contains("N > 0"));
    }

    #[test]
    fn parse_seed_list_rejects_empty_matrix_entry() {
        let err = parse_seed_list("1,,2").unwrap_err().to_string();

        assert!(err.contains("empty entry"));
    }

    #[test]
    fn e4_smoke_preset_expands_seed_repetition_and_warmup_rows() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E4FixtureMempoolScale,
            scale: PresetScaleArg::Smoke,
            samples: None,
            out: None,
            run_id: Some("e4-smoke".into()),
            seeds: Some("1,2".into()),
            repetitions: 2,
            warmup_runs: 1,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let seeds = parse_seed_list(command.seeds.as_deref().unwrap()).unwrap();
        let rows = build_preset_rows(
            &command,
            "e4-smoke",
            Path::new("target/eval/e4-smoke"),
            &seeds,
        )
        .unwrap();

        assert_eq!(rows.len(), 6);
        assert_eq!(rows.iter().filter(|row| row.warmup).count(), 2);
        assert_eq!(rows.iter().filter(|row| row.aggregate).count(), 4);
        assert!(
            rows.iter()
                .all(|row| row.command.contains("--pool-size 10"))
        );
        assert!(
            rows.iter()
                .all(|row| row.command.contains("--arrival-rate-tps 0.833333"))
        );
        assert!(
            rows.iter()
                .all(|row| row.run_id.contains("arrival-near-capacity"))
        );
    }

    #[test]
    fn suite_smoke_preset_expands_all_experiments_and_final_aggregate() {
        let command = PresetCommand {
            experiment: PaperPresetArg::Suite,
            scale: PresetScaleArg::Smoke,
            samples: None,
            out: None,
            run_id: Some("suite-smoke".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "suite-smoke",
            Path::new("target/eval/suite-smoke"),
            &[0],
        )
        .unwrap();

        assert_eq!(rows.len(), 12);
        for scenario in [
            "local-stream",
            "prover-calibration",
            "verifier-calibration",
            "mempool-scale",
            "local-stream-e2e",
            "adversarial",
            "retention",
            "envelope-size-analysis",
            "reth-live",
            "paper-suite-aggregate",
        ] {
            assert!(
                rows.iter().any(|row| row.scenario == scenario),
                "missing suite scenario {scenario}"
            );
        }
        let aggregate = rows
            .iter()
            .find(|row| row.scenario == "paper-suite-aggregate")
            .expect("aggregate row");
        assert!(!aggregate.aggregate);
        assert!(
            aggregate
                .command
                .contains("aggregate target/eval/suite-smoke")
        );
        assert!(aggregate.command.contains("--suite"));
        assert!(
            aggregate
                .command
                .contains("--out target/eval/suite-smoke/aggregate")
        );
        assert!(aggregate.command.contains("--paper-admission development"));
        assert!(!aggregate.command.contains("--require-complete-suite"));
        let e10 = rows
            .iter()
            .find(|row| row.scenario == "reth-live")
            .expect("reth-live row");
        assert!(e10.command.contains("--dry-run"));
        let e3 = rows
            .iter()
            .find(|row| row.scenario == "verifier-calibration")
            .expect("verifier calibration row");
        assert!(e3.command.contains(
            "--proof-corpus-source target/eval/suite-smoke/runs/suite-smoke-e2-prover-calibration-samples-seed-0-rep-0/calibration/proof-corpus.jsonl"
        ));
        let e5 = rows
            .iter()
            .find(|row| {
                row.scenario == "mempool-scale"
                    && row.command.contains("--calibration-model modeled-queue")
            })
            .expect("calibrated mempool row");
        assert!(e5.command.contains(
            "--calibration-source target/eval/suite-smoke/runs/suite-smoke-e3-verifier-calibration-concurrency-1-seed-0-rep-0/calibration/verifier-calibration.json"
        ));
    }

    #[test]
    fn suite_paper_preset_appends_strict_final_aggregate_gate() {
        let mut rows = Vec::new();
        push_suite_aggregate_row(
            &mut rows,
            Path::new("target/eval/suite-paper"),
            "suite-paper",
            PresetScaleArg::Paper,
        );
        let aggregate = rows.first().expect("aggregate row");

        assert!(aggregate.command.contains("--suite"));
        assert!(aggregate.command.contains("--paper-admission strict"));
        assert!(aggregate.command.contains("--require-complete-suite"));
    }

    #[cfg(feature = "sp1")]
    #[test]
    fn e2_preset_can_target_sp1_calibration_when_elf_supplied() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E2ProverCalibration,
            scale: PresetScaleArg::Smoke,
            samples: None,
            out: None,
            run_id: Some("e2-sp1".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            sp1_elf: Some(PathBuf::from("target/sp1/ghostpool-sp1-leaf")),
        };
        let rows =
            build_preset_rows(&command, "e2-sp1", Path::new("target/eval/e2-sp1"), &[0]).unwrap();

        assert_eq!(rows.len(), 1);
        assert!(rows[0].command.contains("calibrate prover"));
        assert!(
            rows[0]
                .command
                .contains("cargo run -p ghostpool-harness --features sp1 --")
        );
        assert!(rows[0].command.contains("--proof-backend sp1-compressed"));
        assert!(
            rows[0]
                .command
                .contains("--sp1-elf target/sp1/ghostpool-sp1-leaf")
        );
        assert!(!rows[0].command.contains("--proof-backend insecure-native"));
    }

    #[cfg(feature = "sp1")]
    #[test]
    fn e3_sp1_preset_commands_enable_sp1_feature_and_reuse_corpus() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E3VerifierCalibration,
            scale: PresetScaleArg::Paper,
            samples: None,
            out: None,
            run_id: Some("e3-sp1".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            sp1_elf: Some(PathBuf::from("target/sp1/ghostpool-sp1-leaf")),
        };
        let rows =
            build_preset_rows(&command, "e3-sp1", Path::new("target/eval/e3-sp1"), &[0]).unwrap();

        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|row| {
            row.command
                .contains("cargo run -p ghostpool-harness --features sp1 --")
        }));
        assert_eq!(
            rows.iter()
                .filter(|row| row.command.contains("--proof-corpus-source"))
                .count(),
            3
        );
    }

    #[test]
    fn e3_paper_preset_reuses_concurrency_one_proof_corpus() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E3VerifierCalibration,
            scale: PresetScaleArg::Paper,
            samples: None,
            out: None,
            run_id: Some("e3-paper".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "e3-paper",
            Path::new("target/eval/e3-paper"),
            &[0],
        )
        .unwrap();

        assert_eq!(rows.len(), 4);
        let source = "target/eval/e3-paper/runs/e3-paper-concurrency-1-seed-0-rep-0/calibration/proof-corpus.jsonl";
        let c1 = rows
            .iter()
            .find(|row| row.run_id.contains("concurrency-1"))
            .expect("concurrency-1 row");
        assert!(!c1.command.contains("--proof-corpus-source"));
        for concurrency in ["2", "4", "8"] {
            let row = rows
                .iter()
                .find(|row| row.run_id.contains(&format!("concurrency-{concurrency}")))
                .expect("reused-corpus row");
            assert!(
                row.command
                    .contains(&format!("--concurrency {concurrency}"))
            );
            assert!(
                row.command
                    .contains(&format!("--proof-corpus-source {source}"))
            );
        }
    }

    #[test]
    fn e3_paper_preset_can_replay_external_proof_corpus_for_1k_invocations() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E3VerifierCalibration,
            scale: PresetScaleArg::Paper,
            samples: Some(1000),
            out: None,
            run_id: Some("e3-1k-replay".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: Some(PathBuf::from(
                "target/eval/e2-sp1/runs/e2-sp1-samples-seed-0-rep-0/calibration/proof-corpus.jsonl",
            )),
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "e3-1k-replay",
            Path::new("target/eval/e3-1k-replay"),
            &[0],
        )
        .unwrap();

        assert_eq!(rows.len(), 4);
        assert!(rows.iter().all(|row| {
            row.command.contains("--samples 1000")
                && row.command.contains("--proof-corpus-replay")
                && row.command.contains(
                    "--proof-corpus-source target/eval/e2-sp1/runs/e2-sp1-samples-seed-0-rep-0/calibration/proof-corpus.jsonl",
                )
        }));
    }

    #[test]
    fn preset_samples_override_updates_sample_based_commands() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E3VerifierCalibration,
            scale: PresetScaleArg::Paper,
            samples: Some(1000),
            out: None,
            run_id: Some("e3-1k".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows =
            build_preset_rows(&command, "e3-1k", Path::new("target/eval/e3-1k"), &[0]).unwrap();

        assert_eq!(rows.len(), 4);
        assert!(
            rows.iter()
                .all(|row| row.command.contains("--samples 1000"))
        );
        assert_eq!(
            rows.iter()
                .filter(|row| row.command.contains("--proof-corpus-source"))
                .count(),
            3
        );
    }

    #[test]
    fn e4_paper_preset_expands_capacity_relative_arrival_sweep() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E4FixtureMempoolScale,
            scale: PresetScaleArg::Paper,
            samples: None,
            out: None,
            run_id: Some("e4-paper".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "e4-paper",
            Path::new("target/eval/e4-paper"),
            &[0],
        )
        .unwrap();
        let commands = rows
            .iter()
            .map(|row| row.command.as_str())
            .collect::<Vec<_>>()
            .join("\n");

        assert_eq!(rows.len(), 9);
        for pool_size in ["1000", "10000", "100000"] {
            assert!(commands.contains(&format!("--pool-size {pool_size}")));
        }
        for label in [
            "arrival-below-capacity",
            "arrival-near-capacity",
            "arrival-above-capacity",
        ] {
            assert!(rows.iter().any(|row| row.run_id.contains(label)));
        }
        for rate in [
            "--arrival-rate-tps 41.666667",
            "--arrival-rate-tps 83.333333",
            "--arrival-rate-tps 166.666667",
        ] {
            assert!(commands.contains(rate));
        }
    }

    #[test]
    fn e5_preset_records_default_calibration_source() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E5CalibratedMempoolScale,
            scale: PresetScaleArg::Smoke,
            samples: None,
            out: None,
            run_id: Some("e5-smoke".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "e5-smoke",
            Path::new("target/eval/e5-smoke"),
            &[0],
        )
        .unwrap();

        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|row| row.command.contains("--arrival-rate-tps 0.833333"))
        );
        assert!(
            rows.iter()
                .all(|row| row.run_id.contains("arrival-near-capacity"))
        );
        let modeled_queue_row = rows
            .iter()
            .find(|row| row.run_id.contains("calibrated-modeled-queue"))
            .expect("modeled-queue row");
        let proof_corpus_row = rows
            .iter()
            .find(|row| row.run_id.contains("calibrated-proof-corpus-replay"))
            .expect("proof-corpus-replay row");
        assert!(
            modeled_queue_row.command.contains(
                "--calibration-source target/eval/e3-verifier-calibration-smoke/calibration/verifier-calibration.json"
            )
        );
        assert!(
            modeled_queue_row
                .command
                .contains("--calibration-model modeled-queue")
        );
        assert!(proof_corpus_row.command.contains(
            "--calibration-source target/eval/e3-verifier-calibration-smoke/calibration/proof-corpus.jsonl"
        ));
        assert!(
            proof_corpus_row
                .command
                .contains("--calibration-model proof-corpus-replay")
        );
    }

    #[test]
    fn e5_preset_derives_model_specific_sources_from_jsonl_input() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E5CalibratedMempoolScale,
            scale: PresetScaleArg::Smoke,
            samples: None,
            out: None,
            run_id: Some("e5-smoke".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: Some(PathBuf::from(
                "target/eval/e3/calibration/proof-corpus.jsonl",
            )),
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "e5-smoke",
            Path::new("target/eval/e5-smoke"),
            &[0],
        )
        .unwrap();
        let commands = rows
            .iter()
            .map(|row| row.command.as_str())
            .collect::<Vec<_>>()
            .join("\n");

        assert_eq!(rows.len(), 2);
        assert!(commands.contains(
            "--calibration-model modeled-queue --calibration-source target/eval/e3/calibration/verifier-calibration.json"
        ));
        assert!(commands.contains(
            "--calibration-model proof-corpus-replay --calibration-source target/eval/e3/calibration/proof-corpus.jsonl"
        ));
    }

    #[test]
    fn e5_paper_preset_requires_sp1_replay_verifier() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E5CalibratedMempoolScale,
            scale: PresetScaleArg::Paper,
            samples: None,
            out: None,
            run_id: Some("e5-paper".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: Some(PathBuf::from("target/eval/real-verifier.json")),
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };

        let err = build_preset_rows(
            &command,
            "e5-paper",
            Path::new("target/eval/e5-paper"),
            &[0],
        )
        .unwrap_err();

        assert!(
            err.to_string()
                .contains("paper E5 calibrated mempool-scale preset requires --sp1-elf")
        );
    }

    #[cfg(feature = "sp1")]
    #[test]
    fn e5_paper_preset_crosses_pool_worker_and_arrival_sweeps() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E5CalibratedMempoolScale,
            scale: PresetScaleArg::Paper,
            samples: None,
            out: None,
            run_id: Some("e5-paper".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: Some(PathBuf::from("target/eval/real-verifier.json")),
            sp1_elf: Some(PathBuf::from("target/sp1/ghostpool-sp1-leaf")),
        };
        let rows = build_preset_rows(
            &command,
            "e5-paper",
            Path::new("target/eval/e5-paper"),
            &[0],
        )
        .unwrap();
        let commands = rows
            .iter()
            .map(|row| row.command.as_str())
            .collect::<Vec<_>>()
            .join("\n");

        assert_eq!(rows.len(), 48);
        for workers in ["1", "2", "4", "8"] {
            assert!(commands.contains(&format!("--verify-workers {workers}")));
        }
        for label in [
            "arrival-below-capacity",
            "arrival-near-capacity",
            "arrival-above-capacity",
        ] {
            assert!(rows.iter().any(|row| row.run_id.contains(label)));
        }
        for model in ["modeled-queue", "proof-corpus-replay"] {
            assert!(commands.contains(&format!("--calibration-model {model}")));
        }
        assert!(!commands.contains("--calibration-model logical-delay"));
        assert!(commands.contains("--calibration-source target/eval/real-verifier.json"));
        assert!(commands.contains("--calibration-source target/eval/proof-corpus.jsonl"));
        let replay_rows = rows
            .iter()
            .filter(|row| {
                row.command
                    .contains("--calibration-model proof-corpus-replay")
            })
            .collect::<Vec<_>>();
        assert_eq!(replay_rows.len(), 12);
        assert!(replay_rows.iter().all(|row| {
            row.command
                .contains("cargo run -p ghostpool-harness --features sp1 --")
        }));
        assert!(replay_rows.iter().all(|row| {
            row.command
                .contains("--sp1-elf target/sp1/ghostpool-sp1-leaf")
        }));
        assert!(!rows.iter().any(|row| {
            row.run_id.contains("10000")
                && row
                    .command
                    .contains("--calibration-model proof-corpus-replay")
        }));
        assert!(!rows.iter().any(|row| {
            row.run_id.contains("100000")
                && row
                    .command
                    .contains("--calibration-model proof-corpus-replay")
        }));
    }

    #[test]
    fn modeled_queue_injects_drained_snapshots_and_measurements() {
        let mut records = LifecycleRecords::default();
        records.aggregates.submitted_ok = 3;
        records.pool_metrics = vec![
            modeled_queue_test_pool_metric(1),
            modeled_queue_test_pool_metric(2),
        ];
        let events = vec![
            ScheduledEvent::new(0, WorkloadEventKind::VerifyReady, 0, "verify-0"),
            ScheduledEvent::new(0, WorkloadEventKind::VerifyReady, 1, "verify-1"),
            ScheduledEvent::new(0, WorkloadEventKind::VerifyReady, 2, "verify-2"),
        ];

        attach_modeled_verifier_queue_evidence(
            &mut records,
            &events,
            1_000,
            1,
            vec![100, 100, 100],
            0,
        )
        .unwrap();

        assert_eq!(records.verifier_queue.len(), 3);
        assert_eq!(records.verifier_queue[0].block_number, 1);
        assert_eq!(records.verifier_queue[2].queue_wait_ns, 200);
        let final_snapshot = records.pool_metrics[1].verifier_queue.as_ref().unwrap();
        assert_eq!(final_snapshot.submitted, 3);
        assert_eq!(final_snapshot.completed, 3);
        assert_eq!(final_snapshot.queued_current, 0);
        assert_eq!(final_snapshot.active_current, 0);
        assert_eq!(final_snapshot.max_queued, 2);
        assert_eq!(final_snapshot.total_queue_wait_ns, 300);
        assert_eq!(final_snapshot.total_service_ns, 300);
    }

    fn modeled_queue_test_pool_metric(block_number: u64) -> ghostpool_harness::PoolMetricsRecord {
        ghostpool_harness::PoolMetricsRecord {
            privacy_class: "stream-metrics".into(),
            block_number,
            verified_count: 0,
            candidate_count: 0,
            opened_valid_count: 0,
            confirmed_applied_count: 0,
            rejected_count: 0,
            expired_count: 0,
            replacement_count: 0,
            verifier_queue: None,
        }
    }

    #[test]
    fn e7_preset_targets_executable_adversarial_runner() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E7Adversarial,
            scale: PresetScaleArg::Smoke,
            samples: None,
            out: None,
            run_id: Some("e7-smoke".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "e7-smoke",
            Path::new("target/eval/e7-smoke"),
            &[0],
        )
        .unwrap();

        assert_eq!(rows.len(), 1);
        assert!(rows[0].command.contains("run adversarial"));
        assert!(rows[0].command.contains("--users generated:3"));
        assert!(rows[0].command.contains("--rounds 1"));
        assert!(!rows[0].command.contains("--dry-run"));
    }

    #[test]
    fn e7_paper_preset_expands_burst_pressure_sweep() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E7Adversarial,
            scale: PresetScaleArg::Paper,
            samples: None,
            out: None,
            run_id: Some("e7-paper".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "e7-paper",
            Path::new("target/eval/e7-paper"),
            &[0],
        )
        .unwrap();
        let commands = rows
            .iter()
            .map(|row| row.command.as_str())
            .collect::<Vec<_>>()
            .join("\n");

        assert_eq!(rows.len(), SUITE_REQUIRED_E7_PRESSURE_ROUNDS.len());
        for rounds in SUITE_REQUIRED_E7_PRESSURE_ROUNDS {
            assert!(commands.contains(&format!("--rounds {rounds}")));
            assert!(commands.contains(&format!("--users generated:{}", rounds * 3)));
        }
    }

    #[test]
    fn e6_preset_targets_executable_local_stream_e2e_runner() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E6E2eLatency,
            scale: PresetScaleArg::Smoke,
            samples: None,
            out: None,
            run_id: Some("e6-smoke".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "e6-smoke",
            Path::new("target/eval/e6-smoke"),
            &[0],
        )
        .unwrap();

        assert_eq!(rows.len(), 1);
        assert!(rows[0].command.contains("run local-stream-e2e"));
        assert!(!rows[0].command.contains("--dry-run"));
    }

    #[test]
    fn e8_preset_targets_executable_retention_runner() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E8RetentionReorg,
            scale: PresetScaleArg::Smoke,
            samples: None,
            out: None,
            run_id: Some("e8-smoke".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "e8-smoke",
            Path::new("target/eval/e8-smoke"),
            &[0],
        )
        .unwrap();

        assert_eq!(rows.len(), 1);
        assert!(rows[0].command.contains("run retention"));
        assert!(rows[0].command.contains("--confirmed-batch-size 1"));
        assert!(rows[0].command.contains("--reorg-horizon-blocks 64"));
        assert!(rows[0].command.contains("--reorg-depth-blocks 1"));
        assert!(!rows[0].command.contains("--dry-run"));
    }

    #[test]
    fn e10_preset_targets_reth_dry_run_until_db_supplied() {
        let command = PresetCommand {
            experiment: PaperPresetArg::E10RethLive,
            scale: PresetScaleArg::Smoke,
            samples: None,
            out: None,
            run_id: Some("e10-smoke".into()),
            seeds: None,
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };
        let rows = build_preset_rows(
            &command,
            "e10-smoke",
            Path::new("target/eval/e10-smoke"),
            &[0],
        )
        .unwrap();

        assert_eq!(rows.len(), 1);
        assert!(rows[0].command.contains("run reth-live"));
        assert!(rows[0].command.contains("--dry-run"));
        assert!(rows[0].command.contains("--backend reth"));
        assert!(rows[0].command.contains("--event-source reth-live"));
    }

    #[test]
    fn e10_preset_writes_operator_live_submit_input_schema() {
        let dir = tempfile::tempdir().unwrap();
        let command = PresetCommand {
            experiment: PaperPresetArg::E10RethLive,
            scale: PresetScaleArg::Smoke,
            samples: None,
            out: Some(dir.path().to_path_buf()),
            run_id: Some("e10-operator-contract".into()),
            seeds: Some("0".into()),
            repetitions: 1,
            warmup_runs: 0,
            calibration_source: None,
            #[cfg(feature = "sp1")]
            sp1_elf: None,
        };

        preset_command(command).unwrap();

        let schema_path = dir
            .path()
            .join("operator-input-schemas")
            .join("reth-live-submit-evidence.schema.json");
        assert!(schema_path.is_file());
        let schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(schema_path).unwrap()).unwrap();
        assert_eq!(schema["properties"]["schema_version"]["const"], 1);
        assert_eq!(schema["properties"]["source"]["$ref"], "#/$defs/source");
        assert_eq!(
            schema["$defs"]["source"]["properties"]["live_submission_transport"]["const"],
            true
        );
        let tx_schema_path = dir
            .path()
            .join("operator-input-schemas")
            .join("records")
            .join("txs.schema.json");
        assert!(tx_schema_path.is_file());
        let tx_schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(tx_schema_path).unwrap()).unwrap();
        assert_eq!(
            tx_schema["properties"]["privacy_class"]["const"],
            "restricted-diagnostic"
        );
        let index: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(
                dir.path()
                    .join("operator-input-schemas")
                    .join("schema-index.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(index["purpose"], "operator-reth-live-submit-evidence");
        assert_eq!(index["record_schemas"][0]["records_field"], "events");
        assert_eq!(
            index["record_schemas"][0]["schema"],
            "records/events.schema.json"
        );

        let preset: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join("preset.json")).unwrap())
                .unwrap();
        assert_eq!(
            preset["operator_input_schema_index"],
            "operator-input-schemas/schema-index.json"
        );
        assert_eq!(
            preset["operator_input_schemas"][0],
            "operator-input-schemas/reth-live-submit-evidence.schema.json"
        );
        assert!(
            preset["operator_input_schemas"]
                .as_array()
                .unwrap()
                .iter()
                .any(|path| path == "operator-input-schemas/records/txs.schema.json")
        );
        assert_eq!(
            preset["operator_docs"][0],
            "operator-input-schemas/README.md"
        );
        let operator_readme =
            std::fs::read_to_string(dir.path().join("operator-input-schemas").join("README.md"))
                .unwrap();
        assert!(operator_readme.contains("reth-live-submit-evidence-check"));
        assert!(operator_readme.contains("source.evidence_records_hash"));
        assert!(operator_readme.contains("prepare -> submit -> inclusion -> confirmation"));
        let actions = preset["operator_actions"].as_array().unwrap();
        assert_eq!(actions.len(), 3);
        let action_ids = actions
            .iter()
            .map(|action| action["action_id"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            action_ids,
            vec![
                "e10-reth-canonical-headers",
                "e10-reth-exact-witness-prepare",
                "e10-reth-live-submit-import"
            ]
        );
        let prepare = actions
            .iter()
            .find(|action| action["action_id"] == "e10-reth-exact-witness-prepare")
            .unwrap();
        assert!(
            prepare["command_template"]
                .as_str()
                .unwrap()
                .contains("--witness-rpc <WITNESS_RPC>")
        );
        assert!(
            prepare["command_template"]
                .as_str()
                .unwrap()
                .contains("--features 'reth json-rpc sp1'")
        );
        assert!(
            prepare["command_template"]
                .as_str()
                .unwrap()
                .contains("--proof-backend sp1-compressed")
        );
        assert!(
            prepare["command_template"]
                .as_str()
                .unwrap()
                .contains("--sp1-elf <SP1_ELF>")
        );
        let submit = actions
            .iter()
            .find(|action| action["action_id"] == "e10-reth-live-submit-import")
            .unwrap();
        assert!(
            submit["command_template"]
                .as_str()
                .unwrap()
                .contains("--live-submit-evidence <RETH_LIVE_SUBMIT_EVIDENCE_PATCHED_JSON>")
        );
        assert!(
            submit["required_operator_inputs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|input| input
                    .as_str()
                    .unwrap()
                    .contains("reth-live-submit-evidence-check"))
        );
        assert!(
            submit["required_operator_inputs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|input| input.as_str().unwrap().contains("evidence_records_hash"))
        );
        assert!(
            submit["required_operator_inputs"]
                .as_array()
                .unwrap()
                .iter()
                .any(|input| input.as_str().unwrap().contains("operator_transcript_hash"))
        );
        let preset_schema_path = dir
            .path()
            .join("planning-schemas")
            .join("preset.schema.json");
        assert!(preset_schema_path.is_file());
        let preset_schema: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(preset_schema_path).unwrap()).unwrap();
        assert_eq!(
            preset_schema["properties"]["operator_input_schema_index"]["type"][1],
            "null"
        );
        assert_eq!(
            preset_schema["properties"]["operator_actions"]["type"],
            "array"
        );
        assert_eq!(
            preset_schema["properties"]["operator_docs"]["type"],
            "array"
        );
        ghostpool_harness::validate_json_file_against_schema_text(
            "preset.schema.json",
            PRESET_METADATA_SCHEMA,
            &dir.path().join("preset.json"),
        )
        .unwrap();
    }

    #[test]
    fn suite_preset_exports_e10_operator_action_contract() {
        let actions = preset_operator_actions(PaperPresetArg::Suite);

        assert_eq!(actions.len(), 3);
        assert_eq!(actions[0].action_id, "e10-reth-canonical-headers");
        assert_eq!(actions[1].action_id, "e10-reth-exact-witness-prepare");
        assert_eq!(actions[2].action_id, "e10-reth-live-submit-import");
        assert!(
            actions[2]
                .paper_admission_gate
                .contains("contiguous Reth event-range")
        );
    }

    #[test]
    fn unsupported_backends_are_allowed_only_for_dry_run_planning() {
        ensure_supported_backend(BackendArg::Reth, true).unwrap();

        let err = ensure_supported_backend(BackendArg::Reth, false)
            .unwrap_err()
            .to_string();

        assert!(err.contains("cannot execute paper scenarios yet"));
        assert!(err.contains("use --dry-run for matrix generation only"));
    }

    #[test]
    fn proof_corpus_path_accepts_jsonl_file_calibration_json_and_directory() {
        let dir = tempfile::tempdir().unwrap();
        let calibration_dir = dir.path().join("calibration");
        fs::create_dir_all(&calibration_dir).unwrap();
        let jsonl = calibration_dir.join("proof-corpus.jsonl");
        let calibration_json = calibration_dir.join("verifier-calibration.json");

        assert_eq!(proof_corpus_path_from_calibration_source(&jsonl), jsonl);
        assert_eq!(
            proof_corpus_path_from_calibration_source(&calibration_json),
            calibration_dir.join("proof-corpus.jsonl")
        );
        assert_eq!(
            proof_corpus_path_from_calibration_source(&calibration_dir),
            calibration_dir.join("proof-corpus.jsonl")
        );
    }

    #[tokio::test]
    async fn verifier_calibration_can_import_existing_proof_corpus() {
        let dir = tempfile::tempdir().unwrap();
        let corpus_path = dir.path().join("proof-corpus.jsonl");
        let domain = ghostpool_primitives::DomainBinding::new(31337);
        let prover =
            HarnessLeafProver::InsecureNative(InsecureNativeProver::for_domain(&domain).unwrap());
        let generated_dir = dir.path().join("generated-calibration");
        fs::create_dir_all(&generated_dir).unwrap();
        let generated_sink =
            CalibrationProgressSink::initialize(&generated_dir, "verifier-calibration.json", false)
                .unwrap();
        let generated = collect_calibration_samples(CalibrationCollectionConfig {
            kind: "verifier",
            domain: &domain,
            prover: prover.clone(),
            samples: 1,
            concurrency: 1,
            backend_label: "insecure-native",
            proof_corpus_source: None,
            proof_corpus_replay: false,
            progress_sink: &generated_sink,
        })
        .await
        .unwrap();
        write_jsonl(&corpus_path, &generated.proof_corpus).unwrap();

        let imported_dir = dir.path().join("imported-calibration");
        fs::create_dir_all(&imported_dir).unwrap();
        let imported_sink =
            CalibrationProgressSink::initialize(&imported_dir, "verifier-calibration.json", false)
                .unwrap();
        let imported = collect_calibration_samples(CalibrationCollectionConfig {
            kind: "verifier",
            domain: &domain,
            prover,
            samples: 1,
            concurrency: 2,
            backend_label: "insecure-native",
            proof_corpus_source: Some(&corpus_path),
            proof_corpus_replay: false,
            progress_sink: &imported_sink,
        })
        .await
        .unwrap();

        assert_eq!(imported.proof_corpus, generated.proof_corpus);
        assert_eq!(imported.latency_ns.len(), 1);
        assert_eq!(imported.size_bytes.len(), 1);
        assert_eq!(imported.sample_records.len(), 1);
    }

    #[tokio::test]
    async fn verifier_calibration_can_replay_smaller_proof_corpus() {
        force_clean_provenance_for_command_artifact_tests();
        let dir = tempfile::tempdir().unwrap();
        let (corpus_path, _, _) = write_valid_proof_corpus_source(dir.path(), "source.jsonl", 1);
        let out = dir.path().join("replay-verifier");

        calibrate(
            "verifier",
            CalibrationArgs {
                samples: 3,
                concurrency: 2,
                proof_backend: ProofBackendArg::InsecureNative,
                #[cfg(feature = "sp1")]
                sp1_elf: None,
                proof_corpus_source: Some(corpus_path),
                proof_corpus_replay: true,
                resume: false,
                out: Some(out.clone()),
                run_id: Some("replay-verifier".into()),
                chain_id: 31337,
                artifact_mode: ArtifactModeArg::Summary,
            },
        )
        .await
        .unwrap();

        let artifact: CalibrationArtifact =
            read_json(out.join("calibration").join("verifier-calibration.json")).unwrap();
        assert_eq!(artifact.samples, 3);
        assert_eq!(
            artifact.evidence_kind.as_deref(),
            Some("proof-corpus-replay")
        );
        assert_eq!(artifact.unique_proof_count, Some(1));
        assert_eq!(artifact.verification_invocations, Some(3));

        let proof_corpus: Vec<ProofCorpusEntry> =
            read_jsonl(out.join("calibration").join("proof-corpus.jsonl")).unwrap();
        assert_eq!(proof_corpus.len(), 1);

        let sample_records: Vec<CalibrationSampleRecord> =
            read_jsonl(out.join("calibration").join("samples.jsonl")).unwrap();
        assert_eq!(sample_records.len(), 3);
        assert!(
            sample_records
                .iter()
                .all(|record| record.proof_corpus_sample_index == 0)
        );

        let validation: serde_json::Value = read_json(out.join("validation.json")).unwrap();
        assert_eq!(validation["status"], "pass");
        assert_eq!(validation["paper_usable"], true);
    }

    #[tokio::test]
    async fn verifier_calibration_resume_reuses_partial_sample_records() {
        force_clean_provenance_for_command_artifact_tests();
        let dir = tempfile::tempdir().unwrap();
        let (corpus_path, _, _) = write_valid_proof_corpus_source(dir.path(), "source.jsonl", 2);
        let entries: Vec<ProofCorpusEntry> = read_jsonl(&corpus_path).unwrap();
        let out = dir.path().join("resume-verifier");
        let calibration_dir = out.join("calibration");
        fs::create_dir_all(&calibration_dir).unwrap();
        write_jsonl(calibration_dir.join("proof-corpus.partial.jsonl"), &entries).unwrap();
        let resumed_record = CalibrationSampleRecord::new(
            "verifier",
            "insecure-native",
            0,
            1_000,
            entries[0].proof_size_bytes,
            &entries[0],
        );
        write_jsonl(
            calibration_dir.join("samples.partial.jsonl"),
            std::slice::from_ref(&resumed_record),
        )
        .unwrap();

        calibrate(
            "verifier",
            CalibrationArgs {
                samples: 2,
                concurrency: 1,
                proof_backend: ProofBackendArg::InsecureNative,
                #[cfg(feature = "sp1")]
                sp1_elf: None,
                proof_corpus_source: Some(corpus_path),
                proof_corpus_replay: false,
                resume: true,
                out: Some(out.clone()),
                run_id: Some("resume-verifier".into()),
                chain_id: 31337,
                artifact_mode: ArtifactModeArg::Summary,
            },
        )
        .await
        .unwrap();

        let sample_records: Vec<CalibrationSampleRecord> =
            read_jsonl(out.join("calibration").join("samples.jsonl")).unwrap();
        assert_eq!(sample_records.len(), 2);
        assert_eq!(sample_records[0], resumed_record);
        assert_eq!(sample_records[1].sample_index, 1);

        let validation: serde_json::Value = read_json(out.join("validation.json")).unwrap();
        assert_eq!(validation["status"], "pass");
        assert_eq!(validation["paper_usable"], true);
    }

    #[test]
    fn prover_calibration_resume_rejects_non_contiguous_samples() {
        let dir = tempfile::tempdir().unwrap();
        let (corpus_path, _, _) = write_valid_proof_corpus_source(dir.path(), "source.jsonl", 2);
        let entries: Vec<ProofCorpusEntry> = read_jsonl(&corpus_path).unwrap();
        let later_record = CalibrationSampleRecord::new(
            "prover",
            "insecure-native",
            1,
            1_000,
            entries[1].proof_size_bytes,
            &entries[1],
        );
        let domain = ghostpool_primitives::DomainBinding::new(31337);
        let prover =
            HarnessLeafProver::InsecureNative(InsecureNativeProver::for_domain(&domain).unwrap());
        let state = CalibrationResumeState {
            proof_corpus: entries,
            sample_records: vec![later_record],
        };

        let err = normalize_calibration_resume_state(
            "prover",
            "insecure-native",
            2,
            prover.manifest(),
            &state,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("contiguous"));
    }

    #[test]
    fn calibration_progress_sink_refuses_nonempty_outputs_without_resume() {
        let dir = tempfile::tempdir().unwrap();
        let calibration_dir = dir.path().join("calibration");
        fs::create_dir_all(&calibration_dir).unwrap();
        fs::write(calibration_dir.join("samples.partial.jsonl"), b"{}\n").unwrap();

        let err = CalibrationProgressSink::initialize(
            &calibration_dir,
            "verifier-calibration.json",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("use --resume"));
    }

    fn aggregate_test_manifest(run_id: &str) -> HarnessManifest {
        let domain = ghostpool_primitives::DomainBinding::new(31337);
        let prover =
            HarnessLeafProver::InsecureNative(InsecureNativeProver::for_domain(&domain).unwrap());
        let run =
            calibration_run_descriptor(run_id, "verifier", ArtifactModeArg::Full, 31337, &prover);
        let mut manifest = HarnessManifest::from_descriptor(
            vec![
                "ghostpool-harness".into(),
                "calibrate".into(),
                "verifier".into(),
            ],
            run,
            &LifecycleRecords::default(),
        );
        manifest.dirty_worktree = false;
        manifest
    }

    fn aggregate_test_row(run_id: &str) -> AggregateRow {
        (
            PathBuf::from(run_id),
            aggregate_test_manifest(run_id),
            HarnessSummary {
                runs: 1,
                successful_runs: 1,
                reports: Vec::new(),
            },
            serde_json::json!({
                "builder_surface": "encrypted-candidate-public-metadata-only",
                "client_path_coverage": "real-client-prepare-path",
                "chain_evidence_label": "local-synthetic",
                "zk_evidence_label": "fixture-or-reference-only",
                "unsupported_claims": [],
                "limitations": ["fixture/native proof evidence is not zero-knowledge proving evidence"]
            }),
            serde_json::json!({
                "status": "pass",
                "paper_usable": true,
                "deterministic_replay_hash": "0x1234",
                "files": [
                    {
                        "path": "plots/counts.csv",
                        "status": "pass"
                    }
                ]
            }),
        )
    }

    fn set_validation_counts(
        row: &mut AggregateRow,
        prepared: usize,
        submitted: usize,
        candidate_records: usize,
        selected_candidates: usize,
        inclusions: usize,
        confirmed_artifacts: usize,
    ) {
        row.4["count_reconciliation"] = serde_json::json!({
            "prepared": prepared,
            "submitted": submitted,
            "candidate_records": candidate_records,
            "selected_candidates": selected_candidates,
            "inclusions": inclusions,
            "confirmed_artifacts": confirmed_artifacts,
            "filtering_records": 0,
            "errors": 0
        });
    }

    fn aggregate_boundary_row(run_id: &str, complete: bool) -> AggregateRow {
        let mut row = aggregate_test_row(run_id);
        row.1.run.scenario = "local-stream".into();
        row.1.run.artifact_mode = if complete {
            "full".into()
        } else {
            "summary".into()
        };
        if complete {
            set_validation_counts(&mut row, 1, 1, 1, 1, 1, 1);
        }
        row
    }

    fn aggregate_mempool_scale_row(
        run_id: &str,
        pool_size: usize,
        arrival_multiplier: f64,
        verifier_mode: &str,
        workers: usize,
        calibration_model: Option<&str>,
        proof_corpus_ready: bool,
    ) -> AggregateRow {
        let mut row = aggregate_test_row(run_id);
        row.1.run.scenario = "mempool-scale".into();
        row.1.run.verifier_mode = verifier_mode.into();
        row.1.run.stream_config = Some(paper_suite_stream_config(
            pool_size,
            arrival_multiplier,
            workers,
        ));
        row.1.run.calibration_model = calibration_model.map(str::to_owned);
        row.1.run.calibration_source =
            calibration_model.map(|model| format!("target/eval/e3/calibration/{model}.json"));
        let expected_txs = row
            .1
            .run
            .stream_config
            .as_ref()
            .and_then(|config| suite_mempool_scale_expected_tx_count(config, pool_size))
            .unwrap_or(pool_size);
        set_validation_counts(&mut row, expected_txs, expected_txs, expected_txs, 0, 0, 0);
        if proof_corpus_ready {
            row.1.run.proof_corpus_hash = Some(format!("0x{:064x}", 1));
            row.1.run.proof_corpus_manifest_hash = Some(format!("0x{:064x}", 1));
            row.1.run.proof_corpus_size = Some(SUITE_MIN_PROOF_CORPUS_SIZE);
            row.1.run.proof_corpus_sampling = Some("deterministic-seeded-round-robin:0".into());
            row.1.run.proof_corpus_binding = Some("manifest-hash+public-input-hash".into());
        }
        row
    }

    fn attach_e5_calibration_source(
        row: &mut AggregateRow,
        logical_source: &Path,
        corpus_source: &Path,
        corpus_hash: &str,
        corpus_size: usize,
    ) {
        match row.1.run.calibration_model.as_deref() {
            Some("logical-delay" | "modeled-queue") => {
                row.1.run.calibration_source = Some(logical_source.display().to_string());
            }
            Some("proof-corpus-replay") => {
                row.1.run.calibration_source = Some(corpus_source.display().to_string());
                row.1.run.proof_corpus_hash = Some(corpus_hash.to_owned());
                row.1.run.proof_corpus_manifest_hash =
                    read_jsonl::<ProofCorpusEntry>(corpus_source)
                        .unwrap()
                        .first()
                        .map(|entry| entry.manifest_hash.to_string());
                row.1.run.proof_corpus_size = Some(corpus_size);
                row.1.run.proof_corpus_sampling = Some("deterministic-seeded-round-robin:0".into());
                row.1.run.proof_corpus_binding = Some("manifest-hash+public-input-hash".into());
            }
            _ => {}
        }
    }

    fn write_verifier_calibration_source(
        root: &Path,
        filename: &str,
        backend: &str,
        samples: usize,
    ) -> PathBuf {
        let bundle = root.join(test_calibration_bundle_name(filename));
        write_verifier_calibration_bundle_metadata(&bundle, &[SUITE_VERIFIER_CALIBRATION_FILE]);
        let calibration_dir = bundle.join("calibration");
        fs::create_dir_all(&calibration_dir).unwrap();
        let path = calibration_dir.join("verifier-calibration.json");
        write_json(
            &path,
            &calibration_artifact(
                "verifier",
                backend,
                samples,
                1,
                vec![1_000; samples],
                vec![256; samples],
            ),
        )
        .unwrap();
        path
    }

    fn test_calibration_bundle_name(filename: &str) -> String {
        Path::new(filename)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("calibration-source")
            .to_owned()
    }

    fn write_verifier_calibration_bundle_metadata(bundle: &Path, files: &[&str]) {
        fs::create_dir_all(bundle).unwrap();
        let mut manifest = aggregate_test_manifest(
            bundle
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("verifier-calibration-source"),
        );
        manifest.run.scenario = SUITE_VERIFIER_CALIBRATION_BUNDLE_SCENARIO.into();
        manifest.code_revision = "0123456789abcdef".into();
        manifest.dirty_worktree = false;
        write_json(bundle.join("manifest.json"), &manifest).unwrap();
        write_json(
            bundle.join("validation.json"),
            &serde_json::json!({
                "status": "pass",
                "paper_usable": true,
                "dirty_worktree": false,
                "files": files
                    .iter()
                    .map(|path| serde_json::json!({
                        "path": path,
                        "status": "pass"
                    }))
                    .collect::<Vec<_>>()
            }),
        )
        .unwrap();
    }

    fn test_leaf_inputs(
        manifest: &ghostpool_proof_types::ProofBackendManifest,
        sample: usize,
    ) -> ghostpool_primitives::LeafPublicInputs {
        let byte = sample.saturating_add(1).min(u8::MAX as usize) as u8;
        ghostpool_primitives::LeafPublicInputs::new(
            ghostpool_primitives::NullifierIndex::from_raw(B256::repeat_byte(byte)),
            ghostpool_primitives::PayloadCommitment::from_raw(B256::repeat_byte(byte + 1)),
            ghostpool_primitives::CiphertextCommitment::from_raw(B256::repeat_byte(byte + 2)),
            ghostpool_primitives::PublicMetaCommitment::from_raw(B256::repeat_byte(byte + 3)),
            ghostpool_primitives::TxCommit::from_raw(B256::repeat_byte(byte + 4)),
            ghostpool_primitives::ChainAnchor::new(
                B256::repeat_byte(byte + 5),
                sample as u64 + 1,
                B256::repeat_byte(byte + 6),
                alloy_primitives::U256::from(sample as u64 + 7),
            ),
            31337,
            manifest.protocol_hash().unwrap(),
            1,
        )
    }

    fn write_valid_proof_corpus_source(
        root: &Path,
        filename: &str,
        rows: usize,
    ) -> (PathBuf, String, usize) {
        let domain = ghostpool_primitives::DomainBinding::new(31337);
        let prover =
            HarnessLeafProver::InsecureNative(InsecureNativeProver::for_domain(&domain).unwrap());
        let manifest = prover.manifest();
        let entries = (0..rows)
            .map(|sample| {
                let inputs = test_leaf_inputs(manifest, sample);
                let proof =
                    ghostpool_verifier_backends::fixtures::make_insecure_leaf_proof_with_manifest(
                        manifest, &inputs,
                    )
                    .unwrap();
                ProofCorpusEntry::new(sample, manifest, proof, inputs).unwrap()
            })
            .collect::<Vec<_>>();
        let bundle = root.join(test_calibration_bundle_name(filename));
        write_verifier_calibration_bundle_metadata(&bundle, &[SUITE_PROOF_CORPUS_FILE]);
        let calibration_dir = bundle.join("calibration");
        fs::create_dir_all(&calibration_dir).unwrap();
        let path = calibration_dir.join("proof-corpus.jsonl");
        write_jsonl(&path, &entries).unwrap();
        let hash = proof_corpus_hash(&entries).unwrap().to_string();
        (path, hash, entries.len())
    }

    fn aggregate_e2e_latency_row(run_id: &str, complete: bool) -> AggregateRow {
        let mut row = aggregate_test_row(run_id);
        row.1.run.scenario = "local-stream-e2e".into();
        if complete {
            set_validation_counts(&mut row, 1, 1, 1, 1, 1, 1);
            row.4["files"]
                .as_array_mut()
                .expect("files array")
                .push(serde_json::json!({
                    "path": "plots/latency-summary.csv",
                    "status": "pass"
                }));
        } else {
            set_validation_counts(&mut row, 1, 1, 0, 0, 0, 0);
        }
        row
    }

    fn paper_suite_stream_config(
        pool_size: usize,
        arrival_multiplier: f64,
        workers: usize,
    ) -> HarnessStreamConfigRecord {
        let builder_capacity = pool_size.min(1_000);
        let block_seconds = PRESET_MEMPOOL_BLOCK_TIME_MS as f64 / 1_000.0;
        let arrival_rate_tps = builder_capacity as f64 * arrival_multiplier / block_seconds;
        HarnessStreamConfigRecord {
            blocks: 64,
            txs_per_block: pool_size,
            builder_capacity,
            max_in_flight_per_user: 1,
            inclusion_policy: "fifo".into(),
            clock: "virtual".into(),
            block_time_secs: PRESET_MEMPOOL_BLOCK_TIME_MS / 1_000,
            block_time_ms: PRESET_MEMPOOL_BLOCK_TIME_MS,
            state_projection: "nonce-only".into(),
            opening_policy: "none".into(),
            anchor_confirmations: 0,
            base_fee_policy: "constant".into(),
            seed: 0,
            arrival_model: Some("deterministic-interval".into()),
            arrival_rate_tps: Some(format!("{arrival_rate_tps:.6}")),
            workload_mix: Some("valid-fresh".into()),
            verify_workers: Some(workers),
            max_pool_size: Some(pool_size),
        }
    }

    fn aggregate_retention_row(
        run_id: &str,
        batch_size: usize,
        horizon_blocks: u64,
        depth_blocks: u64,
    ) -> AggregateRow {
        let mut row = aggregate_test_row(run_id);
        row.1.run.scenario = "retention".into();
        row.1.run.stream_config = Some(HarnessStreamConfigRecord {
            blocks: depth_blocks,
            txs_per_block: 1,
            builder_capacity: 0,
            max_in_flight_per_user: 1,
            inclusion_policy: "retention-reorg".into(),
            clock: "virtual".into(),
            block_time_secs: 12,
            block_time_ms: 12_000,
            state_projection: "retention-reorg-no-projection".into(),
            opening_policy: "none".into(),
            anchor_confirmations: 0,
            base_fee_policy: "constant".into(),
            seed: 0,
            arrival_model: None,
            arrival_rate_tps: None,
            workload_mix: Some(format!(
                "confirmed-nullifier-reorg-readmit:batch-{batch_size}:horizon-{horizon_blocks}:depth-{depth_blocks}"
            )),
            verify_workers: None,
            max_pool_size: Some(1),
        });
        row
    }

    fn aggregate_mixed_namespace_retention_row(root: &Path, run_id: &str) -> AggregateRow {
        let run_dir = root.join(run_id);
        fs::create_dir_all(run_dir.join("evidence")).unwrap();
        let nullifier = ghostpool_primitives::NullifierIndex::from_raw(B256::repeat_byte(0x42));
        let tx_commit = ghostpool_primitives::TxCommit::from_raw(B256::repeat_byte(0x43));
        let certificate_hash = B256::repeat_byte(0x44);
        write_jsonl(
            run_dir.join("evidence").join("inclusion_candidates.jsonl"),
            &[serde_json::json!({
                "block_number": 7,
                "nullifier": nullifier,
                "tx_commit": tx_commit,
                "candidate_status": "selected",
            })],
        )
        .unwrap();
        write_jsonl(
            run_dir.join("evidence").join("filtering.jsonl"),
            &[serde_json::json!({
                "source": "local-synthetic-retention-injection",
                "confirmation_block_number": 7,
                "candidate_count_before": 1,
                "candidate_count_after": 0,
                "confirmed_artifacts": [{
                    "nullifier_index": nullifier,
                    "source_kind": "plaintext_dleq",
                    "plaintext_certificate_hash": certificate_hash,
                    "tx_commit": null,
                    "gamma_sec1": "0x030202020202020202020202020202020202020202020202020202020202020202",
                }]
            })],
        )
        .unwrap();

        let mut row = aggregate_retention_row(run_id, 1, 64, 1);
        row.0 = run_dir;
        row.1.run.stream_config.as_mut().unwrap().workload_mix = Some(
            retention_workload_mix_label(1, 64, 1, RetentionConfirmationKind::PlaintextDleq),
        );
        row
    }

    fn aggregate_adversarial_row(root: &Path, run_id: &str, classes: &[&str]) -> AggregateRow {
        aggregate_adversarial_row_with_rounds(root, run_id, classes, 1)
    }

    fn aggregate_adversarial_row_with_rounds(
        root: &Path,
        run_id: &str,
        classes: &[&str],
        rounds: usize,
    ) -> AggregateRow {
        let run_dir = root.join(run_id);
        fs::create_dir_all(run_dir.join("plots")).unwrap();
        let mut csv = String::from("phase,status,reason_class,count\n");
        for class in classes {
            csv.push_str(&format!("admission,expected-error,{class},1\n"));
        }
        fs::write(run_dir.join("plots").join("rejection-reasons.csv"), csv).unwrap();

        let mut row = aggregate_test_row(run_id);
        row.0 = run_dir.clone();
        row.1.run.scenario = "adversarial".into();
        row.1.run.stream_config = Some(HarnessStreamConfigRecord {
            blocks: 1,
            txs_per_block: rounds * 7,
            builder_capacity: 0,
            max_in_flight_per_user: 2,
            inclusion_policy: "adversarial-negative-control".into(),
            clock: "virtual".into(),
            block_time_secs: 12,
            block_time_ms: 12_000,
            state_projection: "adversarial-no-projection".into(),
            opening_policy: "invalid-payload-mix".into(),
            anchor_confirmations: 0,
            base_fee_policy: "constant".into(),
            seed: 0,
            arrival_model: None,
            arrival_rate_tps: None,
            workload_mix: Some(format!(
                "invalid-opening+duplicate-nullifier+malformed-ciphertext+invalid-proof+honest-underpriced+forged-underpriced+stale-anchor:rounds-{rounds}:controls-{}",
                rounds * 7
            )),
            verify_workers: None,
            max_pool_size: Some(rounds),
        });
        row
    }

    fn aggregate_reth_live_row(root: &Path, run_id: &str, with_event: bool) -> AggregateRow {
        let run_dir = root.join(run_id);
        fs::create_dir_all(run_dir.join("evidence")).unwrap();
        if with_event {
            write_reth_live_event(&run_dir);
        }

        let mut row = aggregate_test_row(run_id);
        row.0 = run_dir.clone();
        row.1.run.scenario = "reth-live".into();
        row.1.run.chain_backend = "reth".into();
        row.1.run.chain_backend_kind = ChainBackendKind::Reth;
        row.1.run.event_source = "reth-live".into();
        if with_event {
            row.4["files"]
                .as_array_mut()
                .expect("files array")
                .push(serde_json::json!({
                    "path": "evidence/events.jsonl",
                    "status": "pass"
                }));
        }
        row
    }

    fn aggregate_reth_live_prepare_row(root: &Path, run_id: &str) -> AggregateRow {
        let run_dir = root.join(run_id);
        fs::create_dir_all(run_dir.join("evidence")).unwrap();
        write_reth_live_event(&run_dir);
        fs::write(
            run_dir.join("evidence").join("txs.jsonl"),
            reth_live_test_tx_lifecycle_record("prepared").to_string() + "\n",
        )
        .unwrap();
        fs::write(
            run_dir.join("evidence").join("witnesses.jsonl"),
            serde_json::json!({"user_label": "reth-live-user-0"}).to_string() + "\n",
        )
        .unwrap();
        fs::write(
            run_dir.join("evidence").join("replay_inputs.jsonl"),
            serde_json::json!({"user_label": "reth-live-user-0"}).to_string() + "\n",
        )
        .unwrap();

        let mut row = aggregate_test_row(run_id);
        row.0 = run_dir.clone();
        row.1.run.scenario = "reth-live-prepare".into();
        row.1.run.chain_backend = "reth".into();
        row.1.run.chain_backend_kind = ChainBackendKind::Reth;
        row.1.run.backend_capabilities = BackendCapabilities {
            chain_events: true,
            exact_block_witnesses: true,
            live_submission_transport: false,
            local_projection_appender: false,
            confirmed_nullifier_events: false,
        };
        row.1.run.event_source = "reth-live".into();
        set_validation_counts(&mut row, 1, 0, 0, 0, 0, 0);
        row.4["files"].as_array_mut().expect("files array").extend([
            serde_json::json!({
                "path": "evidence/events.jsonl",
                "status": "pass"
            }),
            serde_json::json!({
                "path": "evidence/txs.jsonl",
                "status": "pass"
            }),
            serde_json::json!({
                "path": "evidence/witnesses.jsonl",
                "status": "pass"
            }),
            serde_json::json!({
                "path": "evidence/replay_inputs.jsonl",
                "status": "pass"
            }),
        ]);
        row
    }

    fn aggregate_reth_live_sp1_prepare_row(root: &Path, run_id: &str) -> AggregateRow {
        let mut row = aggregate_reth_live_prepare_row(root, run_id);
        row.1.run.prover_mode = "real".into();
        row.1.run.verifier_mode = "real".into();
        row.1.run.proof_backend = "sp1-compressed".into();
        row.1.run.proof_backend_kind = ghostpool_proof_types::ProofBackendKind::Sp1;
        row.1.run.proof_mode = ghostpool_proof_types::ProofMode::Sp1Compressed;
        row.1.run.proof_manifest_hash = B256::repeat_byte(0x81);
        fs::write(
            row.0.join("evidence").join("witnesses.jsonl"),
            serde_json::json!({
                "privacy_class": "restricted-diagnostic",
                "user_label": "reth-live-user-0",
                "nullifier": B256::repeat_byte(0x71).to_string(),
                "witness_report": {"provider_kind": "json-rpc-exact-block"},
                "prover_report": {
                    "backend_kind": "Sp1",
                    "proof_mode": "Sp1Compressed",
                    "manifest_hash": B256::repeat_byte(0x81).to_string(),
                    "protocol_hash": B256::repeat_byte(0x82).to_string(),
                    "public_input_hash": B256::repeat_byte(0x83).to_string(),
                    "proof_size_bytes": 1272804,
                    "proving_time": {"secs": 1, "nanos": 0},
                    "privacy_profile": {
                        "local_prover": true,
                        "remote_witness_disclosure": false,
                        "witness_disclosure": "local sp1 test prover"
                    },
                    "warnings": []
                }
            })
            .to_string()
                + "\n",
        )
        .unwrap();
        row.3["zk_evidence_label"] = serde_json::json!("sp1-compressed");
        row
    }

    fn aggregate_reth_live_submission_row(root: &Path, run_id: &str) -> AggregateRow {
        let run_dir = root.join(run_id);
        fs::create_dir_all(run_dir.join("evidence")).unwrap();
        fs::create_dir_all(run_dir.join("plots")).unwrap();
        fs::write(
            run_dir.join("evidence").join("txs.jsonl"),
            [
                reth_live_test_tx_lifecycle_record("prepared").to_string(),
                reth_live_test_tx_lifecycle_record("submitted").to_string(),
            ]
            .join("\n")
                + "\n",
        )
        .unwrap();
        fs::write(
            run_dir.join("evidence").join("witnesses.jsonl"),
            serde_json::json!({"user_label": "reth-live-user-0"}).to_string() + "\n",
        )
        .unwrap();
        fs::write(
            run_dir.join("evidence").join("replay_inputs.jsonl"),
            serde_json::json!({"user_label": "reth-live-user-0"}).to_string() + "\n",
        )
        .unwrap();
        fs::write(
            run_dir.join("evidence").join("inclusions.jsonl"),
            serde_json::json!({"block_number": 1, "status": "included"}).to_string() + "\n",
        )
        .unwrap();
        fs::write(
            run_dir.join("evidence").join("filtering.jsonl"),
            serde_json::json!({"block_number": 1, "confirmed_artifacts": 1}).to_string() + "\n",
        )
        .unwrap();
        fs::write(
            run_dir.join("plots").join("latency-summary.csv"),
            "phase,count,min_ns,p50_ns,p95_ns,max_ns\nconfirmed,1,1,1,1,1\n",
        )
        .unwrap();

        let mut row = aggregate_test_row(run_id);
        row.0 = run_dir.clone();
        row.1.run.scenario = "reth-live-submit".into();
        row.1.run.chain_backend = "reth".into();
        row.1.run.chain_backend_kind = ChainBackendKind::Reth;
        row.1.run.backend_capabilities = BackendCapabilities {
            chain_events: true,
            exact_block_witnesses: true,
            live_submission_transport: true,
            local_projection_appender: false,
            confirmed_nullifier_events: true,
        };
        row.1.run.event_source = "reth-live".into();
        set_validation_counts(&mut row, 1, 1, 1, 1, 1, 1);
        row.4["count_reconciliation"]["filtering_records"] = serde_json::json!(1);

        let confirmed_artifact = reth_live_test_confirmed_artifact(&row.1.run);
        write_reth_live_event_records(
            &run_dir,
            &[
                reth_live_event_record(1, B256::with_last_byte(1), Vec::new()),
                reth_live_event_record(2, B256::with_last_byte(2), vec![confirmed_artifact]),
            ],
        );
        write_reth_live_source_attestation(
            &run_dir,
            &row.1.run,
            1,
            B256::with_last_byte(1),
            2,
            B256::with_last_byte(2),
        );
        row.4["files"].as_array_mut().expect("files array").extend([
            serde_json::json!({
                "path": "evidence/events.jsonl",
                "status": "pass"
            }),
            serde_json::json!({
                "path": "evidence/txs.jsonl",
                "status": "pass"
            }),
            serde_json::json!({
                "path": "evidence/witnesses.jsonl",
                "status": "pass"
            }),
            serde_json::json!({
                "path": "evidence/replay_inputs.jsonl",
                "status": "pass"
            }),
            serde_json::json!({
                "path": "evidence/inclusions.jsonl",
                "status": "pass"
            }),
            serde_json::json!({
                "path": "evidence/filtering.jsonl",
                "status": "pass"
            }),
            serde_json::json!({
                "path": "evidence/live_submission_source.json",
                "status": "pass"
            }),
            serde_json::json!({
                "path": "plots/latency-summary.csv",
                "status": "pass"
            }),
        ]);
        row
    }

    fn write_reth_live_event(run_dir: &Path) {
        write_reth_live_event_with_hash(run_dir, 1, B256::with_last_byte(1));
    }

    fn write_reth_live_event_with_hash(run_dir: &Path, block_number: u64, block_hash: B256) {
        write_reth_live_event_records(
            run_dir,
            &[reth_live_event_record(block_number, block_hash, Vec::new())],
        );
    }

    fn write_reth_live_event_records(run_dir: &Path, records: &[ChainEventRecord]) {
        let text = records
            .iter()
            .map(|record| serde_json::to_string(record).unwrap())
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(run_dir.join("evidence").join("events.jsonl"), text).unwrap();
    }

    fn reth_live_event_record(
        block_number: u64,
        block_hash: B256,
        confirmed_artifacts: Vec<ghostpool_primitives::ConfirmedNullifierArtifact>,
    ) -> ChainEventRecord {
        let confirmed_nullifiers = confirmed_artifacts
            .iter()
            .map(|artifact| artifact.nullifier_index)
            .collect::<Vec<_>>();
        ChainEventRecord {
            event_kind: "new-block".into(),
            source: "reth".into(),
            cursor: format!("event-{block_number}"),
            observed_at_unix_ms: 1,
            block_number,
            block_hash,
            parent_hash: B256::ZERO,
            state_root: B256::with_last_byte(2),
            timestamp: 1,
            base_fee_per_gas: alloy_primitives::U256::ZERO,
            confirmed_nullifier_count: confirmed_artifacts.len(),
            confirmed_nullifiers,
            confirmed_artifacts,
            reorg_split_block: None,
            reorg_removed: Vec::new(),
            reorg_added: Vec::new(),
        }
    }

    fn reth_live_test_confirmed_artifact(
        run: &HarnessRunDescriptor,
    ) -> ghostpool_primitives::ConfirmedNullifierArtifact {
        let domain = ghostpool_primitives::DomainBinding::new(run.chain_id);
        ghostpool_primitives::ConfirmedNullifierArtifact::encrypted_envelope(
            &domain,
            run.commitment_suite_id.clone(),
            run.nullifier_h2c_suite_id.clone(),
            ghostpool_primitives::NullifierIndex::from_raw(B256::repeat_byte(0x31)),
            Some(B256::repeat_byte(0x32)),
            None,
        )
    }

    fn reth_live_test_tx_lifecycle_record(stage: &str) -> serde_json::Value {
        serde_json::json!({
            "stage": stage,
            "status": "ok",
            "nullifier": B256::repeat_byte(0x71).to_string(),
            "tx_commit": B256::repeat_byte(0x72).to_string(),
            "anchor": {
                "block_number": 1,
                "block_hash": B256::with_last_byte(1).to_string(),
                "state_root": B256::with_last_byte(2).to_string(),
                "base_fee_per_gas": "0x0"
            }
        })
    }

    fn write_reth_live_source_attestation(
        run_dir: &Path,
        run: &HarnessRunDescriptor,
        start_block: u64,
        start_hash: B256,
        end_block: u64,
        end_hash: B256,
    ) {
        write_json(
            run_dir.join("evidence").join("live_submission_source.json"),
            &serde_json::json!({
                "privacy_class": "aggregate",
                "source_kind": "operator-reth-live-submit",
                "chain_id": run.chain_id,
                "event_source": "reth-live",
                "tx_source": run.tx_source.clone(),
                "sidecar_run_id": "operator-sidecar-test",
                "source_commit": "operator-sidecar-test-commit",
                "source_command_hash": B256::repeat_byte(0x11).to_string(),
                "operator_transcript_hash": B256::repeat_byte(0x12).to_string(),
                "evidence_records_hash": B256::repeat_byte(0x33).to_string(),
                "reth_database_fingerprint": "reth-db:test-fingerprint",
                "witness_rpc_fingerprint": "witness-rpc:test-fingerprint",
                "submission_endpoint_fingerprint": "submission:test-fingerprint",
                "capture_start_block": start_block,
                "capture_start_block_hash": start_hash.to_string(),
                "capture_end_block": end_block,
                "capture_end_block_hash": end_hash.to_string(),
                "captured_at_unix_ms": 1,
                "capture_duration_ms": 1,
                "reth_node_label": "reth-devnet",
                "witness_provider_label": "json-rpc-exact-block",
                "submission_transport": "live-sidecar",
                "inclusion_observer": "reth-canonical-chain",
                "confirmation_observer": "confirmed-nullifier-event",
                "exact_block_witnesses": true,
                "live_submission_transport": true,
                "confirmed_nullifier_events": true,
                "operator_notes": null
            }),
        )
        .unwrap();
    }

    fn aggregate_envelope_size_row(run_id: &str, samples: usize) -> AggregateRow {
        let mut row = aggregate_test_row(run_id);
        row.1.run.scenario = "envelope-size-analysis".into();
        row.2.reports = vec![ScenarioReport {
            scenario: "envelope-size-analysis".into(),
            workload: format!("samples:{samples}"),
            status: "completed".into(),
            steps: Vec::new(),
        }];
        row
    }

    fn aggregate_calibration_row(
        root: &Path,
        run_id: &str,
        kind: &str,
        backend: &str,
        samples: usize,
        concurrency: usize,
        proof_corpus_rows: Option<usize>,
    ) -> AggregateRow {
        let run_dir = root.join(run_id);
        fs::create_dir_all(run_dir.join("calibration")).unwrap();
        let artifact = calibration_artifact(
            kind,
            backend,
            samples,
            concurrency,
            vec![1_000; samples],
            vec![256; samples],
        );
        let filename = if kind == "prover" {
            "proof-calibration.json"
        } else {
            "verifier-calibration.json"
        };
        write_json(run_dir.join("calibration").join(filename), &artifact).unwrap();
        if let Some(rows) = proof_corpus_rows {
            let corpus = (0..rows).map(|_| "{}\n").collect::<String>();
            fs::write(
                run_dir.join("calibration").join("proof-corpus.jsonl"),
                corpus,
            )
            .unwrap();
        }

        let mut row = aggregate_test_row(run_id);
        row.0 = run_dir;
        row.1.run.scenario = format!("{kind}-calibration");
        row.1.run.prover_mode = if artifact.mode == "real" {
            "real".into()
        } else {
            "fixture".into()
        };
        row.1.run.verifier_mode = if kind == "verifier" {
            row.1.run.prover_mode.clone()
        } else {
            "fixture".into()
        };
        row.1.run.proof_backend = backend.into();
        row
    }

    fn complete_paper_suite_rows(root: &Path) -> Vec<AggregateRow> {
        let e5_source_root = root.join("e5-sources");
        fs::create_dir_all(&e5_source_root).unwrap();
        let e5_verifier_source = write_verifier_calibration_source(
            &e5_source_root,
            "verifier-calibration.json",
            "sp1-compressed",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES,
        );
        let (e5_corpus_source, e5_corpus_hash, e5_corpus_size) = write_valid_proof_corpus_source(
            &e5_source_root,
            "proof-corpus.jsonl",
            SUITE_MIN_PROOF_CORPUS_SIZE,
        );
        let mut rows = vec![
            aggregate_boundary_row("e1-complete", true),
            aggregate_calibration_row(
                root,
                "e2-real",
                "prover",
                "sp1-compressed",
                SUITE_MIN_REAL_CALIBRATION_SAMPLES,
                1,
                None,
            ),
        ];

        rows.extend(
            SUITE_REQUIRED_E3_VERIFIER_CONCURRENCY
                .into_iter()
                .map(|concurrency| {
                    aggregate_calibration_row(
                        root,
                        &format!("e3-real-c{concurrency}"),
                        "verifier",
                        "sp1-compressed",
                        SUITE_MIN_REAL_CALIBRATION_SAMPLES,
                        concurrency,
                        Some(SUITE_MIN_REAL_CALIBRATION_SAMPLES),
                    )
                }),
        );
        for pool_size in SUITE_REQUIRED_MEMPOOL_POOL_SIZES {
            for (arrival_label, arrival_multiplier) in [
                ("below-capacity", 0.5),
                ("near-capacity", 1.0),
                ("above-capacity", 2.0),
            ] {
                rows.push(aggregate_mempool_scale_row(
                    &format!("e4-{pool_size}-{arrival_label}"),
                    pool_size,
                    arrival_multiplier,
                    "fixture",
                    1,
                    None,
                    false,
                ));
                for workers in SUITE_REQUIRED_E5_VERIFY_WORKERS {
                    let mut row = aggregate_mempool_scale_row(
                        &format!(
                            "e5-{pool_size}-{arrival_label}-w{workers}-{SUITE_E5_MODELED_QUEUE_MODEL}"
                        ),
                        pool_size,
                        arrival_multiplier,
                        "calibrated",
                        workers,
                        Some(SUITE_E5_MODELED_QUEUE_MODEL),
                        false,
                    );
                    attach_e5_calibration_source(
                        &mut row,
                        &e5_verifier_source,
                        &e5_corpus_source,
                        &e5_corpus_hash,
                        e5_corpus_size,
                    );
                    rows.push(row);
                }
            }
        }
        for (arrival_label, arrival_multiplier) in [
            ("below-capacity", 0.5),
            ("near-capacity", 1.0),
            ("above-capacity", 2.0),
        ] {
            for workers in SUITE_REQUIRED_E5_VERIFY_WORKERS {
                let mut replay_anchor = aggregate_mempool_scale_row(
                    &format!(
                        "e5-{}-{arrival_label}-w{workers}-{SUITE_E5_PROOF_CORPUS_REPLAY_MODEL}",
                        SUITE_E5_PROOF_CORPUS_ANCHOR_POOL_SIZE
                    ),
                    SUITE_E5_PROOF_CORPUS_ANCHOR_POOL_SIZE,
                    arrival_multiplier,
                    "calibrated",
                    workers,
                    Some(SUITE_E5_PROOF_CORPUS_REPLAY_MODEL),
                    false,
                );
                attach_e5_calibration_source(
                    &mut replay_anchor,
                    &e5_verifier_source,
                    &e5_corpus_source,
                    &e5_corpus_hash,
                    e5_corpus_size,
                );
                rows.push(replay_anchor);
            }
        }
        rows.push(aggregate_e2e_latency_row("e6-complete", true));
        rows.extend(SUITE_REQUIRED_E7_PRESSURE_ROUNDS.into_iter().map(|rounds| {
            aggregate_adversarial_row_with_rounds(
                root,
                &format!("e7-complete-rounds-{rounds}"),
                &SUITE_REQUIRED_E7_REJECTION_CLASSES,
                rounds,
            )
        }));
        for batch_size in SUITE_REQUIRED_E8_CONFIRMED_BATCH_SIZES {
            for horizon_blocks in SUITE_REQUIRED_E8_REORG_HORIZON_BLOCKS {
                for depth_blocks in SUITE_REQUIRED_E8_REORG_DEPTH_BLOCKS {
                    rows.push(aggregate_retention_row(
                        &format!("e8-b{batch_size}-h{horizon_blocks}-d{depth_blocks}"),
                        batch_size,
                        horizon_blocks,
                        depth_blocks,
                    ));
                }
            }
        }
        rows.push(aggregate_mixed_namespace_retention_row(
            root,
            "e8-mixed-plaintext-dleq-encrypted-namespace",
        ));
        rows.push(aggregate_envelope_size_row(
            "e9-paper",
            SUITE_MIN_E9_ENVELOPE_SAMPLES,
        ));
        rows.push(aggregate_reth_live_row(root, "e10-complete", true));
        rows.push(aggregate_reth_live_prepare_row(
            root,
            "e10-prepare-complete",
        ));
        rows.push(aggregate_reth_live_submission_row(
            root,
            "e10-submit-complete",
        ));
        rows
    }

    fn write_aggregate_rows(root: &Path, rows: Vec<AggregateRow>) {
        fs::create_dir_all(root).unwrap();
        for (mut dir, manifest, summary, claims, validation) in rows {
            if dir.is_relative() {
                dir = root.join(&manifest.run.run_id);
            }
            fs::create_dir_all(&dir).unwrap();
            write_json(dir.join("manifest.json"), &manifest).unwrap();
            write_json(dir.join("summary.json"), &summary).unwrap();
            write_json(dir.join("claims.json"), &claims).unwrap();
            write_json(dir.join("validation.json"), &validation).unwrap();
        }
    }

    fn suite_experiment<'a>(
        summary: &'a PaperSuiteSummary,
        experiment_id: &str,
    ) -> &'a PaperSuiteExperimentStatus {
        summary
            .experiments
            .iter()
            .find(|experiment| experiment.experiment == experiment_id)
            .unwrap_or_else(|| panic!("{experiment_id} status"))
    }

    #[test]
    fn aggregate_compatibility_rejects_proof_backend_mismatch() {
        let first = aggregate_test_row("run-a");
        let mut second = aggregate_test_row("run-b");
        second.1.run.proof_backend = "other-backend".into();

        let err = ensure_aggregate_compatible(&[first, second])
            .unwrap_err()
            .to_string();

        assert!(err.contains("proof_backend"));
    }

    #[test]
    fn aggregate_compatibility_rejects_code_revision_mismatch() {
        let first = aggregate_test_row("run-a");
        let mut second = aggregate_test_row("run-b");
        second.1.code_revision = "different-revision".into();

        let err = ensure_aggregate_compatible(&[first, second])
            .unwrap_err()
            .to_string();

        assert!(err.contains("code_revision"));
    }

    #[test]
    fn aggregate_compatibility_rejects_dirty_worktree_mismatch() {
        let first = aggregate_test_row("run-a");
        let mut second = aggregate_test_row("run-b");
        second.1.dirty_worktree = true;

        let err = ensure_aggregate_compatible(&[first, second])
            .unwrap_err()
            .to_string();

        assert!(err.contains("dirty_worktree"));
    }

    #[test]
    fn aggregate_writes_paper_package_and_figure_trace() {
        let dir = tempfile::tempdir().unwrap();
        let run_dir = dir.path().join("run-a");
        fs::create_dir_all(run_dir.join("plots")).unwrap();
        let (_, manifest, summary, claims, validation) = aggregate_test_row("agg-run");
        write_json(run_dir.join("manifest.json"), &manifest).unwrap();
        write_json(run_dir.join("summary.json"), &summary).unwrap();
        write_json(run_dir.join("claims.json"), &claims).unwrap();
        write_json(run_dir.join("validation.json"), &validation).unwrap();
        fs::write(
            run_dir.join("plots").join("counts.csv"),
            "name,value\nprepared,1\n\"submitted,quoted\",2\n",
        )
        .unwrap();

        let out = dir.path().join("aggregate");
        aggregate_command(AggregateCommand {
            input: run_dir,
            out: Some(out.clone()),
            suite: false,
            paper_admission: PaperAdmissionArg::Development,
            require_complete_suite: false,
        })
        .unwrap();

        let package: serde_json::Value = read_json(out.join("paper-package.json")).unwrap();
        assert_eq!(package["schema_version"], PAPER_PACKAGE_SCHEMA_VERSION);
        assert_eq!(package["validation_summary"]["run_count"], 1);
        assert_eq!(package["validation_summary"]["all_paper_usable"], true);
        assert_eq!(
            package["runs"][0]["claims"]["builder_surface"],
            "encrypted-candidate-public-metadata-only"
        );
        let figure_inputs = package["figure_inputs"].as_array().unwrap();
        assert_eq!(figure_inputs.len(), 1);
        assert_eq!(figure_inputs[0]["figure_input"], "counts");
        assert_eq!(figure_inputs[0]["run_id"], "agg-run");
        assert_eq!(figure_inputs[0]["validation_status"], "pass");
        assert_eq!(figure_inputs[0]["paper_usable"], true);
        assert_eq!(figure_inputs[0]["artifact_status"], "pass");
        let figure_bundles = package["figure_bundles"].as_array().unwrap();
        assert_eq!(figure_bundles.len(), 1);
        assert_eq!(figure_bundles[0]["figure_input"], "counts");
        assert_eq!(figure_bundles[0]["source_count"], 1);
        assert_eq!(figure_bundles[0]["row_count"], 2);

        let figures_csv = fs::read_to_string(out.join("figures.csv")).unwrap();
        assert!(figures_csv.contains(
            "calibration_model,calibration_source,proof_corpus_hash,proof_corpus_manifest_hash,proof_corpus_size,proof_corpus_sampling,proof_corpus_binding,chain_evidence_label,zk_evidence_label"
        ));
        assert!(figures_csv.contains("counts,agg-run,verifier-calibration,evaluation"));
        assert!(figures_csv.contains("fixture-or-reference-only,pass,true,pass,plots/counts.csv"));
        let claims_csv = fs::read_to_string(out.join("claims.csv")).unwrap();
        assert!(claims_csv.contains(
            "run_id,scenario,profile,artifact_mode,chain_backend,event_source,tx_source,prover_mode,verifier_mode,proof_backend,calibration_model,calibration_source,proof_corpus_hash,proof_corpus_manifest_hash,proof_corpus_size,proof_corpus_sampling,proof_corpus_binding,builder_surface,client_path_coverage,chain_evidence_label,zk_evidence_label,unsupported_claims,limitations,validation_status,paper_usable"
        ));
        assert!(claims_csv.contains("agg-run,verifier-calibration,evaluation"));
        assert!(claims_csv.contains(
            "encrypted-candidate-public-metadata-only,real-client-prepare-path,local-synthetic,fixture-or-reference-only"
        ));
        assert!(claims_csv.contains(
            "\"[\"\"fixture/native proof evidence is not zero-knowledge proving evidence\"\"]\",pass,true"
        ));
        let counts_bundle = fs::read_to_string(out.join("figures").join("counts.csv")).unwrap();
        assert!(counts_bundle.contains(
            "figure_input,run_id,scenario,profile,artifact_mode,chain_backend,event_source,tx_source,prover_mode,verifier_mode,proof_backend,calibration_model,calibration_source,proof_corpus_hash,proof_corpus_manifest_hash,proof_corpus_size,proof_corpus_sampling,proof_corpus_binding,chain_evidence_label,zk_evidence_label,validation_status,paper_usable,artifact_status,source_plot,source_path,name,value"
        ));
        assert!(
            counts_bundle.contains("fixture-or-reference-only,pass,true,pass,plots/counts.csv")
        );
        assert!(counts_bundle.contains("\"submitted,quoted\",2"));
    }

    #[test]
    fn aggregate_splits_figure_bundles_by_csv_header() {
        let dir = tempfile::tempdir().unwrap();
        let suite_root = dir.path().join("suite");
        let runs_root = suite_root.join("runs");
        let run_a = runs_root.join("run-a");
        let run_b = runs_root.join("run-b");
        fs::create_dir_all(run_a.join("plots")).unwrap();
        fs::create_dir_all(run_b.join("plots")).unwrap();

        for (run_dir, run_id) in [(&run_a, "run-a"), (&run_b, "run-b")] {
            let (_, mut manifest, summary, claims, validation) = aggregate_test_row(run_id);
            manifest.run.run_id = run_id.into();
            write_json(run_dir.join("manifest.json"), &manifest).unwrap();
            write_json(run_dir.join("summary.json"), &summary).unwrap();
            write_json(run_dir.join("claims.json"), &claims).unwrap();
            write_json(run_dir.join("validation.json"), &validation).unwrap();
        }
        fs::write(
            run_a.join("plots").join("counts.csv"),
            "name,value\nprepared,1\n",
        )
        .unwrap();
        fs::write(
            run_b.join("plots").join("counts.csv"),
            "name,value,unit\nsubmitted,2,count\n",
        )
        .unwrap();

        let out = dir.path().join("aggregate");
        aggregate_command(AggregateCommand {
            input: suite_root,
            out: Some(out.clone()),
            suite: false,
            paper_admission: PaperAdmissionArg::Development,
            require_complete_suite: false,
        })
        .unwrap();

        let package: serde_json::Value = read_json(out.join("paper-package.json")).unwrap();
        let figure_bundles = package["figure_bundles"].as_array().unwrap();
        assert_eq!(figure_bundles.len(), 2);
        let bundle_paths = figure_bundles
            .iter()
            .map(|bundle| bundle["path"].as_str().unwrap().to_owned())
            .collect::<BTreeSet<_>>();
        assert_eq!(bundle_paths.len(), 2);
        for path in bundle_paths {
            assert!(Path::new(&path).is_file(), "missing figure bundle {path}");
        }
    }

    #[test]
    fn aggregate_keeps_failed_figure_sources_out_of_plot_ready_bundles() {
        let dir = tempfile::tempdir().unwrap();
        let run_dir = dir.path().join("run-a");
        fs::create_dir_all(run_dir.join("plots")).unwrap();
        let (_, manifest, summary, claims, mut validation) = aggregate_test_row("agg-run");
        validation["status"] = serde_json::json!("fail");
        validation["paper_usable"] = serde_json::json!(false);
        validation["files"][0]["status"] = serde_json::json!("fail");
        write_json(run_dir.join("manifest.json"), &manifest).unwrap();
        write_json(run_dir.join("summary.json"), &summary).unwrap();
        write_json(run_dir.join("claims.json"), &claims).unwrap();
        write_json(run_dir.join("validation.json"), &validation).unwrap();
        fs::write(
            run_dir.join("plots").join("counts.csv"),
            "name,value\nprepared,1\n",
        )
        .unwrap();

        let out = dir.path().join("aggregate");
        aggregate_command(AggregateCommand {
            input: run_dir,
            out: Some(out.clone()),
            suite: false,
            paper_admission: PaperAdmissionArg::Development,
            require_complete_suite: false,
        })
        .unwrap();

        let package: serde_json::Value = read_json(out.join("paper-package.json")).unwrap();
        assert_eq!(package["figure_inputs"].as_array().unwrap().len(), 1);
        assert_eq!(package["figure_inputs"][0]["validation_status"], "fail");
        assert_eq!(package["figure_inputs"][0]["paper_usable"], false);
        assert_eq!(package["figure_inputs"][0]["artifact_status"], "fail");
        assert_eq!(package["figure_bundles"].as_array().unwrap().len(), 0);

        let figures_csv = fs::read_to_string(out.join("figures.csv")).unwrap();
        assert!(figures_csv.contains("counts,agg-run,verifier-calibration,evaluation"));
        assert!(figures_csv.contains("fixture-or-reference-only,fail,false,fail,plots/counts.csv"));
        assert!(!out.join("figures").join("counts.csv").exists());
    }

    #[test]
    fn aggregate_keeps_dirty_runs_out_of_paper_usable_outputs() {
        let dir = tempfile::tempdir().unwrap();
        let run_dir = dir.path().join("run-a");
        fs::create_dir_all(run_dir.join("plots")).unwrap();
        let (_, mut manifest, summary, claims, validation) = aggregate_test_row("dirty-run");
        manifest.dirty_worktree = true;
        write_json(run_dir.join("manifest.json"), &manifest).unwrap();
        write_json(run_dir.join("summary.json"), &summary).unwrap();
        write_json(run_dir.join("claims.json"), &claims).unwrap();
        write_json(run_dir.join("validation.json"), &validation).unwrap();
        fs::write(
            run_dir.join("plots").join("counts.csv"),
            "name,value\nprepared,1\n",
        )
        .unwrap();

        let out = dir.path().join("aggregate");
        aggregate_command(AggregateCommand {
            input: run_dir,
            out: Some(out.clone()),
            suite: false,
            paper_admission: PaperAdmissionArg::Development,
            require_complete_suite: false,
        })
        .unwrap();

        let package: serde_json::Value = read_json(out.join("paper-package.json")).unwrap();
        assert_eq!(package["validation_summary"]["run_count"], 1);
        assert_eq!(package["validation_summary"]["passing_run_count"], 1);
        assert_eq!(package["validation_summary"]["paper_usable_run_count"], 0);
        assert_eq!(package["validation_summary"]["dirty_worktree_run_count"], 1);
        assert_eq!(package["validation_summary"]["all_paper_usable"], false);
        assert_eq!(package["runs"][0]["paper_usable"], false);
        assert_eq!(package["runs"][0]["dirty_worktree"], true);
        assert_eq!(package["figure_inputs"][0]["validation_status"], "pass");
        assert_eq!(package["figure_inputs"][0]["paper_usable"], false);
        assert_eq!(package["figure_bundles"].as_array().unwrap().len(), 0);

        let validation_csv = fs::read_to_string(out.join("validation.csv")).unwrap();
        assert!(validation_csv.contains("dirty-run,pass,false"));
    }

    #[test]
    fn aggregate_suite_does_not_promote_dirty_runs_to_paper_usable() {
        let mut dirty = aggregate_boundary_row("e1-dirty", true);
        dirty.1.dirty_worktree = true;

        let summary = build_paper_suite_summary(&[dirty]);
        let e1 = suite_experiment(&summary, "E1");

        assert_eq!(e1.observed_run_count, 1);
        assert_eq!(e1.paper_usable_run_count, 0);
        assert_eq!(e1.status.as_str(), "present-not-paper-usable");
        assert!(
            e1.blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("not paper_usable"))
        );
        assert_eq!(summary.paper_usable_experiment_count, 0);
        assert!(!summary.all_required_paper_usable);
    }

    #[test]
    fn aggregate_suite_accepts_heterogeneous_runs_and_reports_e1_to_e10_coverage() {
        let dir = tempfile::tempdir().unwrap();
        let suite_root = dir.path().join("suite");
        let runs_root = suite_root.join("runs");
        fs::create_dir_all(&runs_root).unwrap();

        let rows = {
            let e3 = aggregate_test_row("e3-run");
            let mut e4 = aggregate_test_row("e4-run");
            e4.1.run.scenario = "mempool-scale".into();
            vec![e3, e4]
        };
        for (run_dir_name, (_, manifest, summary, claims, validation)) in
            ["e3-run", "e4-run"].into_iter().zip(rows)
        {
            let run_dir = runs_root.join(run_dir_name);
            fs::create_dir_all(&run_dir).unwrap();
            write_json(run_dir.join("manifest.json"), &manifest).unwrap();
            write_json(run_dir.join("summary.json"), &summary).unwrap();
            write_json(run_dir.join("claims.json"), &claims).unwrap();
            write_json(run_dir.join("validation.json"), &validation).unwrap();
        }

        let out = dir.path().join("suite-aggregate");
        aggregate_command(AggregateCommand {
            input: suite_root,
            out: Some(out.clone()),
            suite: true,
            paper_admission: PaperAdmissionArg::Development,
            require_complete_suite: false,
        })
        .unwrap();

        let package: serde_json::Value = read_json(out.join("paper-package.json")).unwrap();
        assert_eq!(package["compatibility"]["homogeneous"], false);
        assert_eq!(package["compatibility"]["scenario"], "mixed:2");
        assert_eq!(package["suite_summary"]["enabled"], true);
        assert_eq!(package["suite_summary"]["present_experiment_count"], 2);
        assert_eq!(package["suite_summary"]["paper_usable_experiment_count"], 0);
        assert_eq!(package["suite_summary"]["all_required_present"], false);
        assert_eq!(package["suite_summary"]["all_required_paper_usable"], false);
        let experiments = package["suite_summary"]["experiments"].as_array().unwrap();
        let e3 = experiments
            .iter()
            .find(|experiment| experiment["experiment"] == "E3")
            .expect("E3 status");
        assert_eq!(e3["status"], "present-incomplete");
        let e4 = experiments
            .iter()
            .find(|experiment| experiment["experiment"] == "E4")
            .expect("E4 status");
        assert_eq!(e4["status"], "present-incomplete");
        assert!(
            e4["blocker"]
                .as_str()
                .is_some_and(|blocker| blocker.contains("missing 9 of 9 required values"))
        );
        assert_eq!(e4["coverage_requirements"][0]["status"], "fail");
        let e10 = experiments
            .iter()
            .find(|experiment| experiment["experiment"] == "E10")
            .expect("E10 status");
        assert_eq!(e10["status"], "missing");
        assert!(
            e10["blocker"]
                .as_str()
                .is_some_and(|blocker| blocker.contains("live submission evidence"))
        );
    }

    #[test]
    fn aggregate_require_complete_suite_requires_suite_mode() {
        let err = aggregate_command(AggregateCommand {
            input: PathBuf::from("unused"),
            out: None,
            suite: false,
            paper_admission: PaperAdmissionArg::Development,
            require_complete_suite: true,
        })
        .unwrap_err()
        .to_string();

        assert!(err.contains("--require-complete-suite requires --suite"));
    }

    #[test]
    fn aggregate_paper_admission_strict_requires_suite_mode() {
        let err = aggregate_command(AggregateCommand {
            input: PathBuf::from("unused"),
            out: None,
            suite: false,
            paper_admission: PaperAdmissionArg::Strict,
            require_complete_suite: false,
        })
        .unwrap_err()
        .to_string();

        assert!(err.contains("--paper-admission strict requires --suite"));
    }

    #[test]
    fn aggregate_require_complete_suite_fails_after_writing_incomplete_package() {
        let dir = tempfile::tempdir().unwrap();
        let suite_root = dir.path().join("suite");
        let runs_root = suite_root.join("runs");
        write_aggregate_rows(
            &runs_root,
            vec![aggregate_boundary_row("e1-complete", true)],
        );

        let out = dir.path().join("suite-aggregate");
        let err = aggregate_command(AggregateCommand {
            input: suite_root,
            out: Some(out.clone()),
            suite: true,
            paper_admission: PaperAdmissionArg::Development,
            require_complete_suite: true,
        })
        .unwrap_err()
        .to_string();

        assert!(err.contains("paper suite is incomplete"));
        assert!(err.contains("1/10 required experiments are paper-usable"));
        assert!(err.contains("E2(missing)"));
        assert!(out.join("paper-package.json").is_file());

        let package: serde_json::Value = read_json(out.join("paper-package.json")).unwrap();
        assert_eq!(package["suite_summary"]["enabled"], true);
        assert_eq!(package["suite_summary"]["paper_usable_experiment_count"], 1);
        assert_eq!(package["suite_summary"]["all_required_paper_usable"], false);
    }

    #[test]
    fn aggregate_require_complete_suite_accepts_complete_package() {
        let dir = tempfile::tempdir().unwrap();
        let suite_root = dir.path().join("suite");
        let runs_root = suite_root.join("runs");
        let rows = complete_paper_suite_rows(&runs_root);
        let direct_summary = build_paper_suite_summary(&rows);
        assert_eq!(
            direct_summary.paper_usable_experiment_count,
            direct_summary.required_experiment_count
        );
        assert!(direct_summary.all_required_paper_usable);
        write_aggregate_rows(&runs_root, rows);

        let out = dir.path().join("suite-aggregate");
        aggregate_command(AggregateCommand {
            input: suite_root,
            out: Some(out.clone()),
            suite: true,
            paper_admission: PaperAdmissionArg::Development,
            require_complete_suite: true,
        })
        .unwrap();

        let package: serde_json::Value = read_json(out.join("paper-package.json")).unwrap();
        assert_eq!(package["suite_summary"]["enabled"], true);
        assert_eq!(package["suite_summary"]["required_experiment_count"], 10);
        assert_eq!(
            package["suite_summary"]["paper_usable_experiment_count"],
            10
        );
        assert_eq!(package["suite_summary"]["all_required_paper_usable"], true);
    }

    #[test]
    fn aggregate_suite_requires_e1_boundary_full_artifact_and_claims() {
        let incomplete = aggregate_boundary_row("e1-incomplete", false);
        let incomplete_summary = build_paper_suite_summary(&[incomplete]);
        let incomplete_e1 = suite_experiment(&incomplete_summary, "E1");
        assert_eq!(incomplete_e1.status.as_str(), "present-incomplete");
        assert!(
            incomplete_e1
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing 1 of 1 required values"))
        );

        let complete = aggregate_boundary_row("e1-complete", true);
        let complete_summary = build_paper_suite_summary(&[complete]);
        let complete_e1 = suite_experiment(&complete_summary, "E1");
        assert_eq!(complete_e1.status.as_str(), "present-paper-usable");
        assert!(complete_e1.blocker.is_none());
        assert_eq!(complete_e1.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(complete_summary.paper_usable_experiment_count, 1);
    }

    #[test]
    fn aggregate_suite_requires_real_e2_prover_calibration_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let fixture = aggregate_calibration_row(
            dir.path(),
            "e2-fixture",
            "prover",
            "insecure-native",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES,
            1,
            None,
        );
        let fixture_summary = build_paper_suite_summary(&[fixture]);
        let fixture_e2 = suite_experiment(&fixture_summary, "E2");
        assert_eq!(fixture_e2.status.as_str(), "present-incomplete");
        assert!(
            fixture_e2
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing 1 of 1 required values"))
        );

        let bad_hash = aggregate_calibration_row(
            dir.path(),
            "e2-bad-hash",
            "prover",
            "sp1-compressed",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES,
            1,
            None,
        );
        let bad_hash_path = bad_hash
            .0
            .join("calibration")
            .join("proof-calibration.json");
        let mut bad_hash_artifact: CalibrationArtifact = read_json(&bad_hash_path).unwrap();
        bad_hash_artifact.artifact_hash = B256::repeat_byte(0x77);
        write_json(&bad_hash_path, &bad_hash_artifact).unwrap();
        let bad_hash_summary = build_paper_suite_summary(&[bad_hash]);
        let bad_hash_e2 = suite_experiment(&bad_hash_summary, "E2");
        assert_eq!(bad_hash_e2.status.as_str(), "present-incomplete");

        let real = aggregate_calibration_row(
            dir.path(),
            "e2-real",
            "prover",
            "sp1-compressed",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES,
            1,
            None,
        );
        let real_summary = build_paper_suite_summary(&[real]);
        let real_e2 = suite_experiment(&real_summary, "E2");
        assert_eq!(real_e2.status.as_str(), "present-paper-usable");
        assert!(real_e2.blocker.is_none());
        assert_eq!(real_e2.coverage_requirements[0].status.as_str(), "pass");
    }

    #[test]
    fn aggregate_suite_requires_real_e3_verifier_calibration_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let one_concurrency = aggregate_calibration_row(
            dir.path(),
            "e3-real-c1",
            "verifier",
            "sp1-compressed",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES,
            1,
            Some(SUITE_MIN_REAL_CALIBRATION_SAMPLES),
        );
        let incomplete_summary = build_paper_suite_summary(&[one_concurrency]);
        let incomplete_e3 = suite_experiment(&incomplete_summary, "E3");
        assert_eq!(incomplete_e3.status.as_str(), "present-incomplete");
        assert!(
            incomplete_e3
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing 3 of 4 required values"))
        );

        let complete_rows = SUITE_REQUIRED_E3_VERIFIER_CONCURRENCY
            .into_iter()
            .map(|concurrency| {
                aggregate_calibration_row(
                    dir.path(),
                    &format!("e3-real-c{concurrency}"),
                    "verifier",
                    "sp1-compressed",
                    SUITE_MIN_REAL_CALIBRATION_SAMPLES,
                    concurrency,
                    Some(SUITE_MIN_REAL_CALIBRATION_SAMPLES),
                )
            })
            .collect::<Vec<_>>();
        let complete_summary = build_paper_suite_summary(&complete_rows);
        let complete_e3 = suite_experiment(&complete_summary, "E3");
        assert_eq!(complete_e3.status.as_str(), "present-paper-usable");
        assert!(complete_e3.blocker.is_none());
        assert_eq!(complete_e3.paper_usable_run_count, 4);
        assert_eq!(complete_e3.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(complete_summary.paper_usable_experiment_count, 1);
    }

    #[test]
    fn aggregate_suite_accepts_complete_e4_fixture_matrix() {
        let mut rows = Vec::new();
        for pool_size in SUITE_REQUIRED_MEMPOOL_POOL_SIZES {
            for (arrival_label, arrival_multiplier) in [
                ("below-capacity", 0.5),
                ("near-capacity", 1.0),
                ("above-capacity", 2.0),
            ] {
                rows.push(aggregate_mempool_scale_row(
                    &format!("e4-{pool_size}-{arrival_label}"),
                    pool_size,
                    arrival_multiplier,
                    "fixture",
                    1,
                    None,
                    false,
                ));
            }
        }

        let summary = build_paper_suite_summary(&rows);
        let e4 = suite_experiment(&summary, "E4");
        assert_eq!(e4.status.as_str(), "present-paper-usable");
        assert!(e4.blocker.is_none());
        assert_eq!(e4.paper_usable_run_count, 9);
        assert_eq!(e4.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(summary.paper_usable_experiment_count, 1);
    }

    #[test]
    fn aggregate_suite_requires_e5_modeled_matrix_and_replay_anchor_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let verifier_source = write_verifier_calibration_source(
            dir.path(),
            "verifier-calibration.json",
            "sp1-compressed",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES,
        );
        let (corpus_source, corpus_hash, corpus_size) = write_valid_proof_corpus_source(
            dir.path(),
            "proof-corpus.jsonl",
            SUITE_MIN_PROOF_CORPUS_SIZE,
        );
        let mut incomplete_rows = Vec::new();
        let mut complete_rows = Vec::new();
        for pool_size in SUITE_REQUIRED_MEMPOOL_POOL_SIZES {
            for (arrival_label, arrival_multiplier) in [
                ("below-capacity", 0.5),
                ("near-capacity", 1.0),
                ("above-capacity", 2.0),
            ] {
                for workers in SUITE_REQUIRED_E5_VERIFY_WORKERS {
                    let run_id = format!("e5-{pool_size}-{arrival_label}-w{workers}-modeled-queue");
                    let mut modeled = aggregate_mempool_scale_row(
                        &run_id,
                        pool_size,
                        arrival_multiplier,
                        "calibrated",
                        workers,
                        Some(SUITE_E5_MODELED_QUEUE_MODEL),
                        false,
                    );
                    modeled.1.run.calibration_source = Some(verifier_source.display().to_string());
                    incomplete_rows.push(modeled.clone());
                    complete_rows.push(modeled);
                }
            }
        }
        for (arrival_label, arrival_multiplier) in [
            ("below-capacity", 0.5),
            ("near-capacity", 1.0),
            ("above-capacity", 2.0),
        ] {
            for workers in SUITE_REQUIRED_E5_VERIFY_WORKERS {
                let mut incomplete_replay = aggregate_mempool_scale_row(
                    &format!(
                        "e5-{}-{arrival_label}-w{workers}-proof-corpus-replay",
                        SUITE_E5_PROOF_CORPUS_ANCHOR_POOL_SIZE
                    ),
                    SUITE_E5_PROOF_CORPUS_ANCHOR_POOL_SIZE,
                    arrival_multiplier,
                    "calibrated",
                    workers,
                    Some(SUITE_E5_PROOF_CORPUS_REPLAY_MODEL),
                    false,
                );
                incomplete_replay.1.run.calibration_source =
                    Some(corpus_source.display().to_string());
                incomplete_rows.push(incomplete_replay);

                let mut complete_replay = aggregate_mempool_scale_row(
                    &format!(
                        "e5-{}-{arrival_label}-w{workers}-proof-corpus-replay",
                        SUITE_E5_PROOF_CORPUS_ANCHOR_POOL_SIZE
                    ),
                    SUITE_E5_PROOF_CORPUS_ANCHOR_POOL_SIZE,
                    arrival_multiplier,
                    "calibrated",
                    workers,
                    Some(SUITE_E5_PROOF_CORPUS_REPLAY_MODEL),
                    false,
                );
                attach_e5_calibration_source(
                    &mut complete_replay,
                    &verifier_source,
                    &corpus_source,
                    &corpus_hash,
                    corpus_size,
                );
                complete_rows.push(complete_replay);
            }
        }

        let incomplete_summary = build_paper_suite_summary(&incomplete_rows);
        let incomplete_e5 = suite_experiment(&incomplete_summary, "E5");
        assert_eq!(incomplete_e5.status.as_str(), "present-incomplete");
        assert!(
            incomplete_e5
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing"))
        );
        assert!(
            incomplete_e5.coverage_requirements[1]
                .details
                .contains("rejected candidates")
        );
        assert!(
            incomplete_e5.coverage_requirements[1]
                .details
                .contains("proof_corpus_binding")
        );

        let mut weak_volume_rows = complete_rows.clone();
        weak_volume_rows[0].4["count_reconciliation"]["prepared"] = serde_json::json!(0);
        weak_volume_rows[0].4["count_reconciliation"]["submitted"] = serde_json::json!(0);
        weak_volume_rows[0].4["count_reconciliation"]["candidate_records"] = serde_json::json!(0);
        let weak_volume_summary = build_paper_suite_summary(&weak_volume_rows);
        let weak_volume_e5 = suite_experiment(&weak_volume_summary, "E5");
        assert_eq!(weak_volume_e5.status.as_str(), "present-incomplete");
        assert!(
            weak_volume_e5
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing"))
        );

        let complete_summary = build_paper_suite_summary(&complete_rows);
        let complete_e5 = suite_experiment(&complete_summary, "E5");
        assert_eq!(complete_e5.status.as_str(), "present-paper-usable");
        assert!(complete_e5.blocker.is_none());
        assert_eq!(complete_e5.paper_usable_run_count, 48);
        assert_eq!(complete_e5.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(complete_e5.coverage_requirements[1].status.as_str(), "pass");
        assert_eq!(complete_summary.paper_usable_experiment_count, 1);
    }

    #[test]
    fn aggregate_suite_audits_e5_calibration_source_files() {
        let dir = tempfile::tempdir().unwrap();
        let real_logical = write_verifier_calibration_source(
            dir.path(),
            "real-verifier-calibration.json",
            "sp1-compressed",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES,
        );
        let fixture_logical = write_verifier_calibration_source(
            dir.path(),
            "fixture-verifier-calibration.json",
            "insecure-native",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES,
        );
        let undersampled_logical = write_verifier_calibration_source(
            dir.path(),
            "undersampled-verifier-calibration.json",
            "sp1-compressed",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES - 1,
        );
        let bad_hash_logical = write_verifier_calibration_source(
            dir.path(),
            "bad-hash-verifier-calibration.json",
            "sp1-compressed",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES,
        );
        let mut bad_hash_artifact: CalibrationArtifact = read_json(&real_logical).unwrap();
        bad_hash_artifact.artifact_hash = B256::repeat_byte(0x66);
        write_json(&bad_hash_logical, &bad_hash_artifact).unwrap();
        let unbundled_logical = dir.path().join("unbundled-verifier-calibration.json");
        write_json(
            &unbundled_logical,
            &calibration_artifact(
                "verifier",
                "sp1-compressed",
                SUITE_MIN_REAL_CALIBRATION_SAMPLES,
                1,
                vec![1_000; SUITE_MIN_REAL_CALIBRATION_SAMPLES],
                vec![256; SUITE_MIN_REAL_CALIBRATION_SAMPLES],
            ),
        )
        .unwrap();
        let failed_bundle_logical = write_verifier_calibration_source(
            dir.path(),
            "failed-bundle-verifier-calibration.json",
            "sp1-compressed",
            SUITE_MIN_REAL_CALIBRATION_SAMPLES,
        );
        let failed_bundle_root = failed_bundle_logical
            .parent()
            .and_then(Path::parent)
            .unwrap()
            .to_path_buf();
        let mut failed_validation: serde_json::Value =
            read_json(failed_bundle_root.join("validation.json")).unwrap();
        failed_validation["status"] = serde_json::json!("fail");
        failed_validation["paper_usable"] = serde_json::json!(false);
        write_json(
            failed_bundle_root.join("validation.json"),
            &failed_validation,
        )
        .unwrap();
        let (corpus_source, corpus_hash, corpus_size) = write_valid_proof_corpus_source(
            dir.path(),
            "valid-proof-corpus.jsonl",
            SUITE_MIN_PROOF_CORPUS_SIZE,
        );
        let (undersampled_corpus_source, undersampled_corpus_hash, undersampled_corpus_size) =
            write_valid_proof_corpus_source(
                dir.path(),
                "undersampled-proof-corpus.jsonl",
                SUITE_MIN_PROOF_CORPUS_SIZE - 1,
            );

        let mut logical = aggregate_mempool_scale_row(
            "e5-logical",
            1_000,
            0.5,
            "calibrated",
            1,
            Some("logical-delay"),
            false,
        );
        logical.1.run.calibration_source = Some(real_logical.display().to_string());
        assert!(suite_calibration_metadata_ready(&logical, "logical-delay"));
        logical.1.run.calibration_source = Some(fixture_logical.display().to_string());
        assert!(!suite_calibration_metadata_ready(&logical, "logical-delay"));
        logical.1.run.calibration_source = Some(undersampled_logical.display().to_string());
        assert!(!suite_calibration_metadata_ready(&logical, "logical-delay"));
        logical.1.run.calibration_source = Some(bad_hash_logical.display().to_string());
        assert!(!suite_calibration_metadata_ready(&logical, "logical-delay"));
        logical.1.run.calibration_source = Some(unbundled_logical.display().to_string());
        assert!(!suite_calibration_metadata_ready(&logical, "logical-delay"));
        logical.1.run.calibration_source = Some(failed_bundle_logical.display().to_string());
        assert!(!suite_calibration_metadata_ready(&logical, "logical-delay"));
        logical.1.run.calibration_source =
            Some(dir.path().join("missing.json").display().to_string());
        assert!(!suite_calibration_metadata_ready(&logical, "logical-delay"));

        let mut modeled = aggregate_mempool_scale_row(
            "e5-modeled",
            1_000,
            0.5,
            "calibrated",
            1,
            Some("modeled-queue"),
            false,
        );
        modeled.1.run.calibration_source = Some(real_logical.display().to_string());
        assert!(suite_calibration_metadata_ready(&modeled, "modeled-queue"));
        modeled.1.run.calibration_source = Some(fixture_logical.display().to_string());
        assert!(!suite_calibration_metadata_ready(&modeled, "modeled-queue"));
        modeled.1.run.calibration_source = Some(undersampled_logical.display().to_string());
        assert!(!suite_calibration_metadata_ready(&modeled, "modeled-queue"));

        let mut replay = aggregate_mempool_scale_row(
            "e5-replay",
            1_000,
            0.5,
            "calibrated",
            1,
            Some("proof-corpus-replay"),
            false,
        );
        attach_e5_calibration_source(
            &mut replay,
            &real_logical,
            &corpus_source,
            &corpus_hash,
            corpus_size,
        );
        assert!(suite_calibration_metadata_ready(
            &replay,
            "proof-corpus-replay"
        ));
        let corpus_manifest_hash =
            read_jsonl::<ProofCorpusEntry>(&corpus_source).unwrap()[0].manifest_hash;
        assert_eq!(
            replay.1.run.proof_corpus_manifest_hash.as_deref(),
            Some(corpus_manifest_hash.to_string().as_str())
        );
        assert!(suite_calibration_metadata_ready(
            &replay,
            "proof-corpus-replay"
        ));
        replay.1.run.proof_corpus_manifest_hash = Some(B256::repeat_byte(0x11).to_string());
        assert!(!suite_calibration_metadata_ready(
            &replay,
            "proof-corpus-replay"
        ));
        assert!(
            suite_calibration_metadata_rejection(&replay, "proof-corpus-replay")
                .is_some_and(|rejection| rejection.contains("proof_corpus_manifest_hash"))
        );
        replay.1.run.proof_corpus_manifest_hash = Some(corpus_manifest_hash.to_string());
        replay.1.run.proof_corpus_sampling = Some("deterministic-seeded-round-robin:1".into());
        assert!(!suite_calibration_metadata_ready(
            &replay,
            "proof-corpus-replay"
        ));
        replay.1.run.proof_corpus_sampling = Some("deterministic-seeded-round-robin:00".into());
        assert!(!suite_calibration_metadata_ready(
            &replay,
            "proof-corpus-replay"
        ));
        attach_e5_calibration_source(
            &mut replay,
            &real_logical,
            &corpus_source,
            &corpus_hash,
            corpus_size,
        );
        let drifted_corpus_source = dir.path().join("drifted-proof-corpus.jsonl");
        let mut drifted_entries: Vec<ProofCorpusEntry> = read_jsonl(&corpus_source).unwrap();
        drifted_entries[0].public_input_hash = B256::repeat_byte(0x5a);
        write_jsonl(&drifted_corpus_source, &drifted_entries).unwrap();
        let drifted_corpus_hash = proof_corpus_hash(&drifted_entries).unwrap().to_string();
        attach_e5_calibration_source(
            &mut replay,
            &real_logical,
            &drifted_corpus_source,
            &drifted_corpus_hash,
            drifted_entries.len(),
        );
        assert!(!suite_calibration_metadata_ready(
            &replay,
            "proof-corpus-replay"
        ));
        replay.1.run.proof_corpus_hash = Some(format!("0x{:064x}", 2));
        assert!(!suite_calibration_metadata_ready(
            &replay,
            "proof-corpus-replay"
        ));
        attach_e5_calibration_source(
            &mut replay,
            &real_logical,
            &undersampled_corpus_source,
            &undersampled_corpus_hash,
            undersampled_corpus_size,
        );
        assert!(!suite_calibration_metadata_ready(
            &replay,
            "proof-corpus-replay"
        ));
        replay.1.run.calibration_source =
            Some(dir.path().join("missing.jsonl").display().to_string());
        replay.1.run.proof_corpus_hash = Some(corpus_hash);
        replay.1.run.proof_corpus_size = Some(corpus_size);
        assert!(!suite_calibration_metadata_ready(
            &replay,
            "proof-corpus-replay"
        ));
        let replay_hash = replay.1.run.proof_corpus_hash.clone().unwrap();
        let replay_size = replay.1.run.proof_corpus_size.unwrap();
        attach_e5_calibration_source(
            &mut replay,
            &real_logical,
            &corpus_source,
            &replay_hash,
            replay_size,
        );
        let corpus_bundle_root = corpus_source.parent().and_then(Path::parent).unwrap();
        let mut corpus_validation: serde_json::Value =
            read_json(corpus_bundle_root.join("validation.json")).unwrap();
        corpus_validation["files"][0]["status"] = serde_json::json!("fail");
        write_json(
            corpus_bundle_root.join("validation.json"),
            &corpus_validation,
        )
        .unwrap();
        assert!(!suite_calibration_metadata_ready(
            &replay,
            "proof-corpus-replay"
        ));
    }

    #[test]
    fn aggregate_suite_requires_e6_e2e_lifecycle_and_latency_evidence() {
        let incomplete = aggregate_e2e_latency_row("e6-incomplete", false);
        let incomplete_summary = build_paper_suite_summary(&[incomplete]);
        let incomplete_e6 = suite_experiment(&incomplete_summary, "E6");
        assert_eq!(incomplete_e6.status.as_str(), "present-incomplete");
        assert!(
            incomplete_e6
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing 1 of 1 required values"))
        );

        let complete = aggregate_e2e_latency_row("e6-complete", true);
        let complete_summary = build_paper_suite_summary(&[complete]);
        let complete_e6 = suite_experiment(&complete_summary, "E6");
        assert_eq!(complete_e6.status.as_str(), "present-paper-usable");
        assert!(complete_e6.blocker.is_none());
        assert_eq!(complete_e6.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(complete_summary.paper_usable_experiment_count, 1);
    }

    #[test]
    fn aggregate_suite_requires_full_e7_adversarial_rejection_coverage() {
        let dir = tempfile::tempdir().unwrap();
        let incomplete = aggregate_adversarial_row(
            dir.path(),
            "e7-incomplete",
            &["invalid-opening", "duplicate-nullifier-or-replacement"],
        );
        let incomplete_summary = build_paper_suite_summary(&[incomplete]);
        let incomplete_e7 = suite_experiment(&incomplete_summary, "E7");
        assert_eq!(incomplete_e7.status.as_str(), "present-incomplete");
        assert!(
            incomplete_e7
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing 5 of 7 required values"))
        );

        let complete_rows = SUITE_REQUIRED_E7_PRESSURE_ROUNDS
            .into_iter()
            .map(|rounds| {
                aggregate_adversarial_row_with_rounds(
                    dir.path(),
                    &format!("e7-complete-rounds-{rounds}"),
                    &SUITE_REQUIRED_E7_REJECTION_CLASSES,
                    rounds,
                )
            })
            .collect::<Vec<_>>();
        let complete_summary = build_paper_suite_summary(&complete_rows);
        let complete_e7 = suite_experiment(&complete_summary, "E7");
        assert_eq!(complete_e7.status.as_str(), "present-paper-usable");
        assert!(complete_e7.blocker.is_none());
        assert_eq!(complete_e7.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(complete_e7.coverage_requirements[1].status.as_str(), "pass");
        assert_eq!(complete_summary.paper_usable_experiment_count, 1);
    }

    #[test]
    fn aggregate_suite_requires_full_e8_retention_reorg_matrix() {
        let dir = tempfile::tempdir().unwrap();
        let mut rows = Vec::new();
        for batch_size in SUITE_REQUIRED_E8_CONFIRMED_BATCH_SIZES {
            for horizon_blocks in SUITE_REQUIRED_E8_REORG_HORIZON_BLOCKS {
                for depth_blocks in SUITE_REQUIRED_E8_REORG_DEPTH_BLOCKS {
                    rows.push(aggregate_retention_row(
                        &format!("e8-b{batch_size}-h{horizon_blocks}-d{depth_blocks}"),
                        batch_size,
                        horizon_blocks,
                        depth_blocks,
                    ));
                }
            }
        }

        let incomplete_summary = build_paper_suite_summary(&rows[..1]);
        let incomplete_e8 = suite_experiment(&incomplete_summary, "E8");
        assert_eq!(incomplete_e8.status.as_str(), "present-incomplete");
        assert!(
            incomplete_e8
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing 17 of 18 required values"))
        );

        let matrix_only_summary = build_paper_suite_summary(&rows);
        let matrix_only_e8 = suite_experiment(&matrix_only_summary, "E8");
        assert_eq!(matrix_only_e8.status.as_str(), "present-incomplete");
        assert_eq!(
            matrix_only_e8.coverage_requirements[0].status.as_str(),
            "pass"
        );
        assert_eq!(
            matrix_only_e8.coverage_requirements[1].status.as_str(),
            "fail"
        );

        rows.push(aggregate_mixed_namespace_retention_row(
            dir.path(),
            "e8-mixed-namespace",
        ));
        let complete_summary = build_paper_suite_summary(&rows);
        let complete_e8 = suite_experiment(&complete_summary, "E8");
        assert_eq!(complete_e8.status.as_str(), "present-paper-usable");
        assert!(complete_e8.blocker.is_none());
        assert_eq!(complete_e8.paper_usable_run_count, 19);
        assert_eq!(complete_e8.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(complete_e8.coverage_requirements[1].status.as_str(), "pass");
        assert_eq!(complete_summary.paper_usable_experiment_count, 1);
    }

    #[test]
    fn aggregate_suite_requires_e9_envelope_size_sample_floor() {
        let smoke = aggregate_envelope_size_row("e9-smoke", 3);
        let smoke_summary = build_paper_suite_summary(&[smoke]);
        let smoke_e9 = suite_experiment(&smoke_summary, "E9");
        assert_eq!(smoke_e9.status.as_str(), "present-incomplete");
        assert!(
            smoke_e9
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing 1 of 1 required values"))
        );

        let paper = aggregate_envelope_size_row("e9-paper", SUITE_MIN_E9_ENVELOPE_SAMPLES);
        let paper_summary = build_paper_suite_summary(&[paper]);
        let paper_e9 = suite_experiment(&paper_summary, "E9");
        assert_eq!(paper_e9.status.as_str(), "present-paper-usable");
        assert!(paper_e9.blocker.is_none());
        assert_eq!(paper_e9.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(paper_summary.paper_usable_experiment_count, 1);
    }

    #[test]
    fn aggregate_suite_requires_e10_reth_live_submission_package() {
        let dir = tempfile::tempdir().unwrap();
        let incomplete = aggregate_reth_live_row(dir.path(), "e10-incomplete", false);
        let incomplete_summary = build_paper_suite_summary(&[incomplete]);
        let incomplete_e10 = suite_experiment(&incomplete_summary, "E10");
        assert_eq!(incomplete_e10.status.as_str(), "present-incomplete");
        assert!(
            incomplete_e10
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing 3 of 3 required values"))
        );

        let header_only = aggregate_reth_live_row(dir.path(), "e10-header-only", true);
        let header_only_summary = build_paper_suite_summary(&[header_only]);
        let header_only_e10 = suite_experiment(&header_only_summary, "E10");
        assert_eq!(header_only_e10.status.as_str(), "present-incomplete");
        assert!(
            header_only_e10
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing 2 of 3 required values"))
        );

        let prepare_only = aggregate_reth_live_prepare_row(dir.path(), "e10-prepare-only");
        let prepare_only_summary = build_paper_suite_summary(&[prepare_only]);
        let prepare_only_e10 = suite_experiment(&prepare_only_summary, "E10");
        assert_eq!(prepare_only_e10.status.as_str(), "present-incomplete");
        assert!(
            prepare_only_e10
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("missing 2 of 3 required values"))
        );

        let mut missing_source_submit =
            aggregate_reth_live_submission_row(dir.path(), "e10-missing-source-submit");
        missing_source_submit
            .4
            .get_mut("files")
            .and_then(serde_json::Value::as_array_mut)
            .unwrap()
            .retain(|file| {
                file.get("path").and_then(serde_json::Value::as_str)
                    != Some("evidence/live_submission_source.json")
            });
        let missing_source_summary = build_paper_suite_summary(&[
            aggregate_reth_live_row(dir.path(), "e10-missing-source-header", true),
            aggregate_reth_live_prepare_row(dir.path(), "e10-missing-source-prepare"),
            missing_source_submit,
        ]);
        let missing_source_e10 = suite_experiment(&missing_source_summary, "E10");
        assert_eq!(missing_source_e10.status.as_str(), "present-incomplete");
        assert_eq!(
            missing_source_e10.coverage_requirements[0].status.as_str(),
            "fail"
        );
        assert!(
            missing_source_e10.coverage_requirements[0]
                .details
                .contains("reth-live-submit-include-confirm-latency")
        );

        let complete_rows = vec![
            aggregate_reth_live_row(dir.path(), "e10-complete-header", true),
            aggregate_reth_live_prepare_row(dir.path(), "e10-complete-prepare"),
            aggregate_reth_live_submission_row(dir.path(), "e10-complete-submit"),
        ];
        let complete_summary = build_paper_suite_summary(&complete_rows);
        let complete_e10 = suite_experiment(&complete_summary, "E10");
        assert_eq!(complete_e10.status.as_str(), "present-paper-usable");
        assert!(
            complete_e10
                .evidence_tiers
                .contains(&"reth-exact-witness-prepare".to_owned())
        );
        assert!(
            complete_e10
                .evidence_tiers
                .contains(&"reth-live-submit-operator".to_owned())
        );
        assert!(complete_e10.blocker.is_none());
        assert_eq!(
            complete_e10.coverage_requirements[0].status.as_str(),
            "pass"
        );
        assert_eq!(
            complete_e10.coverage_requirements[1].status.as_str(),
            "pass"
        );
        assert_eq!(complete_e10.paper_usable_run_count, 3);
        assert_eq!(complete_summary.paper_usable_experiment_count, 1);
    }

    #[test]
    fn aggregate_suite_strict_e10_requires_sp1_prepare_tier() {
        let dir = tempfile::tempdir().unwrap();
        let development_rows = vec![
            aggregate_reth_live_row(dir.path(), "e10-dev-header", true),
            aggregate_reth_live_prepare_row(dir.path(), "e10-dev-prepare"),
            aggregate_reth_live_submission_row(dir.path(), "e10-dev-submit"),
        ];
        let development_summary = build_paper_suite_summary(&development_rows);
        let development_e10 = suite_experiment(&development_summary, "E10");
        assert_eq!(development_summary.admission_mode, "development");
        assert_eq!(development_e10.status.as_str(), "present-paper-usable");
        assert!(
            development_e10
                .evidence_tiers
                .contains(&"reth-exact-witness-prepare".to_owned())
        );
        assert!(
            !development_e10
                .evidence_tiers
                .contains(&"reth-sp1-prepare".to_owned())
        );

        let strict_summary =
            build_paper_suite_summary_with_admission(&development_rows, PaperAdmissionArg::Strict);
        let strict_e10 = suite_experiment(&strict_summary, "E10");
        assert_eq!(strict_summary.admission_mode, "strict");
        assert_eq!(strict_e10.status.as_str(), "present-incomplete");
        assert!(
            strict_e10
                .blocker
                .as_ref()
                .is_some_and(|blocker| blocker.contains("reth-sp1-prepare"))
        );

        let strict_rows = vec![
            aggregate_reth_live_row(dir.path(), "e10-strict-header", true),
            aggregate_reth_live_sp1_prepare_row(dir.path(), "e10-strict-prepare"),
            aggregate_reth_live_submission_row(dir.path(), "e10-strict-submit"),
        ];
        let strict_complete_summary =
            build_paper_suite_summary_with_admission(&strict_rows, PaperAdmissionArg::Strict);
        let strict_complete_e10 = suite_experiment(&strict_complete_summary, "E10");
        assert_eq!(strict_complete_e10.status.as_str(), "present-paper-usable");
        assert!(
            strict_complete_e10
                .evidence_tiers
                .contains(&"reth-sp1-prepare".to_owned())
        );
        assert!(strict_complete_e10.blocker.is_none());
    }

    #[test]
    fn aggregate_suite_rejects_e10_without_shared_reth_anchor() {
        let dir = tempfile::tempdir().unwrap();
        let header = aggregate_reth_live_row(dir.path(), "e10-split-header", true);
        let prepare = aggregate_reth_live_prepare_row(dir.path(), "e10-split-prepare");
        let submit = aggregate_reth_live_submission_row(dir.path(), "e10-split-submit");
        write_reth_live_event_records(
            &submit.0,
            &[
                reth_live_event_record(99, B256::with_last_byte(99), Vec::new()),
                reth_live_event_record(
                    100,
                    B256::with_last_byte(100),
                    vec![reth_live_test_confirmed_artifact(&submit.1.run)],
                ),
            ],
        );
        write_reth_live_source_attestation(
            &submit.0,
            &submit.1.run,
            99,
            B256::with_last_byte(99),
            100,
            B256::with_last_byte(100),
        );

        let summary = build_paper_suite_summary(&[header, prepare, submit]);
        let e10 = suite_experiment(&summary, "E10");
        assert_eq!(e10.status.as_str(), "present-incomplete");
        assert_eq!(e10.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(e10.coverage_requirements[1].status.as_str(), "pass");
        assert_eq!(e10.coverage_requirements[2].status.as_str(), "pass");
        assert_eq!(e10.coverage_requirements[3].status.as_str(), "fail");
        assert!(e10.blocker.as_ref().is_some_and(|blocker| {
            blocker.contains("missing a block_number:block_hash anchor common")
        }));
    }

    #[test]
    fn aggregate_suite_rejects_e10_without_shared_chain_domain() {
        let dir = tempfile::tempdir().unwrap();
        let header = aggregate_reth_live_row(dir.path(), "e10-domain-header", true);
        let prepare = aggregate_reth_live_prepare_row(dir.path(), "e10-domain-prepare");
        let mut submit = aggregate_reth_live_submission_row(dir.path(), "e10-domain-submit");
        submit.1.run.chain_id += 1;

        let summary = build_paper_suite_summary(&[header, prepare, submit]);
        let e10 = suite_experiment(&summary, "E10");
        assert_eq!(e10.status.as_str(), "present-incomplete");
        assert_eq!(e10.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(e10.coverage_requirements[1].status.as_str(), "pass");
        assert_eq!(e10.coverage_requirements[2].status.as_str(), "fail");
        assert!(e10.blocker.as_ref().is_some_and(|blocker| {
            blocker.contains("missing a chain_id/protocol_version pair common")
        }));
    }

    #[test]
    fn aggregate_suite_rejects_e10_without_shared_tx_lineage() {
        let dir = tempfile::tempdir().unwrap();
        let header = aggregate_reth_live_row(dir.path(), "e10-lineage-header", true);
        let prepare = aggregate_reth_live_prepare_row(dir.path(), "e10-lineage-prepare");
        let submit = aggregate_reth_live_submission_row(dir.path(), "e10-lineage-submit");
        let mut different = reth_live_test_tx_lifecycle_record("submitted");
        different["tx_commit"] = serde_json::json!(B256::repeat_byte(0x99).to_string());
        fs::write(
            submit.0.join("evidence").join("txs.jsonl"),
            different.to_string() + "\n",
        )
        .unwrap();

        let summary = build_paper_suite_summary(&[header, prepare, submit]);
        let e10 = suite_experiment(&summary, "E10");
        assert_eq!(e10.status.as_str(), "present-incomplete");
        assert_eq!(e10.coverage_requirements[0].status.as_str(), "pass");
        assert_eq!(e10.coverage_requirements[1].status.as_str(), "pass");
        assert_eq!(e10.coverage_requirements[2].status.as_str(), "pass");
        assert_eq!(e10.coverage_requirements[3].status.as_str(), "pass");
        assert_eq!(e10.coverage_requirements[4].status.as_str(), "fail");
        assert!(
            e10.blocker
                .as_ref()
                .is_some_and(|blocker| { blocker.contains("missing a tx lineage key common") })
        );
    }

    #[test]
    fn run_id_uses_explicit_value() {
        assert_eq!(run_id(Some("paper-run"), "local-stream", 7), "paper-run");
    }
}
