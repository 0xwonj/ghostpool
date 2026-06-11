# GhostPool Harness Runtime Architecture

Status: source-of-truth architecture for the replacement paper harness.

This document supersedes the earlier minimal harness framing where the
admission path could be reduced to closed-form synthetic metrics. The harness
must stay lean, but it must not skip the protocol runtime shape. Synthetic
environments are allowed. Synthetic formulas that replace protocol execution
are not.

The goal is a reusable experimental runtime that can produce paper datasets and
figure inputs while remaining easy to inspect and modify.

## Design Thesis

The harness is a small protocol runtime plus trace reducers.

```text
config
  -> run plan
  -> environment
  -> workload events
  -> input source
  -> client/prover path
  -> mempool admission runtime
  -> builder and chain progression
  -> runtime trace
  -> metrics reducers
  -> figure inputs
```

Paper measurements are recipes over this shared runtime. They are not separate
experiment-specific execution paths.

The harness should remove audit and claim-certification machinery. It should
not remove the actual shape of GhostPool execution.

## Core Rules

- `RunPlan` is the executable unit.
- An environment provides chain, anchor, witness, and block progression.
- A workload produces scheduled events, not final metrics.
- An input source materializes submissions, not counts.
- The client path prepares envelopes through `ghostpool-client` whenever the run
  represents admission behavior.
- The admission runtime uses `ghostpool-mempool::GhostPool`.
- Builder selection reads encrypted inclusion candidates from the pool.
- Chain progression applies block events and confirmed nullifier artifacts.
- Metrics are derived from runtime traces.
- Figure inputs are a thin projection over metric datasets.
- Active paper results come from real protocol execution or direct prover and
  verifier work over generated proof corpora. Static/imported rows are reference
  material only, not active harness outputs.

## Non-Goals

The harness must not become the old evaluation control plane again.

Do not implement:

- claim certification;
- paper-usable promotion;
- completion audits;
- readiness reports;
- aggregate admission gates;
- provenance hash registries;
- schema registries for every artifact;
- numbered paper experiment IDs as core architecture;
- runtime-free formulas for admission, invalid workload, nullifier conflict, or
  retention behavior.

Minimal failure checks are still needed:

- parse failures;
- missing input files;
- duplicate run IDs;
- unsupported component combinations;
- non-finite metric values;
- missing required figure columns;
- runtime failures.

These checks keep outputs usable. They do not decide whether a paper claim is
strong enough.

## Evidence Tiers

Every run must label its evidence tier.

### Local Synthetic Protocol Runtime

This is the default tier for paper harness development.

The chain state is synthetic, but execution uses the same protocol boundaries:

- local synthetic chain provider;
- exact account witness lookup;
- generated or recorded signed EIP-1559 inputs;
- GhostPool client preparation;
- selected prover backend;
- matching verifier backend;
- `GhostPool` admission;
- encrypted candidate selection;
- projected local blocks;
- confirmed nullifier artifacts;
- pruning and reorg events where the environment supports them.

This tier can support local systems claims about the prototype runtime. It must
not be described as live Ethereum txpool behavior.

### Recorded Replay Runtime

This tier replays recorded inputs through the same runtime shape.

Allowed replacements:

- recorded signed transactions instead of generated transactions;
- recorded anchors and chain events;
- recorded prepared envelopes;
- recorded proof corpus artifacts.

The runtime and metrics reducers should remain the same as local synthetic
where possible.

### Reth Or Devnet Runtime

This tier is optional and only supports claims when a concrete adapter exists.

It may replace:

- chain provider;
- witness provider;
- block event source;
- submitter path;
- live candidate source.

It must not be implied by local synthetic outputs.

## Component Graph

```text
RunPlan
  owns EnvironmentSpec
  owns WorkloadSpec
  owns InputSpec
  owns ProofSpec
  owns VerifierSpec
  owns BuilderSpec
  owns RuntimePathSpec
  owns MeasurementSpec[]

RuntimeFactory
  builds Environment
  builds WorkloadScheduler
  builds InputSource
  builds ClientFactory
  builds ProverProvider
  builds VerifierProvider
  builds AdmissionRuntime
  builds TraceRecorder

AdmissionRuntime
  consumes ScheduledEvent
  consumes SubmissionArtifact
  emits RuntimeEvent

MetricReducer
  consumes RuntimeTrace
  emits MetricRow

FigureInputWriter
  consumes MetricRow[]
  emits figure CSVs
```

The key design boundary is that only the runtime emits runtime events. Reducers
and figure writers must not invent runtime behavior.

## Configuration Schema

Human-authored config describes axes and intent. It is expanded into explicit
`RunPlan` rows before execution.

Example:

```toml
name = "admission-load"
seed = 0

[environment]
kind = "local-synthetic"
users = [1000, 10000]
history_depth = 8

[workload]
kind = "steady-arrivals"
arrival_model = "deterministic"
duration_blocks = 100
arrival_rate = [24, 48, 80]

[input]
kind = "generated-eip1559"
txs_per_user = 1

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
cost_source = "real-call"
workers = [1, 2, 4]

[builder]
kind = "local-builder"
policy = "fifo"
capacity = 48

[path]
kind = "admission-runtime"

[measure]
families = ["admission-load"]
```

The planner expands arrays into concrete `RunPlan` rows. The runner never has
to interpret matrix axes.

## RunPlan Schema

```rust
pub struct RunPlan {
    pub run_id: String,
    pub seed: u64,
    pub environment: EnvironmentSpec,
    pub workload: WorkloadSpec,
    pub input: InputSpec,
    pub proof: ProofSpec,
    pub verifier: VerifierSpec,
    pub builder: BuilderSpec,
    pub path: RuntimePathSpec,
    pub measurements: Vec<MeasurementSpec>,
    pub output: OutputSpec,
    pub dimensions: BTreeMap<String, String>,
}
```

Rules:

- `run_id` is stable and unique in the plan.
- Matrix axes are already expanded.
- `dimensions` records labels used by metrics and figure inputs.
- `path.kind` is a runtime path such as `admission-runtime`, not a paper
  measurement name.
- `measurements` select reducers over the runtime output.

## Trait Architecture

The following Rust-like traits define the intended boundaries. They are design
interfaces, not final exact code.

### Environment

```rust
#[async_trait]
pub trait Environment: Send {
    fn label(&self) -> &str;
    fn evidence_kind(&self) -> EvidenceKind;
    fn domain(&self) -> DomainBinding;
    fn chain_events(&mut self) -> HarnessResult<Box<dyn ChainEventSource>>;
    fn chain_view(&self) -> Arc<ChainView>;
    fn witness_provider(&self) -> Option<SharedWitnessProvider>;
    async fn append_block(
        &mut self,
        projection: BlockProjection,
    ) -> HarnessResult<Option<BlockAppendReceipt>>;
}
```

`LocalSyntheticEnvironment` should wrap existing local synthetic chain support.
`RecordedEnvironment` and `RethDevnetEnvironment` implement the same interface
when available.

### Workload Scheduler

```rust
pub trait WorkloadScheduler {
    fn label(&self) -> &str;
    fn events(&self) -> HarnessResult<Vec<ScheduledEvent>>;
}
```

Workload events are logical. They do not contain prepared envelopes.

```rust
pub struct ScheduledEvent {
    pub at: EventTime,
    pub sequence: u64,
    pub kind: WorkloadEventKind,
    pub tx_index: Option<u64>,
    pub user_index: Option<u64>,
    pub block_index: Option<u64>,
}

pub enum WorkloadEventKind {
    SubmitIntent,
    BlockTick,
    ReorgIntent,
    PruneIntent,
}
```

### Input Source

```rust
#[async_trait]
pub trait InputSource: Send {
    fn label(&self) -> &str;
    async fn materialize(
        &mut self,
        context: InputContext<'_>,
    ) -> HarnessResult<InputArtifact>;
}
```

Input artifacts represent what the runtime can submit or apply.

```rust
pub enum InputArtifact {
    SignedTransaction(SignedTxArtifact),
    PreparedEnvelope(PreparedEnvelopeArtifact),
    MutatedEnvelope(MutatedEnvelopeArtifact),
    PlaintextCompatibleArtifact(PlaintextCompatibleArtifact),
    Noop(InputSkipReason),
}
```

Generated and recorded inputs should share this boundary. Invalid workloads are
implemented as input mutation, not as metric formulas.

### Client Factory

```rust
#[async_trait]
pub trait ClientFactory: Send + Sync {
    async fn prepare(
        &self,
        request: ClientPrepareRequest,
    ) -> HarnessResult<PreparedEnvelopeArtifact>;
}
```

The default implementation uses `ghostpool-client::GhostPoolClient`.

### Prover Provider

```rust
pub trait ProverProvider: Send + Sync {
    fn label(&self) -> &str;
    fn manifest(&self) -> &ProofBackendManifest;
    fn prover(&self) -> Arc<dyn LeafProver<LeafWitness>>;
}
```

Supported providers:

- insecure native prover for fast local runtime runs;
- SP1 compressed prover for main paper zkVM integration evidence.

### Verifier Provider

```rust
pub trait VerifierProvider: Send + Sync {
    fn label(&self) -> &str;
    fn verifier(&self) -> Arc<dyn LeafVerifier>;
}
```

Wrappers may add:

- measured delay;
- modeled queueing;
- rejecting behavior for invalid-proof tests;
- queue measurement.

The wrapped verifier still sits inside the runtime. It should not be replaced by
a metric formula.

### Admission Runtime

```rust
#[async_trait]
pub trait AdmissionRuntime {
    async fn observe_chain_event(&mut self) -> HarnessResult<()>;
    async fn handle_event(&mut self, event: ScheduledEvent) -> HarnessResult<()>;
    fn finish(self: Box<Self>) -> HarnessResult<RuntimeTrace>;
}
```

The local implementation owns:

- environment;
- chain view;
- `ghostpool-mempool::GhostPool`;
- input source;
- client factory;
- prover provider;
- verifier provider;
- builder policy;
- trace recorder.

### Builder Policy

```rust
pub trait BuilderPolicy: Send {
    fn label(&self) -> &str;
    fn select(
        &self,
        candidates: &[EncryptedInclusionCandidate],
        capacity: usize,
    ) -> Vec<EncryptedInclusionCandidate>;
}
```

The default policy can be FIFO by candidate sequence. Other policies may be
added without changing measurements.

### Trace Recorder

```rust
pub trait TraceRecorder {
    fn record(&mut self, event: RuntimeEvent);
    fn finish(self) -> RuntimeTrace;
}
```

Runtime events are the raw source for metrics and demo tables.

## Runtime Trace Schema

`RuntimeTrace` is compact enough to inspect, but rich enough to derive all
paper measurements.

```rust
pub struct RuntimeTrace {
    pub run_id: String,
    pub evidence_kind: EvidenceKind,
    pub events: Vec<RuntimeEvent>,
}
```

Recommended event variants:

```rust
pub enum RuntimeEvent {
    ChainObserved(ChainObserved),
    SubmitIntent(SubmitIntent),
    InputPrepared(InputPrepared),
    ProofGenerated(ProofGenerated),
    Submitted(Submitted),
    Admitted(Admitted),
    Rejected(Rejected),
    CandidateSnapshot(CandidateSnapshot),
    CandidateSelected(CandidateSelected),
    BlockProjected(BlockProjected),
    Included(Included),
    ConfirmedNullifier(ConfirmedNullifier),
    Pruned(Pruned),
    ReorgApplied(ReorgApplied),
    PlaintextCompatibleObserved(PlaintextCompatibleObserved),
}
```

Required common fields:

```rust
pub struct EventHeader {
    pub run_id: String,
    pub time: EventTime,
    pub sequence: u64,
    pub block_number: Option<u64>,
    pub tx_index: Option<u64>,
    pub user_index: Option<u64>,
}
```

Important event payloads:

```rust
pub struct Submitted {
    pub header: EventHeader,
    pub nullifier: NullifierIndex,
    pub tx_commit: TxCommit,
    pub origin: String,
}

pub struct Admitted {
    pub header: EventHeader,
    pub nullifier: NullifierIndex,
    pub tx_commit: TxCommit,
    pub submit_sequence: u64,
}

pub struct Rejected {
    pub header: EventHeader,
    pub rejection_code: String,
    pub boundary: RejectionBoundary,
    pub nullifier: Option<NullifierIndex>,
    pub tx_commit: Option<TxCommit>,
}

pub enum RejectionBoundary {
    InputMaterialization,
    ClientPreparation,
    PreProofAdmission,
    ProofVerification,
    PostProofRecheck,
    CandidateRevalidation,
}
```

The rejection boundary is critical for invalid-workload robustness. It lets the
paper distinguish cheap deterministic rejection from proof-verifier rejection.

## Measurement Reducers

Metric reducers consume `RuntimeTrace`.

```rust
pub trait MetricReducer {
    fn family(&self) -> &'static str;
    fn reduce(&self, trace: &RuntimeTrace) -> HarnessResult<Vec<MetricRow>>;
}
```

Rules:

- Reducers may aggregate counts.
- Reducers may compute distributions from event timestamps.
- Reducers may compute backlog from event state snapshots.
- Reducers must not fabricate runtime events.
- Reducers must not model queueing or candidate selection independently of the
  runtime trace.

Metric row schema:

```rust
pub struct MetricRow {
    pub run_id: String,
    pub metric: String,
    pub value: f64,
    pub unit: String,
    pub dimensions: BTreeMap<String, String>,
}
```

Required dimensions:

- `metric_family`;
- `environment`;
- `evidence_kind`;
- `workload`;
- `input_source`;
- `proof`;
- `verifier`;
- `builder`;
- `path`.

## Figure Input Schema

Figure input writers consume metrics. They should fail if required metrics are
missing for a figure family.

```rust
pub trait FigureInputWriter {
    fn figure_name(&self) -> &'static str;
    fn required_metrics(&self) -> &'static [&'static str];
    fn write(&self, rows: &[MetricRow], output: &Path) -> HarnessResult<()>;
}
```

Rules:

- Missing required columns are errors.
- Empty cells are allowed only for explicitly optional metrics.
- Figure schemas are narrow and paper-facing.
- Trace files remain available for manual inspection.

## Workflow

### Planning

Input:

- human TOML config.

Output:

- `plan.json`.

Responsibilities:

- parse config;
- expand matrix axes;
- normalize component specs;
- generate unique run IDs;
- reject unsupported static combinations when obvious.

### Running

Input:

- `plan.json`.

Output:

- `manifest.json`;
- `trace.jsonl`;
- `metrics.csv`;
- `summary.json`.

Responsibilities:

- build runtime components;
- execute scheduled workload events;
- record runtime trace;
- reduce metrics;
- write outputs.

### Figure Inputs

Input:

- run root containing `metrics.csv`.

Output:

- figure-ready CSVs.

Responsibilities:

- select metric families;
- check required metrics;
- write stable CSVs for Python figure rendering.

### Reporting

Input:

- run root.

Output:

- `report.md`.

Responsibilities:

- summarize run metadata;
- list evidence tier;
- list generated artifacts;
- list metric families;
- show warnings from runtime components.

The report is not a paper-claim gate.

## Measurement Mapping

### Proof Cost

Runtime shape:

- generated proof corpus;
- selected prover backend.

Allowed paths:

- direct `proof-corpus-runtime` measurement over SP1 compressed proofs.

Output:

- proving latency distribution;
- proof size;
- public input size;
- failure count;
- backend identity.

### Verifier Throughput

Runtime shape:

- proof corpus;
- selected verifier backend;
- worker sweep.

Allowed paths:

- direct verifier replay over the corpus generated inside the same
  `proof-corpus-runtime` run.

Output:

- verify latency distribution;
- throughput;
- worker count;
- invocation count;
- error count.

### Admission Under Load

Runtime shape:

- local synthetic or recorded environment;
- workload events;
- generated or recorded input source;
- client preparation;
- selected prover;
- selected verifier;
- `GhostPool` admission;
- encrypted candidate selection;
- block projection;
- confirmed nullifier artifacts.

Output comes from trace reducers:

- submitted, admitted, rejected, selected, included, confirmed counts;
- throughput;
- backlog over time;
- pool size over time;
- inclusion delay distribution;

Do not compute these from closed-form queue formulas.

### Invalid Workload Robustness

Runtime shape:

- valid baseline traffic;
- invalid input source or mutation layer;
- actual runtime submission.

Invalid classes:

- malformed envelope;
- stale anchor;
- duplicate nullifier;
- invalid proof;
- underpriced public metadata;
- insufficient replacement bump;
- confirmed nullifier resubmission.

Output:

- rejection count by class;
- rejection boundary;
- valid latency under attack;
- builder-visible candidate pollution;
- proof-verifier work spent on invalid traffic.

### Bandwidth Overhead

Runtime shape:

- prepared envelopes from admission traces or generated proof corpus artifacts.

Output:

- envelope bytes;
- ciphertext bytes;
- public input bytes;
- proof bytes;
- builder-visible candidate bytes;
- confirmed nullifier artifact bytes.

### Appendix Trace Outputs

These are still runtime-derived where possible.

Required outputs:

- same-slot nullifier conflict trace;
- retention, pruning, and reorg trace;

Boundary and adapter visibility tables belong in documentation or paper prose,
not as active harness experiments. Nullifier and retention outputs should be
runtime traces, not aggregate formulas.

## Design Patterns

### Ports And Adapters

Traits define ports. Concrete environments and input sources are adapters.

This keeps generated local inputs, recorded inputs, and devnet inputs
interchangeable without rewriting measurement code.

### Event Sourcing

The runtime records facts as events. Metrics are projections over those events.

This makes figures debuggable: if a metric is surprising, inspect the trace.

### Thin Reducers

Reducers calculate counts, distributions, and table rows. They do not simulate
protocol behavior.

### Evidence Labels

Every row carries evidence labels so local synthetic, recorded replay, and
devnet records cannot be accidentally mixed in paper figures.

### Capability-Gated Adapters

Adapters expose capabilities. Unsupported combinations fail early.

Examples:

- Reth/devnet live submit requires a live submit adapter.
- Local synthetic block projection requires a projection-capable environment.
- Prepared-envelope input bypasses client preparation but must be labeled.

### Fixture As Backend, Not Runtime Replacement

Fixture proofs and insecure native proving are acceptable local backends. They
still pass through client preparation and mempool admission.

The fixture backend replaces cryptographic cost or soundness, not the runtime
path.

SP1 compressed is a real zkVM integration backend for harness evidence. It is
not the final admission-grade ZK claim; that claim is reserved for the future
Plonky3 backend.

## Expected Module Layout

```text
crates/harness/src/
  main.rs
  config.rs
  plan.rs
  error.rs
  dataset.rs
  report.rs
  runtime/
    mod.rs
    admission.rs
    trace.rs
    reducer.rs
  environment/
    mod.rs
    local_synthetic.rs
    recorded.rs
    reth_devnet.rs
  workload/
    mod.rs
    scheduler.rs
    generated.rs
    invalid.rs
  input/
    mod.rs
    generated_eip1559.rs
    recorded.rs
    mutation.rs
  client_path/
    mod.rs
  proof/
    mod.rs
  execution/
    admission_runtime.rs
    proof_corpus_runtime.rs
  figure_inputs.rs
```

The module names are suggestions. The ownership boundaries are the important
part.

## Implementation Acceptance

The architecture is implemented correctly when:

- admission-load runs through `GhostPool` admission;
- invalid-workload submits mutated or invalid artifacts to the runtime;
- nullifier conflict output records actual conflicting artifacts;
- retention/reorg output records actual chain or projection events;
- metrics are derived from trace events;
- figure-input generation fails on missing required metrics;
- local synthetic output is labeled as local synthetic;
- recorded and Reth/devnet tiers are represented as adapters, not special paper
  experiments;
- proof-cost and verifier-throughput rows come from direct corpus runtime work.

This is the intended replacement harness architecture.
