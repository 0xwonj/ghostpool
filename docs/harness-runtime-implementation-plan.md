# GhostPool Harness Runtime Implementation Plan

Status: implementation plan for the runtime-shaped replacement harness.

This plan implements
[`harness-runtime-architecture.md`](./harness-runtime-architecture.md). It keeps
the harness small, but restores the correct execution shape:

```text
workload events
  -> inputs
  -> client/prover
  -> mempool admission
  -> builder/block progression
  -> trace
  -> metrics
  -> figure inputs
```

The plan avoids claim certification and audit-heavy machinery. It also avoids
closed-form runtime substitutes for admission behavior.

## Objective

Build a reusable harness that can run the paper's required measurements through
realistic protocol-shaped components:

- explicit `RunPlan` rows;
- environment adapters;
- workload event schedulers;
- interchangeable input sources;
- client and prover path;
- verifier providers;
- `GhostPool` admission runtime;
- builder and chain progression;
- runtime trace output;
- metric reducers;
- figure-input CSVs.

The harness should make it easy to replace generated inputs with recorded
inputs, fixture proving with SP1 proving, local synthetic chain with recorded or
devnet chain sources, and direct verifier replay with future recorded-runtime
adapters.

## Current Problem To Correct

The current replacement harness has a useful CLI/config/dataset scaffold, but
the admission and invalid workload paths are not correct enough:

- admission-load is a queue formula in the measurement layer;
- invalid-workload is a count formula in the measurement layer;
- nullifier conflict is an aggregate count, not a concrete trace;
- retention/reorg is an aggregate formula, not a concrete trace;
- figure inputs allow missing metrics to become empty cells.

The fix is not to restore the old audit system. The fix is to implement the
runtime architecture in the new lean harness.

## Implementation Phases

Implement vertically. Do not finish every trait, adapter, and reducer in
isolation before seeing one runtime path work end to end.

The detailed sections below are dependency checklists. The actual work order is
the phases in this section.

### Phase 0: Contract Freeze

Goal:

Lock the minimum contracts needed by the first working runtime.

Implement only the pieces required for the first end-to-end target:

- `RunPlan` with environment, workload, input, proof, verifier, builder, path,
  and measurements;
- compact `RuntimeTrace` schema;
- `MetricRow` schema;
- dataset writers for `trace.jsonl`, `metrics.csv`, `summary.json`, and
  `manifest.json`;
- strict-enough figure-input writer for the first admission-load CSV.

Do not implement every environment, input source, verifier wrapper, or reducer
yet.

Exit criteria:

- config can expand one local synthetic admission runtime plan;
- output files have stable paths and stable base schemas;
- missing required figure metrics can fail explicitly.

### Phase 1: Local Synthetic Admission Runtime

Goal:

Prove the architecture with one real protocol-shaped admission run.

End-to-end target:

```text
generated EIP-1559 input
  -> GhostPoolClient prepare
  -> insecure native prover
  -> matching verifier
  -> GhostPool admission
  -> FIFO encrypted candidate selection
  -> projected local block
  -> runtime trace
  -> admission-load metrics
  -> figure input
```

Implement the minimum required subset of:

- local synthetic environment;
- generated EIP-1559 input source;
- client preparation path;
- insecure native prover provider;
- matching verifier provider;
- admission runtime;
- FIFO builder policy;
- admission-load reducer;
- admission-load figure input.

Exit criteria:

- at least one `admission-load` config runs through
  `ghostpool-mempool::GhostPool`;
- admitted, candidate-selected, included, and confirmed-nullifier events are
  trace records, not formulas;
- p50/p95 admission and inclusion metrics come from observed trace samples;
- replacing the input source or prover is visibly an adapter change, not a
  measurement rewrite.

### Phase 2: Invalid Workload And Rejection Boundaries

Goal:

Use the same runtime to measure invalid traffic.

Add:

- input mutation layer;
- invalid workload scheduler parameters;
- rejection boundary trace fields;
- invalid-workload reducer;
- invalid-workload figure input.

Required invalid classes:

- malformed envelope;
- stale anchor;
- duplicate nullifier;
- invalid proof;
- underpriced public metadata;
- insufficient replacement bump;
- confirmed nullifier resubmission.

Exit criteria:

- invalid artifacts are submitted to the runtime;
- rejection codes come from actual input, client, verifier, or mempool failures;
- builder-visible pollution is measured from candidates exposed by the pool;
- valid latency under attack is computed from valid traffic in the same trace.

### Phase 3: Small Runtime Traces

Goal:

Produce concrete paper demo traces from runtime facts.

Add:

- same-slot nullifier conflict trace;
- mixed encrypted/plaintext-compatible nullifier trace;
- retention, pruning, and reorg trace;
- valid-proof/bad-ciphertext opening trace (spec §10.3 required workload:
  submit a verified envelope whose ciphertext opens to a different payload,
  assert `opened_invalid_payload_commitment`; the archived harness carried
  this workload and the lean harness must not lose it);
- visibility boundary table;
- integration boundary table.

Exit criteria:

- nullifier conflict rows are per-attempt rows;
- plaintext-compatible rows identify both artifact paths and the shared
  namespace;
- retention/reorg rows come from chain or projection events;
- integration table distinguishes local synthetic, recorded, and Reth/devnet
  support without implying unsupported evidence.

### Phase 4: Measurement Breadth And Paper Outputs

Goal:

Complete the remaining measurement families and paper-facing outputs.

Add or align:

- bandwidth overhead from actual prepared envelopes or corpus artifacts;
- SP1 compressed proof provider as the main paper proof backend;
- proof cost direct measurement from SP1 compressed prover reports;
- verifier throughput replay over SP1 compressed proof artifacts generated in
  the same corpus run;
- strict figure schemas for every required figure input;
- concise report output.

Exit criteria:

- SP1 compressed has an end-to-end admission smoke run through
  `GhostPoolClient`, `Sp1LeafCpuProver`, `Sp1Verifier`, and `GhostPool`;
- verifier replay records corpus size, worker count, invocation count, and
  errors;
- bandwidth rows are based on actual serialized artifacts;
- figure inputs fail on missing required metrics.

### Phase 5: Optional Runtime Adapters

Goal:

Add broader evidence tiers only after the local synthetic runtime is correct.

Optional adapters:

- recorded replay environment;
- recorded signed transaction or prepared-envelope input;
- Reth/devnet chain and submit adapter;
- future Plonky3 prover provider for final admission-grade ZK claims.

Exit criteria:

- adapters reuse the same runtime and reducers where possible;
- evidence labels prevent accidental mixing with local synthetic results;
- unsupported capabilities fail early and clearly.

## Detailed Checklist: Document And Contract Cleanup

Goal:

Make the runtime-shaped architecture the source of truth.

Actions:

- keep `paper-required-measurements.md` as the required measurement set;
- make `harness-runtime-architecture.md` the architecture source of truth;
- make the phase order in this file the implementation source of truth;
- mark older minimal docs as superseded or compatibility references;
- keep `crates/harness-archive` as reference material only.

Acceptance:

- docs agree that admission behavior must use runtime traces;
- docs agree that metrics are reducers over traces;
- docs agree that proof-cost and verifier-throughput rows are direct corpus
  measurements, not imported benchmark rows.

## Detailed Checklist: Core Specs And RunPlan

Goal:

Normalize the plan schema around runtime components.

Files:

```text
crates/harness/src/config.rs
crates/harness/src/plan.rs
```

Types:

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

Config changes:

- add `[input]`;
- add `[verifier]`;
- add `[builder]`;
- rename path semantics to runtime path;
- keep measurements as reducer selection;
- remove measurement names from runtime dispatch where possible.

Acceptance:

- matrix expansion still produces explicit `RunPlan` rows;
- each row has all component specs;
- run IDs remain unique;
- unsupported static combinations produce clear errors.

## Detailed Checklist: Trace Schema And Dataset Writers

Goal:

Make traces the raw execution output.

Files:

```text
crates/harness/src/runtime/trace.rs
crates/harness/src/dataset.rs
crates/harness/src/metrics.rs
```

Trace outputs:

```text
trace.jsonl
metrics.csv
summary.json
manifest.json
```

Core event variants:

- chain observed;
- submit intent;
- input prepared;
- proof generated;
- submitted;
- admitted;
- rejected;
- candidate snapshot;
- candidate selected;
- block projected;
- included;
- confirmed nullifier;
- pruned;
- reorg applied;
- plaintext-compatible artifact observed.

Acceptance:

- trace writer is deterministic;
- metric writer rejects non-finite values;
- all metric rows carry evidence labels;
- reducers can be tested from synthetic trace fixtures without running the full
  runtime.

## Detailed Checklist: Environment Adapters

Goal:

Provide runtime-capable environment boundaries.

Files:

```text
crates/harness/src/environment/mod.rs
crates/harness/src/environment/local_synthetic.rs
crates/harness/src/environment/recorded.rs
crates/harness/src/environment/reth_devnet.rs
```

Initial implementation:

- `LocalSyntheticEnvironment` is real;
- `RecordedEnvironment` may be scaffolded with clear unsupported errors;
- `RethDevnetEnvironment` may be scaffolded with clear unsupported errors.

Local synthetic uses:

- `ghostpool-chain` local synthetic provider;
- account trie / account proof support;
- chain event source;
- block projection where needed.

Acceptance:

- local synthetic environment can emit initial chain events;
- chain view can select anchors;
- witness provider can return exact-anchor account witnesses;
- environment labels output `evidence_kind = local-synthetic-runtime`.

## Detailed Checklist: Input Sources

Goal:

Make generated, recorded, and invalid inputs interchangeable.

Files:

```text
crates/harness/src/input/mod.rs
crates/harness/src/input/generated_eip1559.rs
crates/harness/src/input/recorded.rs
crates/harness/src/input/mutation.rs
```

Input artifacts:

- signed transaction;
- prepared envelope;
- mutated envelope;
- plaintext-compatible nullifier artifact;
- skipped input.

Generated input uses:

- deterministic user signing scalars;
- `ghostpool-client::SignedEip1559TxBuilder`;
- exact-anchor nonce from the selected account state.

Mutation input supports:

- malformed envelope;
- stale anchor;
- duplicate nullifier;
- invalid proof;
- underpriced public metadata;
- insufficient replacement bump;
- confirmed nullifier resubmission.

Acceptance:

- valid generated input can become a signed transaction artifact;
- mutation input changes artifacts before submission, not after metrics;
- invalid classes are recorded as input labels and observed rejection outcomes.

## Detailed Checklist: Client, Prover, And Verifier Providers

Goal:

Route local runtime submissions through the real preparation and verification
boundaries.

Files:

```text
crates/harness/src/client_path/mod.rs
crates/harness/src/proof/mod.rs
crates/harness/src/verifier/mod.rs
```

Client path:

- wraps `ghostpool-client::GhostPoolClient`;
- prepares encrypted transactions from signed transaction artifacts;
- records preparation and proof generation events.

Prover providers:

- insecure native prover for fast local runtime;
- SP1 compressed provider for main paper zkVM integration evidence;
- prepared-corpus provider where the input already includes proof material.

Verifier providers:

- matching verifier from prover manifest;
- direct fixture verifier;
- measured-delay wrapper;
- queue measurement wrapper;
- rejecting verifier for invalid-proof scenarios.

Acceptance:

- a valid generated transaction can be prepared into a `TxEnvelope`;
- prepared envelope verifies with matching verifier;
- verifier labels and proof labels are emitted in dimensions;
- verifier wrappers preserve the `LeafVerifier` boundary.

## Detailed Checklist: Admission Runtime

Goal:

Replace formula-based admission metrics with protocol-shaped execution.

Files:

```text
crates/harness/src/runtime/admission.rs
crates/harness/src/runtime/mod.rs
crates/harness/src/builder/mod.rs
```

Runtime responsibilities:

- observe chain events into `ChainView`;
- handle submit events;
- materialize input;
- prepare envelopes when required;
- submit to `ghostpool-mempool::GhostPool`;
- record rejected/admitted outcomes;
- snapshot encrypted candidates;
- select candidates using builder policy;
- append projected local blocks when supported;
- apply chain events to the pool;
- record confirmed nullifier artifacts.

Acceptance:

- `admission-load` config submits actual artifacts to `GhostPool`;
- successful submissions produce admitted events;
- selected candidates come from `encrypted_inclusion_candidates`;
- included events map to projected block artifacts;
- metric reducers can compute counts and latency from trace.

## Detailed Checklist: Admission-Load Reducer

Goal:

Derive admission-load metrics from runtime traces.

Files:

```text
crates/harness/src/measure/admission_load.rs
```

Metrics:

- submitted count;
- admitted count;
- rejected count;
- selected count;
- included count;
- confirmed count;
- throughput;
- backlog over time;
- pool size over time;
- admission latency p50/p90/p95/p99;
- verifier wait and service time where recorded;
- inclusion delay p50/p90/p95/p99;
- candidate snapshot latency.

Acceptance:

- no queue formulas in the reducer;
- percentile metrics are computed from observed samples;
- missing samples produce explicit absent metrics or errors according to the
  figure schema.

## Detailed Checklist: Invalid-Workload Runtime And Reducer

Goal:

Submit actual invalid artifacts and measure where they fail.

Files:

```text
crates/harness/src/input/mutation.rs
crates/harness/src/measure/invalid_workload.rs
```

Runtime behavior:

- valid baseline traffic is submitted through normal path;
- invalid artifacts are submitted through the same admission runtime;
- rejection boundary and rejection code are recorded from actual outcomes.

Metrics:

- rejected count by invalid class;
- rejection boundary distribution;
- valid latency under attack;
- builder-visible candidate pollution;
- verifier work spent on invalid traffic.

Acceptance:

- duplicate nullifier rejection is observed through pool admission;
- stale anchor rejection is observed through admission freshness checks;
- invalid proof rejection is observed through verifier boundary;
- underpriced public metadata rejection is observed through policy checks;
- malformed envelope rejection is observed before or during admission according
  to the actual failure site.

## Detailed Checklist: Small Runtime Traces

Goal:

Make small paper demos concrete traces or tables.

Files:

```text
crates/harness/src/execution/admission_runtime.rs
```

Outputs:

- same-slot nullifier conflict trace;
- retention/pruning/reorg trace;

Rules:

- boundary and adapter visibility tables move to docs or paper prose;
- nullifier and retention outputs must be trace-derived.

Acceptance:

- nullifier conflict output has per-attempt rows;
- retention/reorg output records confirmed, pruned, retained, and rolled-back
  events from chain or projection events.

## Detailed Checklist: Bandwidth, Proof Cost, And Verifier Throughput

Goal:

Keep the measurement families direct and paper-facing.

Bandwidth:

- measure actual prepared envelopes or corpus artifacts;
- do not emit static size-model rows.

Proof cost:

- direct SP1 compressed prover measurement from generated proof corpus samples.

Verifier throughput:

- direct verifier replay over the proof corpus generated inside the same run;
- use `verifier.worker_sweep = "1,2,4,8"` so config expansion does not
  regenerate the corpus per worker count.

Acceptance:

- verifier replay records corpus size, worker count, invocation count, and
  errors;
- proof cost records backend, proof size, public input size, and latency
  distribution.

## Detailed Checklist: Figure Inputs

Goal:

Make paper-facing CSVs strict enough to avoid silent broken figures.

Files:

```text
crates/harness/src/figure_inputs.rs
```

Rules:

- figure families declare required metrics;
- missing required metrics are errors;
- optional metrics are explicitly optional;
- output preserves evidence labels;
- figure writers never synthesize missing runtime facts.

Acceptance:

- missing `admitted_count` for admission-load fails;
- missing invalid rejection boundary columns fail;
- proof-cost and verifier-throughput figure inputs contain only direct corpus
  measurements.

## Detailed Checklist: Tests

Goal:

Test runtime semantics without building another audit layer.

Required tests:

- config expands runtime component specs;
- local synthetic environment emits an anchor and witness;
- generated input uses exact-anchor nonce;
- valid client preparation submits to `GhostPool`;
- duplicate nullifier is rejected;
- invalid proof is rejected at verifier boundary;
- stale anchor is rejected;
- builder selection uses encrypted candidates from the pool;
- projected block emits confirmed nullifier events;
- admission-load reducer computes percentiles from trace samples;
- figure input writer fails on missing required metrics.

Do not add:

- paper-usable gates;
- completion audits;
- broad claim verification reports.

## Development Order

Use the implementation phases above as the work order.

The detailed checklists are not independent milestones. They are parts to pull
into the active phase only when that phase needs them. This keeps the harness
from growing a large interface surface before the runtime has proved the
interfaces are useful.

The first meaningful target remains Phase 1. It is the architecture test. After
that, replacing inputs, proof backends, verifier behavior, or environments
should be an adapter change rather than a measurement rewrite.

## Done Criteria

The harness is architecturally correct for the current paper scope when:

- required full measurements can be represented by component combinations;
- admission-load and invalid-workload run through actual runtime behavior;
- small nullifier and retention demos are trace-derived;
- proof-cost and verifier-throughput run directly over generated SP1 compressed
  corpus artifacts;
- figure inputs are generated from metrics and fail on missing required fields;
- the code remains small enough to inspect without old audit machinery.
