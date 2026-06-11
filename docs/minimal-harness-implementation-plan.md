# GhostPool Minimal Harness Implementation Plan

Status: superseded by
[`harness-runtime-implementation-plan.md`](./harness-runtime-implementation-plan.md).

This file is retained as historical context for the first replacement-harness
scaffold. The current implementation source of truth is
[`harness-runtime-implementation-plan.md`](./harness-runtime-implementation-plan.md),
which keeps the small harness goal but restores protocol-shaped runtime
execution before metric reduction.

Historical status: replacement simplified harness plan for the first
paper-eval scaffold.

This plan implements the architecture in
[`minimal-harness-architecture.md`](./minimal-harness-architecture.md), which
is derived from [`paper-required-measurements.md`](./paper-required-measurements.md).

The work should archive the current large `crates/harness` tree, then create a
replacement `crates/harness` with the same package and binary identity. The
archive remains a reference checkpoint until the replacement harness can
reproduce the required paper datasets and figures.

## Objective

Build a small evaluation harness that:

- composes reusable environment, workload, execution-path, proof, measurement,
  dataset, and figure components;
- expands human-authored configs into explicit executable run plans;
- runs selected paper measurements;
- emits raw metrics, compact summaries, and figure-ready datasets;
- prepares the figure-input datasets needed by the paper;
- keeps claim interpretation in human review and paper writing.

The objective is not to simplify the existing harness in place. The objective is
to archive it and replace it with a small harness that uses the same crate name.

## Replacement Crate

Archive the current harness first:

```text
crates/harness -> crates/harness-archive
```

Then create the replacement harness:

```text
crates/harness
package = ghostpool-harness
binary = ghostpool-harness
```

Workspace updates:

- keep `crates/harness` in the workspace members;
- keep `ghostpool-harness = { path = "crates/harness" }` in workspace
  dependencies;
- remove the archived `crates/harness-archive` from workspace membership;
- keep the replacement crate self-contained unless reusable library APIs are
  needed.

Initial dependencies:

- `clap`;
- `serde`;
- `serde_json`;
- `toml`;
- `thiserror` or `eyre`;
- `tracing`;
- existing GhostPool crates as needed by each milestone.

Avoid broad dependencies until a concrete milestone needs them.

## Implementation Principles

- Paper results are recipes over reusable components.
- The executable unit is `RunPlan`.
- No numbered paper-experiment organization.
- No paper-usable labels.
- No strict suite admission.
- No completion audit.
- No readiness report.
- No schema registry.
- Minimal validation only: parse failures, missing inputs, duplicate run IDs,
  non-finite metric values, missing figure columns, and runtime failures.
- Keep outputs simple enough to inspect manually.

## Milestone: Crate Skeleton And CLI

Goal:

Create the crate and make the CLI shape real without implementing protocol
execution yet.

Files:

```text
crates/harness/Cargo.toml
crates/harness/src/main.rs
crates/harness/src/error.rs
```

CLI commands:

```text
ghostpool-harness plan <config> --out <plan.json>
ghostpool-harness run <plan.json> --out <run-root>
ghostpool-harness figure-inputs <run-root> --out <figure-root>
ghostpool-harness report <run-root> --out <report.md>
```

Acceptance:

- `cargo check -p ghostpool-harness` passes;
- `ghostpool-harness --help` shows the expected commands;
- command handlers return clear placeholder errors where not yet implemented.

Do not:

- import old harness modules;
- add old aggregate or preset command names;
- add paper claim terminology to the CLI.

## Milestone: Config And RunPlan

Goal:

Parse human-authored config and expand it into explicit `RunPlan` rows.

Files:

```text
src/config.rs
src/plan.rs
```

Types:

```text
EvalConfig
RunPlan
EnvironmentSpec
WorkloadSpec
ExecutionPathSpec
ProofSpec
MeasurementSpec
OutputSpec
```

Initial config support:

- scalar values;
- small matrix arrays;
- seed;
- environment;
- workload;
- proof kind and verifier cost source;
- selected measurements.

Acceptance:

- config parsing unit tests;
- matrix expansion unit tests;
- duplicate run IDs rejected;
- empty matrix rejected;
- generated `plan.json` is human-readable and contains no implicit matrix axes.

Example config:

```text
configs/harness/bandwidth-overhead.toml
configs/harness/proof-cost.toml
```

Do not:

- encode paper result IDs;
- make a separate code path per paper figure.

## Milestone: Dataset Writers

Goal:

Implement the common output layout before adding heavy execution.

Files:

```text
src/metrics.rs
src/dataset.rs
src/report.rs
```

Outputs:

```text
run.json
manifest.json
metrics.csv
summary.json
report.md
```

Acceptance:

- metrics writer rejects NaN and infinity;
- base CSV columns are stable: `run_id,metric,value,unit`;
- dimension columns are deterministic;
- manifest records command, git commit, dirty flag, host summary, config path,
  plan path, start time, end time, environment, workload, proof kind, and
  verifier cost source;
- report gives a concise human-readable summary.

Do not:

- add JSON schema validation;
- add claim certification;
- add old validation report objects.

## Milestone: Bandwidth Overhead

Goal:

Implement the first complete end-to-end measurement with low runtime risk.

Why first:

Bandwidth overhead can exercise config, planning, execution, metrics, dataset,
reporting, and simple figure inputs without requiring SP1 or Reth.

Components:

```text
WorkloadSpec::EnvelopeSizeSamples
ExecutionPathSpec::SizeMeasurement
MeasurementSpec::BandwidthOverhead
```

Metrics:

- envelope bytes;
- ciphertext bytes;
- public input bytes;
- proof bytes when available;
- builder-visible candidate bytes;
- confirmed-nullifier artifact bytes.

Acceptance:

- one config runs end to end;
- `metrics.csv` contains size rows;
- `summary.json` has sample count and byte totals;
- `report.md` includes the size breakdown;
- `figure-inputs` can create figure-input CSV for byte breakdown.

Reuse candidates:

- envelope construction and encoding logic from existing protocol/client
  crates;
- old harness size-measurement logic as reference only.

## Milestone: Proof Cost Import And Measurement

Goal:

Produce proof-cost and verifier-throughput datasets either by importing existing
calibration outputs or running the selected backend directly.

Initial approach:

- support importing a simple proof/prover/verifier latency CSV or JSON file;
- then add direct verifier measurement over a proof corpus, starting with the
  deterministic fixture backend;
- add direct prover measurement only when the backend setup is stable enough.

Components:

```text
WorkloadSpec::ProofSamples
ExecutionPathSpec::ProverMeasurement
ExecutionPathSpec::VerifierMeasurement
MeasurementSpec::ProofCost
MeasurementSpec::VerifierThroughput
```

Current configs:

```text
configs/harness/proof-cost-import.toml
configs/harness/verifier-throughput-import.toml
configs/harness/verifier-replay-fixture.toml
```

Metrics:

- prover latency percentiles;
- proof size;
- verifier latency percentiles;
- verifier throughput;
- worker count;
- unique proof count;
- invocation count.

Acceptance:

- imported calibration data writes normalized `metrics.csv`;
- direct verifier replay can run over a small fixture proof corpus;
- report clearly labels execution path, evidence kind, and input set so imported
  rows and directly measured replay rows are distinguishable;
- no production-admission ZK claim is encoded in output.

Reuse candidates:

- proof-corpus replay mechanics from old harness;
- `ghostpool-verifier` and `ghostpool-verifier-backends`;
- `ghostpool-prover` and `ghostpool-prover-backends` when direct proving is
  enabled.

## Milestone: Local Synthetic Runtime

Goal:

Rebuild the small local synthetic execution core needed for admission-load,
invalid-workload, nullifier-conflict, and retention sanity datasets.

Components:

```text
EnvironmentSpec::LocalSynthetic
WorkloadSpec::SteadyArrivals
WorkloadSpec::InvalidMix
WorkloadSpec::DuplicateSlot
WorkloadSpec::RetentionTrace
ExecutionPathSpec::AdmissionPath
```

Runtime responsibilities:

- deterministic generated users;
- deterministic block progression;
- client preparation through the real client path where feasible;
- fixture, calibrated, or real verifier behavior;
- mempool admission;
- encrypted candidate selection;
- confirmation filtering;
- optional compact event trace for demos.

Acceptance:

- one steady-arrival run writes throughput, backlog, pool-size, and inclusion
  delay metrics;
- one invalid-mix run writes rejection and candidate-pollution metrics;
- one duplicate-slot run writes a compact nullifier conflict trace;
- one retention trace writes retained-count and rollback metrics;
- large performance runs can disable full traces.

Current configs:

```text
configs/harness/admission-load.toml
configs/harness/invalid-workload.toml
configs/harness/nullifier-conflict-trace.toml
configs/harness/retention-reorg-trace.toml
```

Reuse candidates:

- old local backend and scenario code;
- `ghostpool-client`;
- `ghostpool-mempool`;
- `ghostpool-chain` mock or local synthetic provider pieces.

Do not:

- copy old artifact contract validation;
- copy full lifecycle JSONL output by default;
- copy old suite coverage logic.

## Milestone: Admission Under Load

Goal:

Produce the main systems dataset for transaction-pool pressure.

Inputs:

- local synthetic environment;
- steady arrivals;
- pool-size matrix;
- arrival-pressure matrix;
- verifier cost source;
- verifier workers;
- optional calibration source.

Metrics:

- throughput;
- backlog over time;
- pool size over time;
- admission latency;
- verifier queue wait;
- verifier service time;
- inclusion delay;
- candidate snapshot latency;
- confirmation filtering latency.

Acceptance:

- config expands into multiple explicit plans;
- run produces one merged or per-row metrics dataset;
- `figure-inputs` can prepare throughput/backlog/inclusion-delay figure inputs;
- report highlights saturation behavior without certifying claims.

## Milestone: Invalid Workload Robustness

Goal:

Produce the main DoS-aware admission dataset.

Inputs:

- valid baseline traffic;
- invalid fractions;
- rejection classes;
- optional hot-slot pressure;
- verifier cost source.

Metrics:

- rejection counts by reason;
- pre-proof rejection count;
- post-proof rejection count;
- reject latency;
- valid latency under attack;
- avoided verifier work;
- builder-visible candidate pollution.

Acceptance:

- all selected rejection classes produce rows;
- valid traffic remains separately measurable;
- `figure-inputs` can prepare rejection breakdown and valid-latency-under-attack
  figure inputs;
- report lists unsupported or skipped invalid classes plainly.

## Milestone: Small Demo Tables

Goal:

Generate the small tables and traces that support design/security claims without
turning them into benchmark campaigns.

Outputs:

- visibility boundary table;
- nullifier conflict trace;
- mixed encrypted/plaintext-compatible nullifier trace if the plaintext path is
  available;
- retention and reorg sanity trace;
- integration boundary table.

Acceptance:

- outputs are compact CSV/Markdown files;
- each output includes limitations text where needed;
- no benchmark-scale run is required.

## Milestone: Figure Recipes

Goal:

Provide thin figure consumers over the normalized datasets.

Files:

```text
src/figure_inputs.rs
```

Initial figure recipes:

- proof and verifier cost;
- admission under load;
- invalid workload robustness;
- bandwidth overhead.

Behavior:

- read one or more `metrics.csv` files;
- require specific metric families;
- reject empty/non-finite datasets;
- write CSV inputs for the final Python paper-figure renderer;
- never certify paper claims.

Acceptance:

- each required full measurement has a figure-input recipe;
- missing columns produce clear errors;
- figure input paths are recorded in `figure-inputs.json`.

## Milestone: Optional Recorded And Reth/Devnet Support

Goal:

Add recorded or real/devnet-backed environments only after the local synthetic
and measurement core is stable.

Recorded support:

- read compact recorded chain events;
- replay exact witness or envelope inputs where available;
- label rows as recorded.

Reth/devnet support:

- observe public anchors;
- use exact-block witness access for client preparation;
- optionally run prepare-only proof path;
- optionally import or run live-submit evidence if a real path exists.

Acceptance:

- integration boundary table is generated from supported environment metadata;
- results clearly distinguish local synthetic, recorded, and Reth/devnet rows;
- no full txpool or payload-builder claim is implied by anchor-only evidence.

Current replacement-harness support is intentionally limited to an
integration-boundary table. Recorded and Reth/devnet execution paths are not
implemented in the replacement harness.

## Legacy Archive And Replacement Strategy

Do not delete the current harness immediately. Archive it first.

Recommended sequence:

1. move the current `crates/harness` to `crates/harness-archive`;
2. remove the archive from workspace membership;
3. create the replacement `crates/harness`;
4. build the replacement crate skeleton;
5. reproduce the required full measurements or acceptable substitutes;
6. reproduce the small demo/table outputs;
7. render the required paper figure inputs;
8. compare against old final checkpoint for sanity;
9. only then decide whether the archived harness should be removed, kept, or
   moved under a long-term archive location.

The archived harness may remain useful for:

- comparing output magnitudes;
- mining local synthetic runtime details;
- checking proof-corpus replay implementation details;
- preserving the completed historical checkpoint.

It should not remain the paper-evaluation source of truth once the replacement
harness is working.

## Suggested Config Tree

```text
configs/harness/
  bandwidth-overhead.toml
  proof-cost-import.toml
  verifier-throughput-import.toml
  verifier-replay-fixture.toml
  admission-load.toml
  invalid-workload.toml
  nullifier-conflict-trace.toml
  retention-reorg-trace.toml
  small-demos.toml
```

Config names are meaning-based. Avoid numbered experiment labels.

## Verification Commands

Early skeleton:

```bash
cargo check -p ghostpool-harness
cargo test -p ghostpool-harness
cargo run -p ghostpool-harness -- --help
```

After implemented milestones:

```bash
cargo run -p ghostpool-harness -- plan configs/harness/bandwidth-overhead.toml --out target/harness/plans/bandwidth-overhead.json
cargo run -p ghostpool-harness -- run target/harness/plans/bandwidth-overhead.json --out target/harness/runs/bandwidth-overhead
cargo run -p ghostpool-harness -- figure-inputs target/harness/runs/bandwidth-overhead --out target/harness/runs/bandwidth-overhead/figures
cargo run -p ghostpool-harness -- report target/harness/runs/bandwidth-overhead --out target/harness/runs/bandwidth-overhead/report.md
```

Workspace hygiene:

```bash
cargo fmt --all -- --check
cargo clippy -p ghostpool-harness --all-targets -- -D warnings
git diff --check
```

## Stop Conditions

Stop and reassess if:

- the new crate starts reintroducing suite admission or paper usability fields;
- configs become less readable than the generated run plans;
- a measurement requires broad old-harness validation to run;
- output directories become too large for routine inspection;
- paper figure recipes start determining runtime architecture;
- the implementation begins to depend on numbered experiment labels.

The target is a small system that runs, measures, writes datasets, and renders
figures. Human review remains responsible for paper interpretation.
