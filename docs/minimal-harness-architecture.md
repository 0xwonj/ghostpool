# GhostPool Minimal Harness Architecture

Status: superseded by
[`harness-runtime-architecture.md`](./harness-runtime-architecture.md).

This file is retained as historical context for the first replacement-harness
direction. The current source of truth is
[`harness-runtime-architecture.md`](./harness-runtime-architecture.md), which
keeps the lean harness goal but requires admission, invalid workload, nullifier,
and retention behavior to run through a protocol-shaped runtime and trace
reducers.

Historical status: architecture draft for the first simplified
paper-evaluation harness direction.

This document derives the new harness architecture from
[`paper-required-measurements.md`](./paper-required-measurements.md). The goal is
to build a small, reusable execution and measurement system for producing paper
datasets and figures. The goal is not to preserve the old paper-evaluation
control plane.

## Design Thesis

The harness is organized around reusable execution and measurement components.
Paper results are recipes over those components.

```text
config -> run plan -> workload -> execution path -> metrics -> dataset -> figure inputs
```

The executable unit is a `RunPlan`. A paper measurement is not a dedicated code
path. It is a recipe that expands into one or more `RunPlan` rows.

## Non-Goals

The new harness must not become a claim-certification system.

It must not implement:

- numbered paper-experiment IDs as the primary organization;
- paper-usable result promotion;
- strict suite admission;
- completion audits;
- readiness reports;
- schema registries for every artifact;
- provenance hash machinery;
- claim-boundary certification;
- broad result validation beyond the minimum needed to run and prepare figure
  inputs.

The harness should fail when execution is impossible or the generated data is
obviously unusable. It should not decide whether the paper claim is strong
enough.

## Source Of Truth

Use this order:

1. [`paper-required-measurements.md`](./paper-required-measurements.md) defines
   what the paper needs to measure.
2. This document defines the common harness architecture that can produce those
   measurements.
3. [`minimal-harness-implementation-plan.md`](./minimal-harness-implementation-plan.md)
   defines the implementation sequence for the replacement harness crate.
4. The current `crates/harness` implementation is legacy reference material.
   Archive it before creating the replacement crate. It may be mined for runtime
   logic, but its audit, aggregate, preset, schema, and completion layers are
   not architectural constraints.

## Crate Shape

Use the harness name for the replacement crate:

```text
crates/harness
package = ghostpool-harness
binary = ghostpool-harness
```

Before creating the replacement crate, move the current large harness aside:

```text
crates/harness -> crates/harness-archive
```

The archived crate should be removed from workspace membership and treated as a
reference checkpoint, not as an active dependency.

The replacement harness owns the evaluation runner and datasets. It depends on
the existing protocol crates for real implementation behavior:

- `ghostpool-client`;
- `ghostpool-chain`;
- `ghostpool-mempool`;
- `ghostpool-prover`;
- `ghostpool-prover-backends`;
- `ghostpool-verifier`;
- `ghostpool-verifier-backends`;
- `ghostpool-primitives`;
- `ghostpool-proof-types`;
- `ghostpool-opening` where needed.

The replacement harness should not depend on the archived harness. If useful
code from the archive is needed, copy and simplify it or move small reusable
pieces into a neutral crate later.

## CLI Surface

Keep the CLI small.

```bash
ghostpool-harness plan configs/harness/admission-load.toml \
  --out target/harness/plans/admission-load.json

ghostpool-harness run target/harness/plans/admission-load.json \
  --out target/harness/runs/admission-load

ghostpool-harness figure-inputs target/harness/runs/admission-load \
  --out target/harness/runs/admission-load/figures

ghostpool-harness report target/harness/runs/admission-load \
  --out target/harness/runs/admission-load/report.md
```

`plan` expands human-authored config into executable rows.
`run` executes rows and writes datasets.
`figure-inputs` writes CSVs consumed by the final Python paper-figure renderer.
`report` writes a human-readable summary.

The CLI may later support `run <config.toml>` as a convenience that performs
planning and execution in one command, but the explicit plan file should remain
available for inspection.

## Core Types

### Config

Config is human-authored TOML or JSON. It describes measurement intent and
matrix axes.

Example shape:

```toml
name = "admission-load"
seed = 0

[environment]
kind = "local-synthetic"

[workload]
kind = "steady-arrivals"
users = [1000, 10000, 100000]
arrival = ["below-capacity", "near-capacity", "above-capacity"]
duration_blocks = 100

[verifier]
cost_model = "calibrated"
calibration_source = "target/harness/runs/verifier-throughput/metrics.csv"
workers = [1, 2, 4, 8]

[measure]
metrics = ["throughput", "backlog", "admission-latency", "inclusion-delay"]
```

The config is not the execution unit. It is expanded into `RunPlan` rows.

### RunPlan

`RunPlan` is the normalized executable unit.

```rust
pub struct RunPlan {
    pub run_id: String,
    pub seed: u64,
    pub environment: EnvironmentSpec,
    pub workload: WorkloadSpec,
    pub path: ExecutionPathSpec,
    pub proof: ProofSpec,
    pub measurements: Vec<MeasurementSpec>,
    pub output: OutputSpec,
}
```

Every field should be explicit after planning. Matrix axes must already be
expanded, so the runner does not need to understand high-level paper recipes.

### EnvironmentSpec

`EnvironmentSpec` describes where chain and witness data come from.

```rust
pub enum EnvironmentSpec {
    LocalSynthetic(LocalSyntheticSpec),
    Recorded(RecordedSpec),
    RethDevnet(RethDevnetSpec),
}
```

Environment responsibilities:

- provide public chain anchors;
- provide block progression or replay events;
- provide exact witness access only where the selected path requires it;
- label the output so readers know whether it is local synthetic, recorded, or
  real/devnet-backed.

### WorkloadSpec

`WorkloadSpec` describes the submitted traffic or measured operation.

Recommended workload families:

- steady arrivals;
- burst arrivals;
- invalid mix;
- duplicate or hot-slot traffic;
- retention and reorg trace;
- proof samples;
- envelope size samples.

Workload generation must be deterministic under a seed.

### ExecutionPathSpec

`ExecutionPathSpec` selects which protocol path is exercised.

Possible stages:

- client preparation;
- prover execution or prover-cost sampling;
- verifier execution, verifier replay, or verifier-cost modeling;
- mempool admission;
- encrypted candidate selection;
- confirmation filtering;
- retention, pruning, or reorg application;
- size measurement.

The path composes stages. It should not be a paper experiment name.

### ProofSpec

`ProofSpec` describes prover and verifier behavior.

Recommended kinds:

- `fixture`: bypass or fixture-accept proof work for non-crypto scale tests;
- `real`: execute the real prover or verifier backend for each measured sample;
- `calibrated`: draw from a measured distribution;
- `modeled-queue`: model verifier queueing from measured service times without
  sleeping;
- `proof-corpus-replay`: run real verifier work over a fixed proof corpus while
  clearly labeling corpus size and reuse.

Proof kinds are operational labels. They are not paper-claim labels.

Direct verifier replay should be represented as:

```text
WorkloadSpec::FixtureProofCorpus or WorkloadSpec::ProofCorpus
ExecutionPathSpec::VerifierReplay
ProofSpec::Fixture or ProofSpec::RealBackend
MeasurementSpec::VerifierThroughput
```

The emitted rows must carry `input_evidence_kind` and `input_set` dimensions so
imported benchmark rows and directly measured replay rows remain visibly
separate in reports and figure-input CSVs.

### MeasurementSpec

`MeasurementSpec` declares which metrics to collect.

Required metric families from `paper-required-measurements.md`:

- proof latency and size;
- verifier latency and throughput;
- admission throughput;
- backlog and pool size;
- admission latency;
- verifier queue wait and service time;
- inclusion delay;
- rejection counts and rejection latency;
- avoided verifier work;
- builder-visible candidate pollution;
- envelope and artifact byte sizes.

### MetricRow

Metric output should stay simple and figure-friendly.

```rust
pub struct MetricRow {
    pub run_id: String,
    pub timestamp_ns: Option<u128>,
    pub metric: String,
    pub value: f64,
    pub unit: String,
    pub dimensions: BTreeMap<String, String>,
}
```

The writer may flatten dimensions into CSV columns for specific datasets, but
the internal metric shape should remain generic.

## Module Layout

Recommended initial layout:

```text
crates/harness/src/
  main.rs
  config.rs
  plan.rs
  workload/
  execution/
  measure/
  runner.rs
  metrics.rs
  dataset.rs
  figure_inputs.rs
  report.rs
  error.rs
```

Split folders only when a module becomes large:

```text
environment/
  local.rs
  recorded.rs
  reth.rs

workload/
  arrivals.rs
  invalid.rs
  retention.rs
  samples.rs
```

Avoid creating an abstraction until two real components need it.

## Output Layout

Each run writes a compact, inspectable directory:

```text
target/harness/<run-id>/
  run.json
  manifest.json
  metrics.csv
  summary.json
  events.jsonl
  figures/
  report.md
```

`events.jsonl` is optional and should exist only when the run needs a trace for
human inspection or a small demo/table. Large performance runs should not emit
large lifecycle traces by default.

### Manifest

`manifest.json` records operational context only:

```json
{
  "run_id": "admission-load-local-10000-near-workers4-seed0",
  "command": ["ghostpool-harness", "run", "..."],
  "git_commit": "...",
  "dirty": false,
  "started_at_unix_ms": 0,
  "finished_at_unix_ms": 0,
  "host": {
    "os": "...",
    "arch": "...",
    "cpu": "..."
  },
  "environment": "local-synthetic",
  "workload": "steady-arrivals",
  "proof_kind": "calibrated",
  "verifier_cost_source": "modeled-queue"
}
```

Do not include claim admission, paper usability, or suite completion fields.

### Summary

`summary.json` contains aggregate values useful for quick inspection:

- run status;
- elapsed wall-clock time;
- row count;
- metric count;
- high-level counters;
- paths to generated datasets and figures.

### Metrics

`metrics.csv` is the primary source for figures. It should be stable, small
enough to inspect, and easy to merge across runs.

Required base columns:

```text
run_id,metric,value,unit
```

Recommended dimension columns:

```text
environment,workload,seed,proof_kind,verifier_cost_source,workers,pool_size,arrival
```

Specific measurement recipes may add columns such as `percentile`,
`rejection_reason`, `stage`, or `artifact_kind`.

## Figure Input Layer

Figure inputs are consumers of datasets. They are not part of execution.
The replacement harness writes CSV inputs for the final Python paper-figure
renderer; it does not render final paper figures itself.

Recommended figure recipe inputs:

- one or more `metrics.csv` files;
- a figure recipe name;
- a target output path.

The figure-input layer should fail only on:

- missing required columns;
- empty input;
- non-finite numeric values;
- unsupported metric family;
- file write failure.

Figure-input recipes should not certify claims. Captions, final rendering, and
claim interpretation remain paper-author work.

## Minimal Validation

The harness should validate only what is needed to execute and inspect results:

- config parses;
- matrix expansion is finite and nonempty;
- input files exist;
- output directory handling is explicit;
- run IDs are unique inside a plan;
- metric values are finite;
- required figure columns exist;
- runtime errors are surfaced.

Everything else belongs to human review, paper writing, or optional scripts.

## Legacy Harness Reuse Map

Use the archived harness as reference material, not as the new architecture.

Reusable or movable ideas:

- local synthetic chain progression;
- generated users and deterministic workload generation;
- client preparation through the real client path;
- mempool admission and encrypted candidate selection path;
- verifier calibration and proof-corpus replay mechanics;
- Reth anchor and exact-witness access patterns;
- simple figure rendering logic where useful.

Do not carry over:

- aggregate suite admission;
- paper-usable labels;
- schema registry;
- artifact contract validation;
- completion audits;
- readiness reports;
- operator handoff machinery unless a real integration result explicitly needs
  a small standalone helper;
- claim-certification logic.

## First End-To-End Milestone

The first implemented milestone should prove the architecture without
re-creating the full old harness:

1. parse a config;
2. expand one `RunPlan`;
3. write `manifest.json`, `metrics.csv`, `summary.json`, and `report.md`;
4. run a simple bandwidth-overhead or imported proof-cost measurement;
5. render or prepare one figure input.

Only after this works should the harness add admission-load and invalid-workload
execution paths.
