# GhostPool Paper Evaluation Master Plan

Date: 2026-05-18

Status: implementation entrypoint. This document consolidates the paper
experiment plan, ideal harness design, evidence contract, and benchmark boundary
into one execution plan for building the paper-complete evaluation harness.

## Source-Of-Truth Order

When documents overlap, use this order:

1. [`design/local-synthetic-stream-harness.md`](./design/local-synthetic-stream-harness.md)
   and
   [`design/local-synthetic-stream-implementation-plan.md`](./design/local-synthetic-stream-implementation-plan.md)
   define the local stream protocol architecture, actor ownership, and data
   visibility boundaries.
2. [`paper-experiment-harness-design.md`](./paper-experiment-harness-design.md)
   defines the ideal paper harness architecture, runtime shape, artifact model,
   validation model, and benchmark boundary.
3. [`paper-experiment-plan.md`](./paper-experiment-plan.md) defines the paper
   experiments, required figures, claim labels, and minimal evaluation package.
4. [`evidence-contract.md`](./evidence-contract.md) defines which generated
   artifacts may support which claims.
5. This document sequences implementation work and records the minimum
   acceptance criteria for starting, validating, and finishing that work.

If code and these documents conflict, fix the code or explicitly record the
conflict before using the result as paper evidence.

## Current Readiness

The required design inputs are now present:

- local synthetic stream protocol architecture is implemented and documented;
- paper experiment set E1 through E10 is defined;
- harness public modes are reduced to `evidence` or `evaluation`, `full` or
  `summary`, and `fixture`, `calibrated`, or `real`;
- benchmark boundary is defined: system-level claims run through the harness,
  while narrow benches feed harness-compatible artifacts;
- large-scale proof strategy is defined: 100 to 1000 real proofs can form a
  calibration corpus, while 100k transaction experiments stay labeled
  `calibrated` unless every proof is generated for the corresponding envelope;
- `logical-delay`, `modeled-queue`, and `proof-corpus-replay` are internal
  calibrated verifier models, not top-level paper modes.

What remains before implementation is not more research design. The remaining
work is to turn these requirements into code, schemas, commands, metrics, and
validation gates.

Implementation status is tracked in
[`paper-evaluation-gap-checklist.md`](./paper-evaluation-gap-checklist.md).
That checklist records which parts of this plan are implemented by the current
`ghostpool-harness` and which parts remain claim-gated.

## Target Shape

The official paper evaluation entry point is `ghostpool-harness`.

Recommended command surface:

```text
ghostpool-harness run local-stream ...
ghostpool-harness run mempool-scale ...
ghostpool-harness run adversarial ...
ghostpool-harness run retention ...
ghostpool-harness calibrate prover ...
ghostpool-harness calibrate verifier ...
ghostpool-harness measure envelope-size ...
ghostpool-harness aggregate ...
ghostpool-harness preset suite|<experiment> ...
```

Internally, narrow measurements may call crate-local benches or helper runners,
but all paper-facing output must be normalized into the same artifact tree:

```text
target/eval/<experiment-id>/
  manifest.json
  summary.json
  claims.json
  validation.json
  metrics/
  plots/
  calibration/
  schemas/
```

No standalone bench output is paper evidence until it is imported into this
artifact contract and passes validation.

## Non-Negotiable Invariants

- No legacy local lifecycle aliases, shims, wrappers, or old paths should be
  preserved for paper evaluation.
- The builder selects only encrypted inclusion candidates.
- The builder must never see sender, nonce, value, calldata, signed transaction
  bytes, decrypted payload bytes, or private projection registry data.
- `ChainView` owns only block, head, and anchor view. It must not own account
  nonce, balance, proof, trie, or per-address state.
- User nonce must come from exact account state or proof at the selected anchor.
- Projection is not EVM execution. The default local projection is nonce-only
  synthetic projection.
- `fixture`, `calibrated`, and `real` results must remain separately labeled in
  manifests, metrics, plots, and claims.
- `logical-delay`, `modeled-queue`, and `proof-corpus-replay` are calibrated
  model fields, not public proof modes.
- `modeled-queue` is the primary E5 scale model: it uses real verifier
  calibration samples to generate deterministic queue evidence without
  injecting wall-clock verifier sleeps.
- A `proof-corpus-replay` run remains `calibrated` unless every replayed proof
  is generated for and bound to the matching synthetic envelope.
- Proof-corpus replay metadata must be canonical: the sampling label is
  `deterministic-seeded-round-robin:<u64 seed>`, the seed must match the run
  stream seed, and the corpus must use zero-based contiguous sample indices
  with manifest/public-input/proof-size binding.

## Implementation Slices

Each slice should follow:

1. slice-local plan;
2. implementation;
3. role-specialized review for the slice risk;
4. verification gate;
5. update to this document or the subordinate design documents if the plan
   changes.

### Slice P0. Code And Document Gap Audit

Goal: record the concrete difference between current harness code and this
paper-complete target.

Work:

- map current CLI, runtime, artifact, proof, backend, user, and mempool code;
- identify existing code to delete or rewrite instead of wrapping;
- record which current local-stream behavior already satisfies the actor
  boundary contract;
- produce a short gap checklist before edits.

Verification:

```text
cargo check -p ghostpool-harness
cargo test -p ghostpool-harness
```

### Slice P1. Public Config And Artifact Schemas

Goal: make every run normalize to the paper mode surface and artifact contract.

Work:

- add typed experiment config for scenario, profile, artifact mode, backend,
  clock, prover mode, verifier mode, calibration model, seed, and run ID;
- write `manifest.json`, `summary.json`, `claims.json`, and `validation.json`;
- add schema files for manifest, claims, and metrics;
- reject unknown legacy modes instead of aliasing them.

Verification:

```text
cargo fmt --check
cargo test -p ghostpool-harness artifact
cargo run -p ghostpool-harness -- run local-stream --profile evidence --artifact-mode full
```

### Slice P2. Orchestrator, Matrix, And Reproducibility

Goal: support reproducible experiment expansion.

Work:

- implement `ExperimentOrchestrator`;
- expand run matrices, seeds, repetitions, warmup, and output directories;
- generate `experiment.toml`, `run-matrix.json`, and `reproduce.sh`;
- emit checked-in planning schemas for `run-matrix.json` and preset metadata;
- make aggregate refuse incompatible labels.

Verification:

```text
cargo test -p ghostpool-harness orchestrator
cargo run -p ghostpool-harness -- run mempool-scale --dry-run
```

### Slice P3. Event Clock And Workload Generator

Goal: replace block-start-only submission behavior for evaluation scenarios.

Work:

- implement event queue with `TxArrival`, `ProofReady`, `VerifyReady`,
  `BlockSlot`, `ChainEventReady`, and replay input events;
- emit workload schedule provenance with consumed/unconsumed transition labels
  so unimplemented event transitions remain visible in the artifact bundle;
- support deterministic interval, poisson, bursty, and trace arrival models;
- support valid, stale, duplicate-nullifier, invalid-proof, replacement, and
  underpriced mixes, with both honest-client underpriced rejection and
  forged-envelope underpriced admission rejection recorded in the adversarial
  slice;
- record chain events losslessly enough for backend replay: `new-block` and
  `reorg` rows must carry full confirmed-nullifier artifacts plus reorg
  added/removed block payloads, not only summary counts;
- preserve exact-anchor user nonce sourcing.

Verification:

```text
cargo test -p ghostpool-harness clock
cargo test -p ghostpool-harness workload
cargo run -p ghostpool-harness -- run local-stream --profile evidence --artifact-mode full
```

### Slice P4. Proof Cost Controller

Goal: implement proof/prover/verifier behavior without multiplying public modes.

Work:

- add `ProofCostController` for `fixture`, `real`, and `calibrated`;
- implement `logical-delay` calibrated verifier model;
- implement `modeled-queue` calibrated verifier model for deterministic
  queue-scale sweeps without wall-clock sleep overhead;
- implement `proof-corpus-replay` over a 100 to 1000 proof corpus;
- allow verifier calibration sweeps to import an existing proof corpus emitted
  by prover or verifier calibration so concurrency rows measure verifier
  throughput over the same real proof set instead of regenerating proofs per
  concurrency point;
- emit per-sample calibration evidence as a final validated
  `calibration/samples.jsonl` file and as incremental partial JSONL checkpoint
  streams during long real prover/verifier calibration runs; calibration
  commands must refuse to overwrite nonempty calibration outputs by default and
  support explicit `--resume` continuation from validated partial streams;
- in the full suite preset, route E3 verifier calibration to the matching E2
  prover-calibration corpus when both experiments are planned together;
- record corpus hash, size, sampling policy, backend labels, and binding status;
- aggregate E5 calibrated rows by resolving the referenced calibration/corpus
  source files and rejecting missing, fixture, undersampled, or hash-mismatched
  sources;
- keep corpus replay labeled `calibrated` unless proof-envelope binding is real.

Verification:

```text
cargo test -p ghostpool-harness proof_cost
cargo run -p ghostpool-harness -- calibrate verifier --samples 10
cargo run -p ghostpool-harness -- run mempool-scale --verifier-mode calibrated --calibration-model logical-delay --calibration-source target/eval/<verifier-calibration-run>/calibration/verifier-calibration.json
cargo run -p ghostpool-harness -- run mempool-scale --verifier-mode calibrated --calibration-model modeled-queue --calibration-source target/eval/<verifier-calibration-run>/calibration/verifier-calibration.json
cargo run -p ghostpool-harness -- run mempool-scale --verifier-mode calibrated --calibration-model proof-corpus-replay --calibration-source target/eval/<verifier-calibration-run>/calibration/proof-corpus.jsonl
```

### Slice P5. Metrics, Claim Auditor, And Boundary Auditor

Goal: make results paper-usable only when labels and boundaries are valid.

Work:

- emit counters, histograms, queue depths, per-verification verifier
  wait/service measurements, memory samples, throughput windows, and per-stage
  latency summaries;
- validate verifier queue plot inputs against raw per-verification measurements
  and final cumulative queue snapshots;
- add count reconciliation across submitted, admitted, candidate, included,
  confirmed, and filtered records;
- validate aggregate count metrics against raw lifecycle evidence;
- validate rebuildable non-count and dimensioned derived metrics against
  rebuilt evidence;
- validate emitted metrics and claims files against the validated in-memory
  objects;
- validate manifest, summary, steps, and lifecycle JSONL files against the
  validated in-memory objects;
- validate tx lifecycle stage/status vocabulary, required
  commitment/ciphertext/provenance fields, and manifest `tx_source` bindings;
- validate opened-payload diagnostic metadata against opening lifecycle records;
- validate error artifact phase/status vocabulary and fail closed on invariant
  failures;
- validate workload-event kind/transition vocabulary and consumed-state
  consistency;
- validate witness/prover backend vocabularies, manifest proof identity binding,
  and remote-witness disclosure metadata;
- validate calibrated mode labels and proof-corpus replay metadata before any
  calibrated evidence can become paper-usable;
- fail closed at bundle-validation time when provenance is dirty or lacks a
  concrete git revision;
- validate stable claim-label vocabularies for builder surface, client path
  coverage, chain evidence, ZK evidence, local synthetic projection, and exact
  structured-claims-to-evidence agreement;
- validate builder-visible candidate status/deferral labels, inclusion policy
  labels, filtering source labels, and filtering count monotonicity;
- validate manifest stream-config execution-policy labels, workload-mix
  labels/patterns, positive timing/worker/pool bounds, arrival-rate labels, and
  block-time millisecond/second consistency;
- validate summary report status labels and step status labels;
- validate metric privacy labels, unit labels, finite values, and nonempty
  dimensions;
- validate calibration artifact kind/mode/backend labels, positive sample and
  concurrency counts, nonempty latency/size arrays, and nonempty limitation
  text;
- validate manifest and claims backend/proof-backend labels, manifest opening
  and confirmation source labels, and manifest chain backend label/kind
  agreement;
- validate `validation.json` file rows against the artifact registry and close
  the validation-gate vocabulary;
- validate deterministic plot CSV inputs against rebuilt lifecycle evidence;
- add builder-visible artifact checks;
- add exact-anchor witness checks;
- add claim admission checks for fixture, calibrated, real, local synthetic,
  replay, JSON-RPC, and Reth labels.

Verification:

```text
cargo test -p ghostpool-harness metrics
cargo test -p ghostpool-harness claims
cargo test -p ghostpool-harness boundary
```

### Slice P6. Mempool Scale Scenarios

Goal: implement E4 and E5 as the first paper-scale performance experiments.

Work:

- run 1k, 10k, and 100k pool-size sweeps;
- support arrival rates below, near, and above capacity;
- measure backlog, candidate snapshot cost, admission delay, inclusion delay,
  pool memory, verifier queue depth, worker saturation, and per-verification
  verifier wait/service distributions;
- compare fixture, modeled-queue calibrated, and 1k proof-corpus-replay anchor
  verifier behavior. `logical-delay` remains available for wall-clock sanity
  checks, but it is not the primary 10k/100k paper-scale claim path.

Verification:

```text
cargo run -p ghostpool-harness -- run mempool-scale --pool-size 1000 --artifact-mode summary
cargo run -p ghostpool-harness -- aggregate target/eval/<experiment-id>
```

### Slice P7. Calibration And Narrow Bench Import

Goal: make narrow measurements usable without making them standalone claims.

Work:

- add prover calibration output;
- add verifier calibration output with concurrency sweep;
- add envelope size measurement;
- import crate-local bench results if needed;
- normalize all outputs through manifest, metrics, claims, and validation.

Verification:

```text
cargo run -p ghostpool-harness -- calibrate prover --samples 10
cargo run -p ghostpool-harness -- calibrate verifier --samples 10
cargo run -p ghostpool-harness -- measure envelope-size
```

### Slice P8. Adversarial, Latency, And Retention Scenarios

Goal: implement the remaining minimal and stretch system experiments.

Work:

- implement E6 end-to-end latency;
- implement E7 adversarial invalid-workload mixes and burst-pressure sweeps;
- implement E8 nullifier retention, pruning, and synthetic reorg cost;
- keep unsupported live/Reth claims gated; executable Reth slices may claim
  only the concrete canonical-header artifacts and prepare-only exact-witness
  artifacts they record.

Verification:

```text
cargo run -p ghostpool-harness -- run adversarial --artifact-mode summary --users generated:3 --rounds 1
cargo run -p ghostpool-harness -- run retention --artifact-mode summary
cargo run -p ghostpool-harness -- run retention --artifact-mode full --confirmed-batch-size 2 --reorg-depth-blocks 2
cargo run -p ghostpool-harness -- run local-stream-e2e --artifact-mode summary
```

### Slice P9. Aggregation, Plot Inputs, And Paper Package

Goal: produce paper-ready tables without weakening claim labels.

Work:

- aggregate runs only when labels are compatible;
- support an explicit suite mode for heterogeneous E1-E10 coverage audits
  without weakening the default compatible-label aggregate;
- make E10 suite coverage fail closed unless the package contains canonical Reth
  header observations, exact-witness prepare-only evidence, and a live
  submit/include/confirm latency bundle with `live_submission_transport=true`,
  confirmed-nullifier event artifacts, lifecycle artifact files, and required
  latency steps present; header-only or prepare-only Reth runs must remain
  incomplete by themselves;
- emit `summary.csv`, `claims.csv`, `validation.csv`, `figures.csv`, and
  per-figure plot-ready CSV bundles;
- generate minimal paper evaluation package index and suite coverage summary;
- ensure every figure can be traced to run IDs and validation status.

Verification:

```text
cargo run -p ghostpool-harness -- aggregate target/eval/<experiment-id>
cargo run -p ghostpool-harness -- aggregate target/eval/<suite-root> --suite
```

### Slice P10. Final Acceptance Review

Goal: prove the evaluation harness is ready for paper experiments.

Work:

- run minimal paper package at reduced scale for smoke validation;
- run at least one larger summary-mode scale test;
- complete multi-agent review focused on architecture, claim discipline,
  metrics validity, and boundary leakage;
- update evidence contract with the exact labels now supported.

Verification:

```text
cargo fmt --check
cargo test -p ghostpool-harness
cargo test -p ghostpool-mempool
cargo test -p ghostpool-chain
cargo run -p ghostpool-harness -- run local-stream --profile evidence --artifact-mode full
cargo run -p ghostpool-harness -- run mempool-scale --pool-size 1000 --artifact-mode summary
cargo run -p ghostpool-harness -- aggregate target/eval/<experiment-id>
```

## Minimal Paper Package

Implement and validate this package first:

1. E1 boundary-correctness stream with full artifacts.
2. E2 prover calibration with 100 to 1000 samples when feasible.
3. E3 verifier calibration with concurrency sweep.
4. E4 100k-scale mempool experiment with fixture verifier.
5. E5 1k/10k/100k-scale mempool matrix with `modeled-queue` calibrated
   verifier evidence derived from real verifier calibration samples.
6. E5 1k proof-corpus-replay anchor matrix if a 100 to 1000 proof corpus is
   available. Do not claim 10k/100k real proof verification unless those proofs
   are actually verified for that run.
7. E6 local-stream e2e latency experiment.
8. E7 adversarial invalid-workload experiment, including the current
   invalid-opening, duplicate-nullifier, malformed-ciphertext, invalid-proof,
   honest-underpriced, forged-underpriced, and stale-anchor executable slice
   plus the local 1/10/100-round burst-pressure preset rows.
9. E8 confirmed-nullifier retention/reorg/readmission experiment.
10. E10 Reth evidence package with canonical header observations,
    exact-witness prepare-only client evidence, and live submit/include/confirm
    latency evidence imported from operator-produced real sidecar/Reth runs
    when operator infrastructure is available. The import path validates the
    operator JSON against the checked-in draft-2020-12 input schema and
    validates supplied lifecycle arrays against the checked-in artifact schemas.
    The live-submit source attestation must preserve operator provenance,
    endpoint fingerprints, a deterministic hash over the imported users, latency
    steps, and lifecycle record arrays, and a contiguous captured Reth block
    range, and suite aggregation must count it only when the source, event, witness,
    replay-input, transaction, inclusion, filtering, and positive-latency
    artifacts all validate. E10 and suite preset artifacts include the
    operator schema under
    `operator-input-schemas/`, an operator schema index, and the nested record
    schemas required for preflight validation before execution. The harness also
    exposes `ghostpool-harness measure reth-live-submit-evidence-hash --input
    <json> --out <patched-json>` so operators can compute the exact source
    `evidence_records_hash` without reimplementing the artifact hash framing.
11. Minimal artifact-mode, verifier-mode, and calibration-model ablations.

This supports the paper claim that GhostPool preserves the required
identity-critical privacy boundaries while maintaining analyzable mempool
behavior under measured or calibrated proof-verification pressure.

## Claims After Completion

Allowed claims, if validation passes:

- local synthetic actor-boundary correctness;
- exact-anchor user witness workflow inside the harness;
- encrypted candidate builder selection under public metadata only;
- fixture-backed non-cryptographic mempool scaling;
- real prover and verifier micro-cost distributions for measured backends;
- calibrated large-scale mempool behavior using `modeled-queue` evidence
  derived from real verifier calibration samples;
- 1k verifier-cost anchor behavior using `proof-corpus-replay`, with explicit
  corpus size, sampling, and binding metadata, without claiming that each
  generated workload envelope has a matching real proof;
- local synthetic end-to-end prepare, submit, include, and confirmation timing;
- adversarial workload rejection behavior under the implemented local stream;
- confirmed-nullifier retention and synthetic reorg rollback behavior under the
  implemented local stream;
- Reth canonical-header observation and, when explicitly run, prepare-only
  exact-block JSON-RPC witness/client-preparation evidence;
- live Reth submission, inclusion, confirmation, and latency only from a
  validation-passing live-submission bundle that records
  `live_submission_transport=true`, lifecycle files, confirmed-nullifier event
  artifacts, required positive latency steps, and an operator source attestation
  preserved as `evidence/live_submission_source.json` with endpoint
  fingerprints and captured Reth block-range binding.

Disallowed claims until separate evidence exists:

- 100k real proof-bound transaction admission unless all 100k proofs are
  generated for their corresponding envelopes;
- production-admission ZK completion from fixture or calibrated runs;
- exact EVM execution cost from nonce-only local synthetic projection;
- live Ethereum txpool or payload-builder integration from local synthetic
  evidence;
- live Reth txpool submission, payload-builder handoff, inclusion,
  confirmation, or latency from `reth-live-prepare` prepare-only evidence;
- builder privacy beyond the explicitly audited builder-visible surface.

## Start Condition

Implementation can begin after this document, the experiment plan, and the
harness design document are committed or otherwise treated as the active working
spec. The first implementation task should be Slice P0, because it produces the
gap checklist that prevents accidental compatibility shims or legacy lifecycle
preservation.
