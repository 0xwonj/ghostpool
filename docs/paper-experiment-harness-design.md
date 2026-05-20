# GhostPool Paper Experiment Harness Design

Date: 2026-05-17

Status: ideal design target for paper evaluation. This document defines how the
harness should evolve so the experiments in
[`paper-experiment-plan.md`](./paper-experiment-plan.md) can be run with
paper-grade reproducibility, claim discipline, and actor-boundary evidence.

This is not a replacement for the local stream architecture. The local stream
documents define protocol ownership and correctness boundaries. This document
defines the experiment control plane, measurement plane, artifact plane, and
claim-audit plane that should sit around that architecture.
Implementation sequencing is consolidated in
[`paper-evaluation-master-plan.md`](./paper-evaluation-master-plan.md).

Source documents reviewed:

- [`paper-experiment-plan.md`](./paper-experiment-plan.md)
- [`evidence-contract.md`](./evidence-contract.md)
- [`harness-architecture.md`](./harness-architecture.md)
- [`design/local-synthetic-stream-harness.md`](./design/local-synthetic-stream-harness.md)
- [`design/local-synthetic-stream-implementation-plan.md`](./design/local-synthetic-stream-implementation-plan.md)
- [`implementation-scope-research.md`](./implementation-scope-research.md)
- [`implementation-master-plan.md`](./implementation-master-plan.md)

## Purpose

The paper harness should answer one question:

> Under controlled and reproducible conditions, does the encrypted admission
> design preserve the required privacy boundaries while maintaining useful
> mempool behavior under load?

To answer that convincingly, the harness must do more than run a local demo. It
must:

- execute the same actor boundaries as the implemented protocol path;
- generate workloads that stress admission, replacement, confirmation,
  nullifier filtering, proof cost, and chain anchoring;
- measure each cost at the right boundary;
- separate real measurements from calibrated models and fixtures;
- produce artifacts that can recreate every plotted claim;
- fail closed when data visibility, nonce sourcing, or claim labels drift.

## Definition Of Paper-Complete

A harness is paper-complete when every reported figure can be traced to:

1. a committed run configuration;
2. deterministic workload inputs or recorded live inputs;
3. exact backend, proof, calibration, and artifact labels;
4. machine-readable metrics and raw-enough evidence for audit;
5. an explicit `claims.json` entry stating what the result may and may not
   support;
6. an automatic validation report showing that no actor-boundary or privacy
   artifact rule was violated.

Paper-complete does not mean live Ethereum integration is finished, full EVM
execution exists, or production-admission ZK has been implemented. Those are
separate claim labels. Paper-complete means the harness makes the current
evidence exact, reproducible, and hard to overclaim.

## Design Principles

1. **One protocol path, many experiment controls.** Experiments vary workload,
   backend, proof mode, timing, capacity, and artifact mode. They do not fork
   the protocol state machine.

2. **Small public mode surface.** The harness exposes only:
   `profile = evidence | evaluation`,
   `artifact_mode = full | summary`, and
   `prover_mode` or `verifier_mode = fixture | calibrated | real`.
   Lower-level details such as logical delay, CPU stress, sample corpus, or
   replay timing are manifest fields, not top-level paper modes.

3. **Actor boundaries are runtime assertions.** Boundary rules are not only
   documentation. The harness should validate that builder-visible records and
   APIs never contain sender, nonce, value, calldata, signed transaction bytes,
   decrypted payload bytes, or private projection registry values.

4. **Exact anchors remain mandatory.** `ChainView` owns block/head/anchor view
   only. Account nonce, balance, trie, and proof state stay in the chain
   provider or witness provider. User nonce comes from the exact account
   proof/state at the selected anchor.

5. **Projection is labeled local simulation.** The default local projection is
   nonce-only. It is not EVM execution and must never be plotted or described as
   exact Ethereum execution cost.

6. **Measurement must not change semantics.** Full artifacts, summary
   artifacts, histograms, and counters must observe the same logical run. They
   may change I/O overhead and retention detail, but not admission,
   selection, confirmation, or projection decisions.

7. **Calibration is a claim type, not a shortcut.** Calibrated proof or verifier
   cost must reference a real calibration artifact and must report the model
   used to apply that distribution.

8. **Every result is replayable or reproducible.** Local synthetic runs should
   be deterministic by seed. Live or host-dependent runs should be recordable
   into replay input artifacts.

## Public Configuration Surface

The ideal harness should keep the visible configuration compact.

```text
scenario = local-stream | proof-calibration | verifier-calibration |
           local-stream-performance | local-stream-e2e |
           local-stream-adversarial | local-stream-retention |
           envelope-size-analysis | reth-live-admission |
           reth-replay-admission

profile = evidence | evaluation
artifact_mode = full | summary

backend = local-synthetic | replay | json-rpc | reth
clock = virtual | realtime | replay

prover_mode = fixture | calibrated | real
verifier_mode = fixture | calibrated | real
```

Backend labels, event-source labels, replay timing, calibration model, proof
backend, and verifier backend are recorded separately:

```text
backend = local-synthetic
event_source = local-synthetic
proof_backend = sp1-compressed
verifier_mode = calibrated
calibration_model = logical-delay | modeled-queue | proof-corpus-replay
calibration_source = target/eval/calibration/sp1-verify.json
proof_corpus = target/eval/calibration/sp1-proof-corpus/
artifact_mode = summary
```

The command-line surface may expose convenience flags, but the manifest should
normalize them into this shape. The paper should cite the normalized manifest,
not ad hoc CLI spelling.

## Runtime Shape

The ideal paper harness has four planes:

```text
experiment control plane
  -> scenario, workload, run matrix, seeds, repetitions, warmup

protocol execution plane
  -> users, client preparation, mempool, builder, confirmation, chain events

measurement plane
  -> timers, counters, histograms, memory, queue depths, throughput

artifact and claim plane
  -> manifest, metrics, evidence logs, plots, claims, validation report
```

These planes should be separated in code. A measurement or artifact component
may observe protocol events, but it must not decide admission, builder
selection, nonce sourcing, or chain projection.

## Harness And Microbenchmark Boundary

The official paper evaluation entry point should be the paper harness. A result
is admissible for a paper claim only when it is represented as a harness
artifact bundle and passes the same manifest, metrics, claim, and validation
checks as any system-level run.

This does not mean every measurement must execute inside one monolithic
scenario loop. Narrow component benchmarks are allowed when they measure a
single isolated cost that the harness later consumes or aggregates:

- proof generation latency and proof size;
- proof verification latency under fixed concurrency;
- envelope serialization, deserialization, and byte size;
- narrow cryptographic primitive timings;
- isolated mempool operation cost for insert, replacement, snapshot, and
  pruning.

Those narrow measurements may live as crate-local Criterion benches, a thin
`eval-bench` crate, or subcommands under `ghostpool-harness`. The implementation
location is secondary. The contract is that every such runner must emit the same
paper artifact shape:

```text
target/eval/<experiment-id>/
  manifest.json
  metrics.json or metrics.csv
  claims.json
  validation.json
  calibration/<optional calibration artifacts>
```

The harness orchestrator should either execute these runners directly or import
their output before aggregation. A standalone bench output must not become a
paper claim by itself.

Recommended command shape:

```text
ghostpool-harness run local-stream ...
ghostpool-harness run mempool-scale ...
ghostpool-harness calibrate prover ...
ghostpool-harness calibrate verifier ...
ghostpool-harness measure envelope-size ...
ghostpool-harness aggregate ...
```

The calibration and measurement commands may delegate internally to crate-local
bench code, but they should normalize all outputs through the harness artifact
and claim-audit layer.

System-level claims must stay inside the harness scenario/runtime path:

- mempool throughput and saturation under arrivals;
- adversarial valid/invalid mixes;
- end-to-end user latency;
- builder inclusion and confirmation behavior;
- reorg, pruning, and retained-nullifier behavior;
- local synthetic, replay, JSON-RPC, or Reth integration evidence.

Bench-only evidence is useful as calibration input or micro-cost evidence. It is
not sufficient for end-to-end protocol, privacy-boundary, or integration claims.

### Required Components

| Component | Ownership |
| --- | --- |
| `ExperimentOrchestrator` | Expands run matrix, repetitions, seeds, warmup, output directories. |
| `ScenarioRunner` | Runs one protocol state machine such as `local-stream`. |
| `WorkloadGenerator` | Produces users, arrivals, invalid mixes, replacements, bursts, and traces. |
| `ClockDriver` | Emits logical arrivals, block slots, verification completions, and replay events. |
| `HarnessRuntime` | Holds chain view, backend, users, mempool, verifier/prover handles, builder, artifacts. |
| `ProofCostController` | Applies `fixture`, `calibrated`, or `real` proof/prover/verifier behavior. |
| `BuilderPolicy` | Selects encrypted inclusion candidates using public metadata only. |
| `ConfirmationMaterializer` | Converts selected encrypted candidates plus restricted projection records into chain projection input. |
| `MetricsRecorder` | Emits counters, histograms, queue-depth series, memory samples, and throughput windows. |
| `ArtifactSink` | Writes full or summary bundles with privacy classes. |
| `ClaimAuditor` | Checks artifact labels and blocks unsupported claims. |
| `BoundaryAuditor` | Checks builder-visible records and APIs for hidden-field leaks. |

## Event And Clock Model

The current block-start-only submission model is too coarse for paper
performance experiments. The ideal harness should use an event queue:

```text
TxArrival(user, template, scheduled_time)
ProofReady(envelope_id, scheduled_time)
VerifyReady(envelope_id, scheduled_time)
BlockSlot(block_number, scheduled_time)
ChainEventReady(chain_event, scheduled_time)
ReplayInput(record_id, scheduled_time)
```

`virtual` clock:

- executes events in timestamp order without sleeping;
- preserves deterministic ordering by `(time, event_kind, sequence)`;
- is the default for paper-scale local synthetic experiments.

`realtime` clock:

- sleeps until the next logical event time;
- should produce the same logical decisions as virtual time for the same seed;
- is useful for demos, soak tests, and observing live resource behavior.

`replay` clock:

- follows recorded event timestamps, scaled timestamps, or as-fast-as-possible
  replay;
- must preserve recorded event order;
- must record whether logical timing or wall-clock timing was used.

User transaction submission should be modeled as arrivals inside the block
interval, not as a single batch at the beginning of each block. The block slot
then samples the mempool state at that logical time and the builder sees only
the encrypted inclusion candidates admitted by then.

## Workload Model

The workload generator should produce all inputs from a seed, a trace file, or
a recorded live input bundle. The scenario consumes workload events; it does not
hard-code experiment distributions.

### User Population

User generation must include:

- deterministic signing keys and addresses for local synthetic runs;
- starting nonce and balance in the local synthetic account trie;
- per-user transaction template;
- per-user arrival process;
- per-user pending limit;
- optional hot-account grouping;
- optional replacement policy.

The user actor must never use an internal counter as authoritative nonce. For
every prepared transaction, it queries exact account state/proof for the
selected anchor.

### Arrival Processes

Required arrival models:

| Model | Purpose |
| --- | --- |
| `deterministic-interval` | Stable baseline throughput and latency experiments. |
| `poisson` | Queueing and saturation experiments with randomized arrivals. |
| `bursty` | Stress valid traffic under short spikes. |
| `trace` | Replay recorded arrival times or generated paper traces. |

These are workload fields, not harness profiles. The paper profile remains
`evidence` or `evaluation`.

### Transaction Mixes

The generator should support:

- valid fresh encrypted submissions;
- replacement attempts with sufficient fee bump;
- replacement attempts with insufficient fee bump;
- duplicate nullifiers;
- stale-anchor submissions;
- future-nonce submissions when a negative test intentionally bypasses the
  normal user actor;
- underpriced submissions;
- invalid proof envelopes;
- bad ciphertext or commitment binding;
- confirmed-nullifier resubmission;
- oversized envelopes, if envelope limits exist.

Negative workloads must preserve claim clarity. For example, a future-nonce
negative test may construct an invalid envelope to test admission rejection, but
that run must not be labeled as full client-path coverage if it bypasses normal
client preparation.

### Capacity Controls

The harness should make saturation explicit:

```text
arrival_rate_tps
builder_capacity_per_block
verify_workers
prove_workers
max_pool_size
max_in_flight_per_user
anchor_confirmations
block_time_ms
reorg_horizon
```

Every capacity control should appear in `manifest.json` and every plot should
include the subset needed to interpret the result.

## Proof, Prover, And Verifier Cost Model

The harness needs one interface for proof cost, but three claim labels.

### `fixture`

Use for non-cryptographic mempool scale experiments:

- fixture-accepted proof behavior;
- deterministic failure injection for invalid-proof workloads;
- no claim of ZK proving or verifying cost;
- useful for isolating mempool data-structure and artifact overhead.

### `real`

Use when every measured operation executes the selected backend:

- real prover for proof generation calibration;
- real verifier for verification calibration;
- real proof artifacts or receipts when the backend requires them;
- backend manifest hash, verifying key, program image, SDK version, and proof
  size policy recorded in the manifest.

### `calibrated`

Use for large-scale runs where executing 100k real proofs is impractical:

- calibration source must come from a real `real` run;
- calibration artifact hash must be recorded;
- sampled latency distribution and model must be recorded;
- the default model should be logical delay, because it models queueing and
  backpressure without claiming CPU contention;
- proof-corpus replay may be used as a CPU-contention stress model, but remains
  an internal manifest field rather than a top-level mode.

Supported calibrated verifier models:

| Model | Behavior | Use |
| --- | --- | --- |
| `logical-delay` | Draw latency samples from a real verifier calibration artifact and inject wall-clock verifier delay. | Optional wall-clock sanity check. |
| `modeled-queue` | Draw latency samples from a real verifier calibration artifact and emit deterministic queue snapshots without sleeping. | Primary queueing and backlog model for large 10k/100k runs. |
| `proof-corpus-replay` | For each synthetic admission, verify one sampled proof from a fixed real proof corpus using round-robin or seeded-random sampling. | 1k verifier-cost anchor using real verifier work; not a claim that each generated workload envelope has a matching real proof. |

`proof-corpus-replay` must still be labeled `calibrated` unless every replayed
proof is generated for, and cryptographically bound to, the corresponding
synthetic envelope. The manifest must record corpus size, corpus hash, sampling
policy, verifier backend, proof backend, and binding status. Queue artifacts
must also label whether queue timings are `measured-wall-clock` or
`modeled-queue`.

The measured output must keep real, calibrated, and fixture numbers separate.
No headline result should mix them without a decomposition.

## Mempool Load Path

The ideal performance path should model admission as a staged pipeline:

```text
arrival
  -> parse and public envelope validation
  -> pre-proof rejection checks
  -> verifier queue
  -> proof verification or calibrated delay
  -> admission policy
  -> nullifier conflict or replacement check
  -> pool insert/update
  -> encrypted candidate exposure
```

Metrics should capture each stage:

```text
arrival_to_submit
submit_public_validation_latency
preproof_reject_latency
verifier_queue_wait
verify_latency
postproof_admission_latency
pool_insert_latency
candidate_exposure_latency
```

The pipeline should expose queue depths over time:

```text
pending_arrivals
verifier_queue_depth
admitted_pool_size
candidate_count
replacement_pending_count
```

This is necessary for convincing saturation and DoS experiments. Throughput
alone is not enough; reviewers need to see where the system backs up.

## Builder And Confirmation Path

The builder path must remain a narrow public-metadata selection surface:

```text
encrypted inclusion candidates
  -> public builder policy
  -> selected encrypted candidate references
  -> restricted confirmation materializer
  -> nonce-only projection input
  -> canonical block event with confirmed nullifier artifacts
  -> mempool filtering
```

The ideal harness should validate this path in two ways:

1. static schema validation of builder-visible artifact files;
2. runtime boundary assertions that builder policy functions are not passed
   hidden fields or projection registry values.

Builder metrics:

```text
candidate_snapshot_latency
candidate_count
selection_latency
included_count
capacity_unused
public_ordering_key_distribution
```

Confirmation metrics:

```text
projection_materialization_latency
chain_append_latency
state_root_rebuild_latency
confirmed_artifact_count
mempool_filter_latency
filtered_count
```

## Chain Backend Requirements

### Local Synthetic

Local synthetic should support:

- multi-account trie snapshots at every block;
- exact-block account proof lookup by `(chain_id, address, anchor)`;
- nonce-only projection by default;
- optional conservative balance-debit projection with separate labels;
- canonical block event emission with confirmed nullifier artifacts;
- deterministic reorg injection for retention experiments;
- snapshot retention and pruning controls.

It must not execute EVM bytecode, produce receipts, or claim live-chain
performance.

### Replay

Replay should consume artifact inputs rather than internal Rust objects:

```text
events.jsonl
users.jsonl
txs.jsonl or envelopes.jsonl
witnesses.jsonl
calibration.json
config.json
manifest.json
```

Client-path replay requires signer providers and exact-block witnesses. If the
replay starts from prepared envelopes, it must use a separate claim label
because it bypasses user client preparation.

### JSON-RPC And Reth

Live backends should reuse the same scenario state machines:

- exact block hash anchors;
- `eth_getProof` or database proof lookup at that exact block;
- GhostPool client preparation against the real anchor and exact witness;
- real proof generation when the selected backend is admission-relevant for the
  experiment, with SP1 compressed as the preferred E10 paper path when the ELF
  is available;
- canonical hash-number checks;
- block-scoped confirmed-nullifier extraction when available;
- explicit labels when confirmed-nullifier artifacts are externally supplied or
  absent.

Reth anchor lookup alone is not txpool, payload-builder, or live nullifier
integration evidence. Reth-anchored proof generation strengthens the
client-preparation evidence, but it is still not on-chain GhostPool state
mutation or production deployment unless a separate deployed integration exists.

Suite aggregation exposes two admission modes for this boundary. Development
admission accepts exact-witness prepare evidence with fixture/native proof
backends so the harness, schema, and figure pipeline can be developed quickly.
Strict paper admission requires the `reth-sp1-prepare` evidence tier before the
Reth-anchored proof-generation claim is admitted; the live-submit claim remains
dependent on an operator-produced `reth-live-submit` bundle.

## Metrics Schema

The harness should emit both raw time series and summarized tables.

Required metric families:

| Family | Examples |
| --- | --- |
| Admission | submitted, admitted, rejected, reject reason, admission latency. |
| Proof | prove latency, verify latency, queue wait, worker utilization, proof size. |
| Pool | pool size, candidate count, insert latency, replacement count, memory. |
| Builder | candidate snapshot cost, selection latency, included count, unused capacity. |
| Chain | append latency, state-root rebuild latency, pruning latency, reorg rollback. |
| User | preparation latency, anchor wait, pending time, inclusion delay. |
| Artifact | records written, bytes written, artifact write latency. |
| System | CPU, RSS, optional allocator stats, host load. |

Latency summaries should include at least:

```text
count
min
p50
p90
p95
p99
max
mean
stddev
```

For paper plots, the harness should emit plot-ready CSV files rather than
requiring researchers to parse large JSONL files manually.

## Artifact Layout

The ideal output bundle:

```text
target/eval/<run-id>/
  manifest.json
  summary.json
  claims.json
  validation.json
  metrics.jsonl
  metrics.csv
  plots/
    *.csv
  schemas/
    manifest.schema.json
    claims.schema.json
    metrics.schema.json
  evidence/
    events.jsonl
    blocks.jsonl
    scheduler.jsonl
    users.jsonl
    txs.jsonl
    witnesses.jsonl
    inclusion_candidates.jsonl
    inclusions.jsonl
    projection_links.jsonl
    account_state.jsonl
    filtering.jsonl
    errors.jsonl
  calibration/
    proof-calibration.json
    verifier-calibration.json
    proof-corpus-manifest.json
```

`profile = evidence` and `artifact_mode = full` should write the full evidence
set. `profile = evaluation` and `artifact_mode = summary` should write
summaries, metrics, plots, validation, and enough sampled or aggregate evidence
to audit labels without making JSONL I/O dominate the benchmark.

The manifest must state when a file is omitted because of `artifact_mode =
summary`.

## Privacy Classes

Every artifact schema should declare one of:

| Class | Meaning |
| --- | --- |
| `builder-visible` | Contains only fields available to builder policy. |
| `validator-visible` | Contains validator/mempool public or admission data. |
| `user-private` | Contains user-local diagnostics such as address or nonce. |
| `restricted-simulator` | Contains private projection or generated-ground-truth data. |
| `aggregate` | Contains metrics that cannot reconstruct hidden transaction data. |

The boundary auditor should fail a run if a `builder-visible` artifact contains
restricted fields:

```text
sender
address
nonce
value
calldata
signed_tx
signed_transaction_bytes
decrypted_payload
plaintext_payload
projection_record
private_projection
```

Restricted files may exist for local evidence runs, but figures must never
describe them as builder inputs.

## Claims And Validation

`claims.json` should be generated from structured labels, not handwritten text.

Required claim fields:

```text
scenario
profile
artifact_mode
backend
event_source
prover_mode
verifier_mode
proof_backend
calibration_source
calibration_model
proof_corpus_hash
proof_corpus_manifest_hash
proof_corpus_size
proof_corpus_sampling
proof_corpus_binding
local_synthetic_projection
client_path_coverage
builder_surface
chain_evidence_label
zk_evidence_label
unsupported_claims
limitations
```

`validation.json` should include:

- schema validation result for every artifact file;
- boundary-audit result;
- deterministic replay hash for local synthetic runs;
- metrics consistency checks;
- count reconciliation across submitted, admitted, candidate, included,
  confirmed, and filtered records;
- exact-anchor witness checks;
- proof calibration hash checks when calibrated mode is used;
- proof-corpus hash, source-manifest hash, sampling, and binding checks when corpus replay is used;
- dirty worktree and command-line capture.

If validation fails, the run should be marked unusable for paper figures even if
the executable exits successfully.

## Reproducibility Workflow

Every paper experiment should have three generated files:

```text
experiment.toml
run-matrix.json
reproduce.sh
```

`experiment.toml` defines the scenario and workload. `run-matrix.json` records
the expanded parameter sweep. `reproduce.sh` runs the exact commands with
fixed seeds and output paths.

For large experiments, the orchestrator should produce:

```text
target/eval/<experiment-id>/
  matrix.json
  runs/<run-id>/
  aggregate/
    summary.csv
    claims.csv
    validation.csv
    plots.csv
```

The aggregate step must refuse to combine runs with incompatible labels, such
as mixing `fixture`, `calibrated`, and `real` proof costs into one unlabeled
series.

## Experiment Coverage Map

| Experiment | Required harness capabilities |
| --- | --- |
| E1 Boundary-correctness stream | `profile=evidence`, full artifacts, boundary auditor, exact-anchor witness checks, deterministic multi-block stream. |
| E2 Proof generation calibration | real prover runner, proof corpus writer, proof size metrics, prover memory capture where available. |
| E3 Proof verification calibration | real verifier runner, persisted proof corpus, concurrency sweep, calibration artifact writer. |
| E4 Fixture mempool scale | interval arrivals, large unique envelope generation, fixture verifier, summary artifacts, pool/memory metrics. |
| E5 Calibrated verifier scale | calibration ingestion, verifier worker queue, modeled-queue full matrix, 1k proof-corpus-replay anchor, saturation metrics. |
| E6 End-to-end user latency | per-stage user timers, prover and verifier cost labels, virtual and realtime clock comparison. |
| E7 Adversarial workloads | invalid mix generator, pre-proof and post-proof rejection metrics, candidate pollution check. |
| E8 Retention and reorg | block-indexed nullifier store metrics, pruning controls, deterministic reorg injection. |
| E9 Bandwidth and artifact size | envelope/proof/public-input size extraction, backend-specific size summaries. |
| E10 Reth/live integration | exact-block live witness path, event recorder, SP1 prepare evidence tier for strict admission, live-submit source attestation import, replay path, explicit live/replay claim labels. |

## Verification Gates

Each run should pass these gates before it is paper-usable:

1. **Config gate:** normalized config contains all required labels and no
   unsupported mode combinations.
2. **Schema gate:** all JSON/CSV outputs match checked-in schemas.
3. **Boundary gate:** builder-visible APIs and artifacts contain no hidden
   fields.
4. **Anchor gate:** all user nonces came from exact-anchor account proof/state.
5. **Count gate:** lifecycle counts reconcile across submitted, admitted,
   candidates, inclusions, confirmations, and filtering.
6. **Calibration gate:** calibrated runs reference valid real calibration
   artifacts.
7. **Claim gate:** `claims.json` permits every requested plot label and blocks
   unsupported claims.
8. **Reproducibility gate:** deterministic local runs reproduce the same
   logical event hashes with the same seed.

## Implementation Priorities

The most useful order is:

1. interval-based arrival scheduler and virtual event queue;
2. metrics recorder with latency histograms and count reconciliation;
3. `evidence` and `evaluation` profiles with `full` and `summary` artifact
   modes;
4. boundary and claim auditors;
5. proof/prover/verifier calibration artifact writer;
6. calibrated proof/verifier adapters with modeled-queue and proof-corpus-replay
   worker queues, plus logical-delay as an optional sanity model;
7. large unique-envelope generator for 100k-scale mempool experiments;
8. adversarial workload generator;
9. deterministic reorg and retention workloads;
10. replay/record pipeline for live or host-dependent experiments.

This order makes the existing local synthetic stream progressively more useful
for paper figures without broadening the claim surface prematurely.

## Non-Goals

The paper harness should not:

- introduce legacy one-shot lifecycle compatibility;
- expose old opened-payload builder paths as a default or alias;
- multiply public proof modes beyond `fixture`, `calibrated`, and `real`;
- let `ChainView` own account state;
- let the builder inspect private projection data;
- treat local synthetic projection as EVM execution;
- treat calibrated proof cost as real proof execution;
- treat Reth anchor lookup as txpool or payload-builder integration.

## Open Design Questions

These should be decided before final paper experiments:

1. Which calibration distribution format is stable enough for checked-in
   schema validation?
2. Should memory measurement use platform-specific RSS only, allocator stats,
   or both?
3. What is the minimum replay input needed to reproduce client-path runs
   without storing private live keys?
4. Which plots require full artifacts and which can rely on summary artifacts
   plus validation?
5. How should host-dependent CPU contention modeling be labeled if it is added
   after logical-delay calibration?
