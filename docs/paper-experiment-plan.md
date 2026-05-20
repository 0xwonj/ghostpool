# GhostPool Paper Experiment Plan

Date: 2026-05-17

Status: experiment definition draft. This document defines paper-facing
experiments only. It is not an implementation plan and does not promote any
claim beyond the evidence labels recorded by the generated artifacts.
Implementation sequencing is consolidated in
[`paper-evaluation-master-plan.md`](./paper-evaluation-master-plan.md).

Source documents reviewed:

- [`evidence-contract.md`](./evidence-contract.md)
- [`paper-experiment-harness-design.md`](./paper-experiment-harness-design.md)
- [`paper-storyline.md`](./paper-storyline.md)
- [`implementation-scope-research.md`](./implementation-scope-research.md)
- [`forward-implementation-plan.md`](./forward-implementation-plan.md)
- [`harness-architecture.md`](./harness-architecture.md)
- [`protocol-spec.md`](./protocol-spec.md)
- [`rust-architecture.md`](./rust-architecture.md)

## Evaluation Thesis

GhostPool's paper evaluation should not be framed as only a proof-system
benchmark. The central question is whether the admission layer can hide
identity-critical metadata while preserving operational transaction-pool
behavior under pressure.

The experiments should support these narrow claims:

1. The encrypted admission path hides sender and nonce from validators, gossip
   observers, and the builder-facing candidate surface.
2. The shared nullifier namespace preserves conflict detection and confirmed
   filtering without exposing account identity.
3. The mempool can maintain useful throughput, backlog behavior, and candidate
   selection under realistic load when proof verification cost is included or
   modeled.
4. Invalid, stale, duplicate, underpriced, or malformed submissions are rejected
   at the right boundary and do not pollute builder-visible selection.
5. Proof generation and verification costs are measured separately and then
   used conservatively when modeling large-scale mempool load.

The experiments must not claim:

- live Ethereum txpool or payload-builder integration unless a real integration
  artifact exists;
- full EVM execution or exact gas accounting from local synthetic projection;
- production-admission ZK completion from fixture, insecure-native, native
  reference, or compressed-SP1-only evidence;
- builder privacy, MEV prevention, network-origin privacy, fee/gas privacy, or
  full private future-transaction semantics.

## Artifact Rules

Every paper-facing experiment must produce a reproducible artifact bundle.
Benchmark-style bundles must include at least:

```text
manifest.json
summary.json
claims.json
metrics.jsonl or metrics.csv
events.jsonl or an explicit artifact_mode=summary label
plots/ or plot-ready CSV files
```

Every manifest must record:

- git revision and dirty-worktree flag;
- command line and feature flags;
- host CPU, OS/kernel, Rust toolchain, and relevant SDK versions;
- scenario, workload, clock, arrival model, seed, and artifact mode;
- backend labels and real-vs-emulated integration label;
- proof mode, proof backend kind, proof backend manifest hash, and proof size
  policy;
- commitment suite, nullifier H2C suite, encryption binding suite, chain ID,
  protocol version, and admission domain;
- calibration artifact hash when calibrated proof or verifier costs are used;
- local-vs-remote prover profile and witness-disclosure statement.

Benchmark artifacts must additionally record:

- warmup policy;
- sample count and run count;
- concurrency level;
- input sizes and pool sizes;
- freshness window and reorg horizon;
- rejection class distribution;
- full or summary artifact mode;
- whether proof/prover costs are real, calibrated, or fixture-bypassed.

## Harness Experiment Modes

The harness should become the main paper-evaluation surface for all
system-level experiments. Narrow microbenchmarks remain useful only for
isolating individual functions. The target harness control, measurement,
artifact, and claim-audit design is defined in
[`paper-experiment-harness-design.md`](./paper-experiment-harness-design.md).

Recommended harness profiles:

| Profile | Purpose | Artifact mode |
| --- | --- | --- |
| `evidence` | Actor-boundary, correctness, and debug-grade lifecycle evidence. | `full` |
| `evaluation` | Paper-scale metrics without JSONL I/O dominating results. | `summary` |

Recommended artifact modes:

| Mode | Meaning | Paper label |
| --- | --- | --- |
| `full` | Write privacy-classed lifecycle records for audit/debug runs. | `full-artifact-evidence` |
| `summary` | Write aggregate metrics and plot-ready summaries for large runs. | `summary-evaluation` |

Recommended proof/prover/verifier modes:

| Mode | Meaning | Paper label |
| --- | --- | --- |
| `fixture` | Fixture-accepted proof behavior for non-crypto mempool scaling. | `fixture-scale` |
| `calibrated` | Use a measured proof/prover/verifier latency distribution. | `calibrated-scale` |
| `real` | Execute the real proof, prover, or verifier backend for the measured operation. | `real-proof-evidence` |

Do not expose `sampled-real`, `logical-delay`, `cpu-burn`, or similar variants
as top-level harness modes. If needed, record them as internal manifest fields:

```text
verifier_mode = calibrated
calibration_model = logical-delay | modeled-queue | proof-corpus-replay
calibration_source = proof-calibration.json
proof_corpus = target/eval/calibration/sp1-proof-corpus/
```

The default large-scale mempool experiment should use `verifier_mode =
calibrated` with a `modeled-queue` calibration model first. It models queueing
and backpressure from real verifier latency samples without requiring 100k real
proofs or injecting wall-clock sleeps. Proof-corpus replay is a smaller
verifier-cost anchor, not a separate top-level paper mode.

Recommended calibrated verifier models:

| Model | Meaning | Claim boundary |
| --- | --- | --- |
| `logical-delay` | Draws from measured verifier latency distribution and injects wall-clock verifier delay. | Optional sanity check for wall-clock harness behavior. |
| `modeled-queue` | Draws from measured verifier latency distribution and emits deterministic queue snapshots without sleeping. | Primary queueing and backlog model under measured verifier latency. |
| `proof-corpus-replay` | Replays real verification work over a fixed corpus of 100 to 1000 real proofs while admitting synthetic unique envelopes. | 1k verifier-cost anchor, not a claim that every generated workload envelope has a matching real proof. |

`proof-corpus-replay` is useful when CPU contention and verifier worker
saturation matter. It must record corpus size, corpus hash, sampling policy,
verifier backend, and whether replayed proof public inputs are bound to the
synthetic envelopes. Unless that binding is true for every transaction, the run
remains `calibrated`, not `real`.

## Harness And Bench Boundary

The paper harness is the official evaluation surface. System-level experiments
must run through the harness scenario/runtime path so that workload generation,
actor boundaries, metrics, artifacts, and claim labels are audited together.

Separate benches are allowed only for narrow component measurements that feed
the harness:

| Measurement | Preferred representation | Paper use |
| --- | --- | --- |
| Prover latency and proof size | `ghostpool-harness calibrate prover` or crate-local prover bench imported by the harness | Calibration artifact and real prover micro-cost evidence. |
| Verifier latency and concurrency | `ghostpool-harness calibrate verifier` or crate-local verifier bench imported by the harness | Calibration artifact and real verifier micro-cost evidence. |
| Envelope size and serialization | `ghostpool-harness measure envelope-size` or codec bench imported by the harness | Bandwidth and artifact-size evidence. |
| Isolated mempool operations | Crate-local mempool bench imported by the harness | Diagnostic scaling evidence, not an end-to-end throughput claim. |

Any separate bench runner must emit or be converted into the same paper artifact
contract: `manifest.json`, metrics, `claims.json`, `validation.json`, and any
calibration files. A bench result that is not imported into the harness artifact
tree must not be cited as a paper result.

The following must not be bench-only claims:

- 100k mempool capacity under arrivals;
- adversarial workload resilience;
- end-to-end user latency;
- builder inclusion behavior;
- confirmation, pruning, and reorg behavior;
- replay, JSON-RPC, or Reth integration evidence.

## Core Experiment Set

### E1. Boundary-Correctness Stream

Purpose: demonstrate the local protocol flow and privacy boundaries under a
multi-block encrypted stream.

Harness representation:

```text
scenario = local-stream
profile = evidence
backend = local-synthetic
clock = virtual
artifact_mode = full
opening_policy = none
state_projection = nonce-only
verifier_mode = fixture
```

Workload:

- multiple users;
- multiple blocks;
- builder capacity below arrival count for at least one run;
- anchor confirmations 0 and at least one confirmed-anchor-depth run.

Metrics and evidence:

- prepared, submitted, candidate, included, confirmed, filtered counts;
- per-block account nonce transitions;
- builder-visible candidate and inclusion field lists;
- scheduler decisions for stale-anchor and pending-anchor skips;
- `claims.json` limitations.

Paper use:

> Local synthetic evidence that the implemented harness preserves actor/data
> boundaries and selects only encrypted inclusion candidates.

Limitations:

- not live Ethereum;
- not real builder or Reth txpool integration;
- not full EVM execution;
- fixture-native proof evidence is not production-admission ZK evidence.

Required figures/tables:

- actor-boundary table;
- artifact privacy-class table;
- block-by-block candidate/inclusion/filtering trace.

### E2. Proof Generation Calibration

Purpose: measure real proof generation latency and proof size without trying to
generate unrealistic 100k-proof corpora.

Harness or benchmark representation:

```text
scenario = proof-calibration
profile = evaluation
proof_backend = sp1-compressed | future admission-zk backend | native-reference
prover_mode = real
samples = 100..1000
artifact_mode = summary
```

Workload:

- fixed statement shape matching the admission path;
- several representative transaction/account-proof sizes if supported;
- deterministic seeds and persisted public inputs.

Metrics:

- prove latency p50, p90, p95, p99, max;
- proof size distribution;
- prover memory peak if available;
- failure count;
- backend manifest hash and verifier-key/program identity.

Paper use:

> Real prover-cost measurement for the selected backend.

Limitations:

- compressed SP1 evidence is real zkVM integration evidence but not final
  production-admission ZK unless the backend is explicitly admission-eligible;
- sample count must be reported;
- do not extrapolate prover throughput to a 100k mempool run without labeling
  the extrapolation model.

Required figures/tables:

- proof generation latency CDF;
- proof size table by backend and statement size.

### E3. Proof Verification Calibration

Purpose: measure verifier cost separately from mempool data-structure cost.

Harness or benchmark representation:

```text
scenario = verifier-calibration
profile = evaluation
proof_backend = sp1-compressed | future admission-zk backend | native-reference
verifier_mode = real
samples = 1..1000 real proof artifacts
repetitions = enough for stable latency distribution
concurrency = 1, 2, 4, 8, 16
artifact_mode = summary
```

Workload:

- a small persisted proof corpus;
- round-robin proof selection to reduce single-object cache artifacts;
- concurrency sweep.

Metrics:

- verify latency p50, p90, p95, p99;
- verification throughput per core;
- error count;
- CPU utilization if available.

Paper use:

> Measured verifier latency distribution used directly or as calibration input
> for large-scale mempool experiments.

Limitations:

- repeated proof corpora are acceptable for verifier cost, but must be labeled;
- does not measure prover cost;
- does not measure full mempool queueing by itself.

Required figures/tables:

- verification throughput vs concurrency;
- verify latency distribution;
- calibration JSON hash for downstream experiments.

### E4. Mempool Scale With Fixture Verifier

Purpose: isolate mempool data-structure, admission-policy, replacement,
candidate-snapshot, and confirmation-filtering costs without cryptographic
verification dominating the result.

Harness representation:

```text
scenario = local-stream-performance
profile = evaluation
backend = local-synthetic
clock = virtual
arrival_model = deterministic | poisson
users = generated:N
blocks = N
arrival_rate = tx/s
builder_capacity = N per block
verifier_mode = fixture
artifact_mode = summary
```

Workload:

- unique encrypted envelopes;
- pool size sweeps: 1k, 10k, 100k;
- arrival rates below, near, and above builder capacity;
- replacement rate 0 first, then replacement mixes.

Metrics:

- submitted, admitted, rejected, included totals;
- pool size peak and candidate count peak;
- submit latency p50/p95/p99;
- encrypted candidate snapshot latency p50/p95/p99;
- confirmation application latency p50/p95/p99;
- inclusion delay in blocks p50/p95/p99;
- backlog over time;
- memory footprint.

Paper use:

> Non-cryptographic mempool scale and backlog behavior.

Limitations:

- excludes real proof verification/proving cost;
- must not be presented as end-to-end ZK throughput.

Required figures/tables:

- throughput vs arrival rate;
- backlog over time;
- candidate snapshot cost vs pool size;
- memory footprint vs pool size.

### E5. Mempool Scale With Calibrated Verifier

Purpose: estimate large-scale operational behavior under measured verifier
latency without requiring 100k real proofs.

Harness representation:

```text
scenario = local-stream-performance
profile = evaluation
verifier_mode = calibrated
proof_calibration = path/to/proof-calibration.json
calibration_model = logical-delay | modeled-queue | proof-corpus-replay
proof_corpus = path/to/proof-corpus/ # required for proof-corpus-replay
proof_corpus_sampling = round-robin | seeded-random
verify_workers = 1, 2, 4, 8 # 16 is optional stretch coverage
arrival_model = deterministic | poisson
artifact_mode = summary
```

Workload:

- same arrival-rate and pool-size sweeps as E4;
- calibrated verifier samples measured verify latency distribution;
- `modeled-queue` runs cover the full 1k/10k/100k matrix without wall-clock
  verifier sleeps;
- `proof-corpus-replay` variant verifies real proofs from a fixed corpus for
  the 1k anchor matrix while the workload still uses unique synthetic
  envelopes;
- verifier worker semaphore models finite verification parallelism.

Metrics:

- all E4 metrics;
- verifier queue depth;
- verifier wait p50/p95/p99;
- admission delay p50/p95/p99;
- saturation point by verify worker count.

Paper use:

> Large-scale mempool behavior under a measured verifier-overhead model.

With the 1k `proof-corpus-replay` anchor, this also supports a bounded
real-verification claim:

> 1k-scale mempool behavior when verifier workers perform real verifier CPU
> work drawn from a fixed proof corpus.

Limitations:

- does not execute 100k real ZK verifications;
- modeled-queue calibration models queueing but not CPU contention;
- proof-corpus replay does not make synthetic 100k envelopes real proof-bound
  unless every replayed proof is generated for the corresponding envelope.

Required figures/tables:

- admitted throughput vs verify workers;
- backlog and inclusion delay vs arrival rate;
- calibrated vs fixture verifier comparison.
- logical-delay vs proof-corpus-replay comparison when a proof corpus is
  available.

### E6. End-to-End User Latency

Purpose: measure user-facing latency from transaction preparation through
candidate exposure and inclusion.

Harness representation:

```text
scenario = local-stream-e2e
profile = evaluation
clock = virtual | realtime
arrival_model = deterministic | poisson
prover_mode = real | calibrated
verifier_mode = real | calibrated
artifact_mode = summary
```

Workload:

- representative generated users;
- arrival rates below saturation;
- block times matching local synthetic defaults and shorter stress intervals.

Metrics:

- signing latency;
- witness-fetch latency;
- encryption latency;
- proof generation latency;
- submit/admission latency;
- time to candidate exposure;
- time to inclusion;
- time to confirmation;
- inclusion delay in blocks.

Paper use:

> User-facing latency decomposition for the encrypted admission path.

Limitations:

- local synthetic chain timing is not live Ethereum;
- calibrated prover mode must not be presented as real proof generation.

Required figures/tables:

- end-to-end latency stacked breakdown;
- inclusion delay CDF;
- block-time sensitivity table.

### E7. Adversarial And Invalid Workloads

Purpose: show that bad inputs are rejected at the correct boundary and do not
poison builder-visible candidate selection.

Harness representation:

```text
scenario = local-stream-adversarial
profile = evaluation
attack_mix = duplicate | insufficient-replacement | stale-anchor | future-nonce |
             underpriced | invalid-proof | bad-ciphertext | confirmed-resubmit
artifact_mode = summary
```

Workload:

- valid baseline flow;
- increasing invalid fraction: 1%, 10%, 50%, 90%;
- attack bursts against hot accounts and shared anchors;
- replacement mixes with sufficient and insufficient fee bumps.

Metrics:

- rejection reason counts;
- pre-proof rejection count;
- post-proof rejection count;
- reject latency p50/p95/p99 by reason;
- proofs avoided before verification;
- valid transaction latency under attack;
- builder-visible candidate pollution count, which should be zero for rejected
  entries.

Paper use:

> DoS-aware admission behavior and invalid-workload robustness.

Limitations:

- local synthetic attack traffic is not a live network DoS experiment;
- invalid proof fixture behavior is not positive ZK evidence.

Required figures/tables:

- rejection reason breakdown;
- valid latency under attack;
- avoided verification work by rejection class.

### E8. Nullifier Store, Pruning, And Reorg Cost

Purpose: measure confirmed-nullifier storage growth, pruning, filtering, and
reorg rollback costs.

Harness representation:

```text
scenario = local-stream-retention
profile = evaluation
reorg_horizon_blocks = sweep
confirmed_batch_size = sweep
reorg_depth = 0 | 1 | 2 | horizon
artifact_mode = summary
```

Workload:

- long stream with sustained inclusion;
- confirmed-nullifier batch sizes 1, 100, 1000, 10000 where practical;
- reorg events in synthetic or replay mode when available.

Metrics:

- confirmed store size over time;
- pruning latency;
- apply-chain-event latency;
- rollback latency;
- revalidated candidate count after reorg;
- memory footprint.

Paper use:

> Shared nullifier namespace lifecycle and retention cost.

Limitations:

- synthetic reorgs are not real Ethereum reorg evidence;
- real-chain extraction requires future Reth event-source artifacts.

Required figures/tables:

- store size vs time;
- pruning and reorg cost vs horizon;
- confirmation batch cost.

### E9. Bandwidth And Artifact Size

Purpose: quantify the per-transaction overhead introduced by encrypted
admission artifacts.

Harness or offline representation:

```text
scenario = envelope-size-analysis
proof_backend = each measured backend
samples = N
artifact_mode = summary
```

Metrics:

- envelope byte size;
- ciphertext size;
- proof size;
- public input size;
- builder-visible candidate size;
- confirmed-nullifier artifact size;
- optional opening diagnostic size.

Paper use:

> Per-transaction bandwidth overhead for the implemented envelope and proof
> backend.

Limitations:

- does not include network propagation protocol overhead unless a real network
  experiment exists;
- proof-size comparisons must be backend-specific.

Required figures/tables:

- byte-size breakdown table;
- size distribution by backend.

### E10. Reth / Live Integration Evidence

Purpose: separate real Ethereum integration evidence from local synthetic
experiments.

Harness representation when implemented:

```text
scenario = reth-live-admission | reth-replay-admission
backend = reth | json-rpc
event_source = reth-live | replay-jsonl
artifact_mode = full | summary
```

Workload:

- real or recorded headers and exact-block account proofs;
- Reth-anchored GhostPool client preparation with real proof generation when a
  real proof backend is available; the paper-preferred path uses SP1 compressed
  proving with the operator-supplied SP1 ELF;
- recorded transaction arrival trace when available;
- confirmed-nullifier extraction only if implemented;
- imported live submit/include/confirm evidence only when the operator JSON
  carries a source attestation that the harness preserves as
  `evidence/live_submission_source.json`, includes a raw operator transcript
  hash, and passes the checked-in draft-2020-12 operator input schema plus the
  checked-in artifact schemas for supplied lifecycle arrays; E10 and suite
  presets write that schema, a schema index, and nested row schemas under
  `operator-input-schemas/`.

Metrics:

- Reth RPC/account-proof latency;
- anchor lookup latency;
- event-source lag;
- replay determinism;
- confirmed-nullifier extraction count if available.

Paper use:

> Real chain data and exact-block witness integration evidence, only for the
> specific implemented path. When the E10 prepare path is run with a real proof
> backend, it may also support a Reth-anchored proof-generation claim for that
> client path.

Admission:

- `aggregate --suite --paper-admission development` is the fast harness gate and
  may accept fixture/native prepare evidence for E10 control-plane wiring;
- `aggregate --suite --paper-admission strict --require-complete-suite` is the
  paper-claim gate and requires the E10 prepare bundle to reach the
  `reth-sp1-prepare` tier: real prover mode, SP1 compressed backend, retained
  passing prepare artifacts, and an SP1 prover report in `witnesses.jsonl`;
- live submission, inclusion, confirmation, and latency claims still require a
  validation-passing operator-produced `reth-live-submit` bundle.

Limitations:

- Reth anchor lookup alone is not txpool or builder integration;
- fixture/native prepare runs are not ZK proof-generation evidence;
- Reth-anchored SP1 prepare evidence is not on-chain GhostPool state mutation or
  production-admission ZK completion by itself;
- no direct payload-builder claim without a matching adapter artifact;
- no live submission, inclusion, confirmation, or latency claim from an
  imported bundle that lacks source attestation for exact-block witnesses, live
  transport, confirmed-nullifier extraction, and raw operator transcript hash.

Required figures/tables:

- account-proof latency distribution;
- live/replay run metadata table;
- integration boundary diagram.

## Ablation Experiments

Ablations are essential because reviewers will ask whether the bottleneck is the
proof system, the mempool, artifact I/O, or synthetic chain logic.

Required ablations:

| Ablation | Values | Question |
| --- | --- | --- |
| Verifier mode | `fixture`, `calibrated`, `real` | How much of admission cost is proof verification? |
| Calibration model | `modeled-queue`, `proof-corpus-replay`, optional `logical-delay` | How much do real verifier CPU contention and queueing differ? |
| Artifact mode | `full`, `summary` | Does JSONL evidence writing dominate results? |
| Arrival rate | below, near, above capacity | Where does backlog begin? |
| Builder capacity | low, medium, high | How does inclusion capacity affect delay? |
| Pool size | 1k, 10k, 100k | Which operations scale with pool size? |
| Verify workers | 1, 2, 4, 8, 16 | How much parallel verification helps? |
| Attack mix | 0%, 1%, 10%, 50%, 90% invalid | Are valid users harmed under spam? |
| Anchor confirmations | 0, 1, 2+ | What is the stale-anchor and latency cost? |

## Minimal Paper Evaluation Package

If time is limited, run these first:

1. E1 boundary-correctness stream with full artifacts.
2. E2 proof generation calibration with 100 to 1000 samples.
3. E3 proof verification calibration with concurrency sweep.
4. E4 100k-scale mempool experiment with fixture verifier.
5. E5 1k/10k/100k-scale mempool matrix with `modeled-queue` calibrated verifier.
6. E5 1k proof-corpus-replay anchor matrix if a 100 to 1000 proof corpus is
   available.
7. E7 adversarial invalid-workload experiment.
8. Minimal artifact-mode, verifier-mode, and calibration-model ablations.

This package supports the most important paper message:

> GhostPool's admission design can preserve identity-critical privacy boundaries
> while maintaining analyzable mempool behavior under measured or calibrated
> proof-verification pressure.

## Stretch Evaluation Package

Add these after the minimal package:

1. E6 end-to-end user latency with real or calibrated proving.
2. E8 nullifier retention, pruning, and reorg-cost experiments.
3. E9 bandwidth and artifact-size analysis.
4. E10 Reth/live/replay integration evidence.
5. Host-dependent calibrated CPU stress run.
6. Replacement/hot-account focused workload.
7. Recursive aggregation bandwidth experiment, if the implementation exists.

## Result Interpretation Rules

Use these labels in figures and captions:

- `real`: the measured path executed the real implementation for every sample.
- `calibrated`: the measured path used a distribution from a real calibration
  artifact.
- `fixture`: the measured path used fixture-accepted proofs or a fixture
  verifier.
- `local-synthetic`: the chain and block production were local synthetic.
- `reth-live`: the chain data came from a live Reth integration.
- `replay`: the input came from a recorded artifact stream.

Every figure must state at least:

- scenario;
- backend;
- proof/verifier mode;
- artifact mode;
- host;
- seed or sample count;
- whether the plotted path is real, calibrated, fixture, local synthetic,
  replay, or live.

Do not combine calibrated, fixture, and real measurements into one headline
number without showing the components separately.

## Open Harness Capabilities Needed

The current local stream harness already supports correctness evidence for
multi-block encrypted candidate selection. The following capabilities are
needed before the experiment set above is complete:

- interval-based user arrival model rather than block-start-only submission;
- `evidence` and `evaluation` profiles;
- `full` and `summary` artifact modes;
- latency histograms and plot-ready metrics;
- calibrated verifier/prover adapters driven by calibration artifacts;
- verifier worker limits and queue-depth metrics;
- large unique-envelope generation without requiring large real-proof corpora;
- adversarial workload generators;
- memory-footprint sampling;
- retention/reorg workload support;
- proof calibration artifact writer;
- benchmark claim labels in `claims.json`.

These are harness-evolution items, not reasons to broaden the claims of the
current local synthetic stream.
