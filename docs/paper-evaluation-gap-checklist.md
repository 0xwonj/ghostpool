# GhostPool Paper Evaluation Harness Gap Checklist

Date: 2026-05-20

Status: live implementation checklist for `ghostpool-harness` against
[`paper-evaluation-master-plan.md`](./paper-evaluation-master-plan.md).
The current full-objective audit is
[`paper-evaluation-completion-audit.md`](./paper-evaluation-completion-audit.md).

## Harness Completion Milestone Status

The active harness-structure milestone is defined by
[`paper-evaluation-master-plan.md`](./paper-evaluation-master-plan.md#harness-completion-milestone).
For this milestone, "complete" means that the harness has a fair experiment
contract, a claim-to-evidence map, reproducible planning surfaces, minimal
claim-admission gates, and a documented handoff to experiment production. It
does not mean that the final E1-E10 paper result suite, paper figures, or live
operator/Reth artifacts have already been produced.

The implemented harness structure is sufficient for the current milestone when
the following remain true:

- presets emit the planned experiment protocol through `experiment.toml`,
  `run-matrix.json`, `reproduce.sh`, planning schemas, and E10 operator-input
  schemas where required;
- single-run bundles carry normalized manifests, summaries, claims,
  validation reports, schemas, evidence, metrics, and plot inputs;
- bundle validation fails closed on dirty or unknown provenance, schema
  mismatch, privacy-boundary drift, exact-anchor mismatch, lifecycle-count
  inconsistency, calibration/corpus mismatch, and claim/evidence disagreement;
- suite aggregation keeps heterogeneous E1-E10 evidence separated by label and
  admits E4, E5, E8, and E10 only after their required matrices or evidence
  pieces are present;
- figure bundles only include validation-passing, paper-usable plot sources.

The remaining work after this milestone is experiment production:

- import a real validation-passing E10 operator/Reth live-submit bundle;
- run the final required E1-E10 aggregate;
- generate and review paper-grade figures from the admitted figure inputs.

Full tamper-proof artifact notarization is not part of this milestone. The
required safety level is the minimal paper-safety gate: dirty or incomplete
runs must not be promoted to paper-usable evidence, and proxy evidence must not
support stronger claims than its label allows.

## Implemented In This Slice

- Paper-shaped CLI entrypoints:
  - `ghostpool-harness run local-stream ...`
  - `ghostpool-harness run mempool-scale ...`
  - `ghostpool-harness run adversarial ...`
  - `ghostpool-harness run retention ...`
  - `ghostpool-harness run local-stream-e2e ...`
  - `ghostpool-harness run reth-live --backend reth --reth-db <path> ...`
  - `ghostpool-harness run reth-live --backend reth --reth-db <path> --witness-rpc <url> --prepare-signing-scalar <hex> ...`
  - `ghostpool-harness run reth-live --backend reth --artifact-mode full --live-submit-evidence <json> ...`
  - `ghostpool-harness calibrate prover ...`
  - `ghostpool-harness calibrate verifier ...`
  - `ghostpool-harness measure envelope-size ...`
  - `ghostpool-harness aggregate ...`
- E10 and suite presets now publish `operator_actions` in `preset.json` and a
  generated `operator-input-schemas/README.md` runbook alongside the live-submit
  schemas.
  These templates describe the three external operator steps required by suite
  admission: canonical Reth header observation, exact-witness prepare-only
  evidence, and live-submit evidence import. They are metadata templates rather
  than fake `run-matrix.json` rows, so generated matrices stay executable while
  the external evidence contract remains machine-visible.
- Normalized run labels in `manifest.json`:
  `run_id`, `profile`, `artifact_mode`, `prover_mode`, `verifier_mode`,
  `calibration_model`, and calibration/proof-corpus fields.
- Paper artifact layout under `target/eval/<run-id>/`:
  `manifest.json`, `summary.json`, `claims.json`, `validation.json`,
  `metrics/`, `plots/`, `schemas/`, `evidence/`, `calibration/`,
  `experiment.toml`, `run-matrix.json`, and `reproduce.sh`.
- Structured `claims.json` with explicit unsupported claims and limitations.
- `measure envelope-size` now normalizes summary rows to
  `scenario=envelope-size-analysis` and `workload=samples:<N>`, so generated
  measurement bundles satisfy the manifest/summary consistency gate.
- Clean local E1 through E9 paper artifacts exist with `dirty_worktree=false`.
  The historical combined package at
  `target/eval/combined-e1-e9-plus-e5-28ee3c9-20260520/aggregate-f07fcfc`
  contains 122 validation-passing paper-usable runs and previously marked E1,
  E2, E3, E4, E5, E6, E7, E8, and E9 `present-paper-usable`. A refreshed
  strict aggregate at
  `target/eval/combined-e1-e9-plus-e5-28ee3c9-20260520/aggregate-strict-214ffd2`
  correctly reports `8/10 required experiments are paper-usable` because it
  still uses old E5 1k proof-corpus-replay rows and has no E10 real
  Reth/operator evidence.
- The current E5 calibrated mempool-scale evidence is the refreshed strict
  package at
  `target/eval/e5-combined-refresh-85fb5a7-20260521/aggregate-strict`. It
  contains 48 validation-passing, paper-usable runs: the historical 36-row
  `modeled-queue` matrix across 1k/10k/100k pool sizes, below/near/above
  capacity-relative arrival rates, and 1/2/4/8 verifier workers, plus 12
  regenerated 1k `proof-corpus-replay` verifier-cost anchor rows across the same
  arrival and worker axes. The refreshed E5 strict aggregate reports E5
  `present-paper-usable`, with both coverage requirements passing and
  `dirty_worktree_run_count=0`.
- The clean local E1/E6/E7/E8/E9 paper artifacts were regenerated on revision
  `db5fec5dacdcaff23a8ff1f062160ddbdaca6cdc` with
  `dirty_worktree=false`; the earlier combined package at
  `target/eval/local-clean-suite-db5fec5-20260519/aggregate` contains 69
  validation-passing paper-usable runs and remains useful as the local
  non-SP1 evidence checkpoint.
- The clean E9 envelope-size bundle is at
  `target/eval/e9-envelope-size-paper-clean-db5fec5-20260519`: validation
  passes with `paper_usable=true`, `dirty_worktree=false`, counts show
  `prepared=100`, `submitted=100`, `selected_candidates=100`, `inclusions=100`,
  and `confirmed_artifacts=100`, and `aggregate --suite` marks E9
  `present-paper-usable` for the paper minimum sample floor.
- Clean E7 adversarial paper bundles have been produced under
  `target/eval/e7-adversarial-paper-clean-db5fec5-20260519/runs/` for
  burst-pressure rounds 1, 10, and 100. All three validate with
  `paper_usable=true` and `dirty_worktree=false`; suite aggregation marks E7
  `present-paper-usable`, with all 7 required rejection classes and all 3
  required pressure points observed.
- The clean E8 retention/reorg paper matrix has been produced at
  `target/eval/e8-retention-paper-clean-db5fec5-20260519`: the paper preset
  generated 54 rows over confirmed-nullifier batch sizes 1/100/1000, retention
  horizons 64/256, reorg depths 1/2/8, and seeds 0/1/2. All 54 reproduced runs
  validate with `paper_usable=true` and `dirty_worktree=false`, and
  `aggregate --suite` marks E8 `present-paper-usable` with every required
  batch/horizon/depth point observed.
- The local E4 fixture mempool-scale paper matrix has been regenerated after
  the arrival-rate `--tx-count` fix at
  `target/eval/e4-fixture-paper-clean-f362e20-20260519`: the paper preset was
  run with `--seeds 0` and generated the 9 required pool-size/arrival rows
  across 1k/10k/100k pools and below/near/above capacity-relative arrival
  rates. All 9 reproduced runs validate with `paper_usable=true`,
  `dirty_worktree=false`, and revision
  `f362e20d72dc1715fcb73c5bc773f31a013315c1`; `aggregate --suite` marks E4
  `present-paper-usable` with every required pool/arrival point observed.
- `validation.json` gates for config labels, schema-described output,
  builder-visible boundary checks, exact-anchor witness checks, lifecycle count
  reconciliation, aggregate count-metric-to-evidence consistency, rebuildable
  derived metric-to-evidence consistency, cross-field consistency, calibration
  label checks, claim gating, and deterministic local replay hash.
- Artifact schema contract registry for every emitted JSON, JSONL, and CSV file,
  including `steps.jsonl`, metrics, plot inputs, and summary/full evidence
  files. Bundle validation now checks schema presence, required fields, CSV
  headers, and expected privacy classes.
- Summary-mode artifact omission labels: restricted full-evidence files are
  omitted from `artifact_mode=summary` bundles and recorded in validation.
- Fixture prover/verifier calibration artifacts. Verifier calibration honors
  the configured bounded concurrency for verification sampling. Both prover and
  verifier calibration now emit a replayable `calibration/proof-corpus.jsonl`,
  a validated per-sample measurement stream at `calibration/samples.jsonl`, and
  incremental `calibration/*.partial.jsonl` checkpoint streams while sampling,
  so expensive prover-calibration corpora can be reused by verifier
  calibration imports instead of being regenerated. Calibration commands refuse
  nonempty final or partial calibration outputs by default; `--resume`
  explicitly reloads, validates, normalizes, and continues from
  `calibration/proof-corpus.partial.jsonl` and
  `calibration/samples.partial.jsonl`. Insecure-native calibration remains
  labeled `fixture`; it is not ZK cost evidence.
- Feature-gated SP1 paper calibration wiring. When built with
  `--features sp1`, `calibrate prover|verifier --proof-backend sp1-compressed
  --sp1-elf <path>` uses the supplied SP1 leaf guest ELF and the E2/E3 presets
  can emit self-contained `cargo run --features sp1` rows via
  `preset e2|e3 --sp1-elf <path>`. E3 verifier calibration can now reuse an
  existing `proof-corpus.jsonl` with `--proof-corpus-source`, the standalone
  paper E3 preset points the 2/4/8-concurrency rows at the concurrency-1 corpus
  for the same seed/repetition, and the full suite preset points E3 verifier
  rows at the matching E2 prover-calibration corpus. E3 can also use
  `preset e3 --scale paper --samples 1000 --calibration-source <proof-corpus.jsonl>`
  to generate a replayed verifier campaign: each row records 1000 actual
  verifier invocations while the artifact separately reports the smaller
  unique proof-corpus size. A one-sample real SP1
  prover smoke with final and partial calibration sample streams has been
  produced at `target/eval/e2-sp1-smoke-s1-sample-stream`. The clean
  100-sample real SP1 E2 prover calibration bundle has also been produced at
  `target/eval/e2-sp1-paper-s100-clean-15ae2aa-20260519`; it validates with
  `paper_usable=true`, `dirty_worktree=false`, `mode=real`,
  `backend=sp1-compressed`, 100 final `samples.jsonl` rows, 100 final
  `proof-corpus.jsonl` rows, and matching partial streams. `aggregate --suite`
  marks that bundle as E2 `present-paper-usable`. A one-sample real SP1
  verifier smoke has been produced at `target/eval/e3-sp1-smoke-s1-c1`, and an
  imported-corpus concurrency-2 smoke has been produced at
  `target/eval/e3-sp1-smoke-import-s1-c2`. The clean 100-sample real SP1 E3
  verifier sweep over the clean E2 corpus has been produced at
  `target/eval/e3-sp1-paper-s100-clean-15ae2aa-20260519`; the four concurrency
  rows 1/2/4/8 all validate with `paper_usable=true`,
  `dirty_worktree=false`, `mode=real`, `backend=sp1-compressed`, 100 final
  `samples.jsonl` rows, and 100 imported `proof-corpus.jsonl` rows.
  `aggregate --suite` marks the sweep as E3 `present-paper-usable`. Long
  operator SP1 calibration runs should use `--resume` when continuing an
  interrupted output directory so partial proof corpus and sample streams are
  preserved instead of overwritten.
- Aggregate output: `summary.csv`, `claims.csv`, `validation.csv`,
  `figures.csv`, `figures/<figure-input>.csv` plot-ready bundles, and
  `paper-package.json`. `figures.csv` keeps every discovered plot source with
  run validation and per-artifact status, while plot-ready figure bundles only
  include sources from validation-passing, paper-usable runs whose plot artifact
  itself passed validation. `scripts/render_paper_figures.py` renders those
  admitted CSV bundles into deterministic SVG review figures plus a
  `paper-figures/manifest.json` without adding a plotting dependency to the
  Rust workspace. Aggregation refuses incompatible
  code revisions, dirty-worktree states, scenario/profile/artifact-mode/backend
  /event-source/tx-source/prover/verifier/proof-backend/calibration
  /proof-corpus/chain labels unless `aggregate --suite` is used.
  Suite mode accepts heterogeneous E1-E10 families and writes a
  `suite_summary` that marks each required experiment present, paper-usable,
  incomplete, or missing. E4/E5 suite coverage now requires the paper-scale
  pool-size/arrival-rate matrix before counting the experiment as paper-usable;
  E5 additionally requires the full `modeled-queue` verifier-worker matrix with
  real verifier-calibration metadata, raw prepared/submitted/candidate evidence
  meeting the derived arrival-rate transaction count for each scale point, plus
  a 1k `proof-corpus-replay` anchor matrix with manifest-bound proof-corpus
  metadata. The E5 gate therefore separates the primary deterministic
  queue-scale claim from the smaller real verification anchor and does not
  imply 10k/100k real proof verification.
  E8 suite coverage similarly requires the retention/reorg
  confirmed-nullifier batch, retention-horizon, and reorg-depth matrix before
  counting the retention experiment as paper-usable.
  E2/E3 suite coverage reads the calibration artifacts under each run's
  `calibration/` directory and requires real-mode paper-minimum sample counts;
  E3 also requires the 1/2/4/8 verifier-concurrency sweep plus a matching
  proof-corpus file before verifier calibration counts as paper-usable.
  Paper package and suite aggregation now treat `dirty_worktree=true` as
  non-paper-usable, and bundle validation itself has a provenance gate that
  fails closed unless the artifact records a concrete git revision and
  `dirty_worktree=false`; dirty development artifacts therefore cannot satisfy
  final suite coverage or feed plot-ready paper bundles.
  E1 suite coverage requires a full local-stream boundary run with
  client-path and encrypted-builder-surface claims plus nonzero prepared,
  submitted, and candidate evidence. E6 suite coverage requires local e2e
  prepare/submit/include/confirmation counts and latency-summary evidence.
  E7 suite coverage reads `plots/rejection-reasons.csv` and requires all
  executable adversarial rejection classes. E9 suite coverage requires
  envelope-size measurement summary rows to meet the paper minimum sample
  floor before bandwidth/artifact-size evidence counts as paper-usable. E10
  suite coverage now requires three separate Reth-backed evidence pieces:
  recorded canonical `new-block` events from `reth-live`, exact-witness
  prepare-only evidence from `reth-live-prepare`, preferably with SP1
  compressed real proof generation enabled for the paper run, and a live
  submit/include/confirm latency bundle with `live_submission_transport=true`,
  real `events`, `txs`, `witnesses`, `replay_inputs`, `inclusions`,
  `filtering`, confirmed-nullifier event artifacts, the required positive
  prepare/submit/include/confirm latency steps, and a preserved
  `evidence/live_submission_source.json` operator source attestation. The
  source attestation must include the sidecar code revision, command hash,
  raw operator transcript hash, Reth database fingerprint, witness RPC
  fingerprint, submission endpoint fingerprint, and first/last captured Reth
  block hashes, and the capture range must match a contiguous recorded Reth
  `new-block` event stream.
  Header-only and prepare-only bundles therefore cannot complete E10 by
  themselves. Suite
  aggregation also supports `--paper-admission development|strict` and
  `--require-complete-suite`, which writes the diagnostic package first and then
  exits nonzero unless every required E1-E10 experiment is present and
  paper-usable under the selected admission mode.
- `ExperimentOrchestrator` matrix expansion for seed lists, measured
  repetitions, warmup runs, nested `runs/<run-id>/` and `warmups/<run-id>/`
  output directories, row-specific commands, `experiment.toml`,
  `run-matrix.json`, and `reproduce.sh`.
- `ghostpool-harness preset <suite|E1-E10>` named experiment planning for
  E1-E10. Presets write `experiment.toml`, `run-matrix.json`,
  `reproduce.sh`, `preset.json`, and checked-in planning schemas under
  `planning-schemas/`. The `suite` preset expands E1-E10 into
  one nested `runs/` tree, appends a final `aggregate --suite` row, uses
  `--paper-admission development` for smoke plans and
  `--paper-admission strict --require-complete-suite` for paper plans, and
  points E5 default calibrated rows at the suite-local E3 verifier calibration
  artifact unless `--calibration-source` is supplied. E10 now has an executable
  feature-gated `run reth-live --backend reth --reth-db <path>` canonical
  header-observation slice, plus an opt-in `reth-live-prepare` prepare-only
  slice when built with `--features "reth json-rpc"` and supplied
  `--witness-rpc`/`--prepare-signing-scalar`. The prepare-only slice records a
  Reth anchor, JSON-RPC exact-block witness, prepared tx, witness row, and
  replay input. The paper-preferred operator action builds with
  `--features "reth json-rpc sp1"` and runs the prepare path with
  `--proof-backend sp1-compressed --sp1-elf <SP1_ELF>` so the Reth-anchored
  client preparation also carries real proof-generation evidence. This still
  intentionally records no submission, txpool, payload builder, inclusion, or
  confirmation evidence. Preset rows remain dry-run because a Reth MDBX
  database, witness endpoint, and signing scalar are operator/environment
  supplied and cannot be inferred from the preset; the SP1 ELF is supplied
  explicitly or resolved through the default local build path. E4 and E5
  paper-scale
  presets expand 1k/10k/100k pool sizes across below/near/above
  capacity-relative arrival-rate points; E5 crosses verifier-worker
  concurrency points with `modeled-queue`, and emits `proof-corpus-replay` only
  for the 1k anchor matrix. `logical-delay` remains available as an optional
  wall-clock sanity model, but it is no longer the default paper-scale E5
  preset or suite-completion path.
- Executable `run adversarial` E7 slice for invalid payload opening,
  duplicate-nullifier/replacement-bump rejection, malformed-ciphertext
  commitment rejection, invalid-proof rejection, honest client/prover rejection
  of an underpriced fee-cap transaction, forged-envelope underpriced admission
  rejection, and stale-anchor pool rejection. The artifact records expected
  negative-path errors, restricted opening diagnostics, public-envelope
  mutation controls, injected stale-anchor chain advancement, and
  candidate-pollution checks without exposing decrypted payload data to
  builder-visible records. The runner now accepts `--rounds` for repeated
  independent adversarial control bursts over fresh generated user triplets,
  and the E7 paper preset emits 1/10/100-round burst-pressure points.
- Executable `run local-stream-e2e` E6 slice for local client preparation,
  pool submission, encrypted candidate selection, synthetic inclusion, and
  confirmation timing. The run feeds the shared metrics and latency-summary
  plot inputs while remaining explicitly local-synthetic evidence.
- Executable `run retention` E8 slice for confirmed-nullifier retention,
  expected resubmission rejection, synthetic reorg rollback, and post-reorg
  readmission. The runner supports configured confirmed-nullifier batch size,
  retention-horizon label/config, and synthetic reorg depth; the E8 paper
  preset expands those sweep points. The artifact records injected
  confirmation blocks, reorg events, filtering evidence, and builder-visible
  candidate surface without exposing restricted transaction data.
- Local-stream hardening: selected encrypted candidates are rechecked against
  the current encrypted candidate surface immediately before projection.
- Deterministic event/workload foundation:
  `ClockDriver`, `ScheduledEvent`, `TxArrival`, `ProofReady`, `VerifyReady`,
  `BlockSlot`, `ChainEventReady`, `ReplayInput`, and seeded workload generation
  for deterministic interval, poisson, bursty, and trace arrival models.
- `mempool-scale` now consumes generated `TxArrival` schedules for valid-fresh
  local synthetic sweep points and records arrival model, workload mix,
  explicit arrival rate, verifier worker count, and max pool size in
  `manifest.json`.
- Generated `user-N` signing keys now support paper-scale indices beyond the
  old one-byte limit while preserving legacy addresses for existing small
  indices. Local synthetic account trie snapshots now build one shared
  proof-node index per block, rather than one retained trie rebuild per
  account, so paper-scale pools can construct exact-anchor account witnesses
  without quadratic setup cost. Local synthetic summary-mode mempool-scale
  prechecks now execute and validate at 1k, 10k, 25k, and 100k:
  `cargo run -p ghostpool-harness -- run mempool-scale --pool-size 1000
  --blocks 1 --artifact-mode summary --run-id mempool-scale-1000-precheck
  --out target/eval/mempool-scale-1000-precheck` produced
  `validation.status=pass`, `paper_usable=true`, `prepared=1000`,
  `submitted=1000`, `candidate_records=1000`, 2003 step records, and 3002
  workload-event records. The 10k proof-index command with
  `--pool-size 10000`, `--run-id mempool-scale-10000-proofindex-precheck`, and
  `--out target/eval/mempool-scale-10000-proofindex-precheck` completed in
  0:38.03 with max RSS 804884 KB and produced
  `validation.status=pass`, `paper_usable=true`, `prepared=10000`,
  `submitted=10000`, and `candidate_records=10000`. The matching 25k command
  with `--run-id mempool-scale-25000-proofindex-precheck` completed in
  1:23.70 with max RSS 423576 KB and produced `validation.status=pass`,
  `paper_usable=true`, `prepared=25000`, `submitted=25000`, and
  `candidate_records=25000`. The 100k command with
  `--pool-size 100000`, `--run-id mempool-scale-100000-proofindex-precheck`,
  and `--out target/eval/mempool-scale-100000-proofindex-precheck` completed
  in 5:25.16 with max RSS 1625340 KB and produced `validation.status=pass`,
  `paper_usable=true`, `prepared=100000`, `submitted=100000`,
  `candidate_records=100000`, `selected_candidates=0`, `inclusions=0`,
  `confirmed_artifacts=0`, `filtering_records=1`, and `errors=0`. These are
  still local synthetic fixture-verifier evidence, not production-chain,
  real-proof-bound, or calibrated proof-cost evidence.
- Large `steps.jsonl` bundles are flushed before final artifact validation, so
  validation no longer records false schema failures for scale runs whose step
  files exceed the buffered writer's pending bytes.
- Mempool-scale wrappers now relabel local-stream executor reports and
  workload-event provenance as `mempool-scale`, so the manifest, summary, and
  schedule evidence agree on the scenario label.
- Generated workload schedules are written to
  `evidence/workload_events.jsonl` with per-event kind, logical timestamp,
  slot, sequence, and consumed/unconsumed transition labels. Generated
  workloads now include `TxArrival`, `ProofReady`, `VerifyReady`, and
  `BlockSlot`/`ChainEventReady` events; local-stream execution consumes
  `ProofReady` as the client-preparation boundary, `VerifyReady` as the
  pool-admission boundary, and `ChainEventReady` as the local synthetic
  confirmation-observation boundary. Trace-generated workloads also emit and
  consume `ReplayInput` as a local replay-record load boundary before the
  matching transaction arrival.
- The recorded backend now has a finite replay event source for lossless
  `new-block` and `reorg` records from `evidence/events.jsonl`, including full
  confirmed-nullifier artifacts in event order, plus exact hash/height
  account-state lookup from `evidence/account_state.jsonl` transition records.
- Full local/adversarial/retention bundles now emit
  `evidence/replay_inputs.jsonl` for recorded client preparation attempts.
  Each restricted row records the user/tx source, sender, nonce, exact anchor,
  signed transaction bytes and hash, exact `AccountProofWitness`, and
  `WitnessProviderReport`, plus the expected encrypted-envelope fingerprint
  and deterministic local encryption seed/domain needed to reproduce the
  source envelope. Validation checks that replay inputs are self-consistent
  and belong to exact prepared transaction lifecycle records, including
  `tx_commit`, payload commitment, ciphertext commitment, ciphertext hash, and
  ciphertext length. The recorded backend can promote these rows into an exact
  witness provider, and `ghostpool-harness run recorded-replay --source-bundle
  <bundle>` now consumes them with the source `events.jsonl` and
  `account_state.jsonl` records for deterministic-generated `user-N`
  client-path replay: it builds the lifecycle-backed recorded backend,
  reconstructs generated signers, derives or reuses an explicit replay
  workload trace, consumes replay-input/arrival/proof/verify stages, applies
  recorded source chain events through a cursor for anchor context and
  chain-event-ready observations, reconciles replay rows against source user
  manifest label/address/tx-source entries, reruns client preparation with the
  recorded local encryption seed/domain, asserts the full encrypted-envelope
  fingerprint, and resubmits only source transactions that were originally
  submitted with `ok` status. Replay inputs now also carry the restricted
  source `recorded_envelope`; with `--allow-recorded-envelope-replay`, the
  runner can replay originally prepared envelopes for non-`user-N` labels
  without exporting or reconstructing signing scalars. This envelope mode is
  still not client-preparation replay for arbitrary signers, and
  `recorded-replay` still does not handle live/Reth txpool and payload behavior
  or live submissions.
- `ProofCostController` has logical-delay and modeled-queue verifier wrappers.
  Both preserve concrete verifier correctness and refuse fixture calibration
  artifacts for `--verifier-mode calibrated`. `logical-delay` injects
  wall-clock verifier sleeps; `modeled-queue` reports sampled service time and
  emits deterministic queue evidence without sleeping.
- `ProofCostController` has a proof-corpus replay verifier wrapper.
  `calibrate prover` and `calibrate verifier` emit
  `calibration/proof-corpus.jsonl`, and calibrated
  runs with `--calibration-model proof-corpus-replay` consume JSONL, sibling
  verifier-calibration, or calibration-directory sources. Corpus entries are
  bound by proof-corpus source manifest hash, public-input hash, and proof
  payload size; runs record corpus hash, source-manifest hash, size,
  deterministic sampling policy, and binding policy in `manifest.json` and
  `claims.json`, and suite admission rejects corpus entries whose source
  manifest hash does not match the recorded `proof_corpus_manifest_hash`.
  Insecure-native corpora remain
  fixture/reference evidence only. The replay controller rejects non-contiguous
  sample indices and proof-size drift, and the suite gate only counts canonical
  `deterministic-seeded-round-robin:<u64 seed>` sampling labels whose seed
  matches the run stream seed.
- E5 suite coverage now audits calibration source files instead of trusting
  manifest metadata alone. Logical-delay rows count only when the referenced
  verifier calibration JSON exists, is `kind=verifier`, is `mode=real`, and
  meets the 100-sample paper floor, and belongs to a clean,
  validation-passing `verifier-calibration` bundle whose
  `calibration/verifier-calibration.json` file validation passed.
  Proof-corpus-replay rows count only when the referenced corpus JSONL exists,
  belongs to a clean validation-passing verifier-calibration bundle whose
  `calibration/proof-corpus.jsonl` file validation passed, has at least 100
  schema-valid rows, has zero-based contiguous sample indices bound to the
  recorded proof-corpus source-manifest/public-input/proof-size fields, and
  hashes exactly to the `manifest.json` proof-corpus hash.
- Metrics now include pool/candidate/submission/inclusion summaries across
  blocks, configured verifier queue-depth estimates, measured harness
  verifier-worker queue depth/active-worker/saturation snapshots,
  per-verification queue-wait/service-time measurements, per-stage latency
  summaries, process RSS samples, and aggregate serialized payload/proof byte
  summaries.
- Plot inputs now include `plots/counts.csv`, `plots/pool-timeseries.csv`,
  `plots/throughput.csv`, `plots/queue-timeseries.csv`,
  `plots/throughput-windows.csv`, `plots/latency-summary.csv`,
  `plots/stage-latency-histogram.csv`, `plots/resource-summary.csv`, and
  `plots/rejection-reasons.csv`, and these files are included in artifact
  validation.
- Checked-in artifact contract schemas under `crates/harness/schemas/`. The
  bundle writer emits these checked-in schema documents, and the harness test
  suite asserts that they match the Rust artifact contract registry. The core
  paper bundle and stream-accounting schemas now type-check key JSON fields:
  `manifest.json`, `summary.json`, `claims.json`, `validation.json`,
  `calibration/proof-calibration.json`,
  `calibration/verifier-calibration.json`,
  `calibration/proof-corpus.jsonl`, `calibration/samples.jsonl`,
  `steps.jsonl`,
  `metrics/metrics.jsonl`, `evidence/users.jsonl`, `evidence/events.jsonl`,
  `evidence/workload_events.jsonl`, `evidence/blocks.jsonl`,
  `evidence/pool_metrics.jsonl`, `evidence/verifier_queue.jsonl`,
  `evidence/inclusion_candidates.jsonl`, `evidence/inclusions.jsonl`,
  `evidence/filtering.jsonl`, `evidence/errors.jsonl`,
  `evidence/scheduler.jsonl`, `evidence/txs.jsonl`,
  `evidence/witnesses.jsonl`, `evidence/replay_inputs.jsonl`,
  `evidence/projection_links.jsonl`, `evidence/account_state.jsonl`,
  `evidence/openings.jsonl`, and `evidence/opened_payload_diagnostics.jsonl`.
- The schema depth now covers selected nested external structs that previously
  appeared only as opaque objects, including proof-corpus `LeafProof` and
  `LeafPublicInputs`, filtering `ConfirmedNullifierArtifact` arrays, witness
  reports, replay-input account proofs and expected-envelope fingerprints,
  prover reports, prover privacy profiles, duration fields,
  `manifest.run.users`, and manifest `run.stream_config` fields for
  workload and capacity labels, execution-policy labels, workload-mix
  base/pattern labels, positive timing/worker/pool bounds, and metric
  privacy/unit labels plus
  `run.backend_capabilities` and
  manifest-bound proof identity fields such as `proof_manifest_hash`,
  `proof_backend_kind`, `proof_mode`, suite IDs, and `summary.json`
  scenario-report status labels and step measurements; lifecycle status fields such as tx
  prepare/submit stages, tx status labels, block projection modes, candidate
  statuses, projection link status, and account-state projection reasons are now
  closed schema enums/constants; tx lifecycle rows require their commitment,
  ciphertext hash/length, and encryption provenance fields; opened-payload
  diagnostic rows require their payload hash/length, anchor, and
  admission/opening block fields; workload-event rows require closed event-kind
  and transition vocabularies; witness/prover rows require closed built-in
  backend, proof-mode, and witness-provider vocabularies; calibration labels are
  limited to the implemented model vocabulary with manifest-bound proof-corpus
  binding labels; calibration artifact schemas pin proof calibration to
  `kind=prover` and verifier calibration to `kind=verifier`, close mode/backend
  labels, require positive sample and concurrency counts, require nonempty
  latency/size sample arrays, require nonempty limitation text, and bind
  per-sample calibration rows to the aggregate latency/size arrays plus the
  matching proof-corpus source-manifest/public-input/proof-size fields; stable
  claim-facing builder-surface, client-path, chain evidence, local-synthetic
  projection, ZK evidence, manifest/claims backend, manifest/claims
  proof-backend, and manifest opening/confirmation source labels are closed
  enums, with nonempty unsupported-claim and limitation entries;
  builder-visible candidate status/deferral labels, inclusion policy labels, and
  filtering source labels are closed enums; manifest stream-config inclusion
  policy, clock, state projection, opening policy, base-fee policy, arrival
  model, and workload-mix labels are closed enums or bounded generated-pattern
  labels; summary report status and step status labels are closed enums; and
  aggregate metric privacy class and unit labels are closed enums; validation
  reports now pin file-validation path/schema/privacy/status labels to the
  artifact registry and require the exact config/schema/boundary/anchor/count/
  consistency/calibration/claim/reproducibility gate set; and embedded
  verifier queue snapshots in pool metrics now require
  their full measured counter set.
- Artifact validation invokes an external Python `jsonschema`
  draft-2020-12 validator after the internal registry checks. JSON artifacts,
  JSONL rows, and CSV string artifacts are schema-validated; internal checks
  also enforce CSV headers, row cell types for metrics/plot CSVs, and expected
  privacy classes. Error rows have closed phase/status vocabularies that
  distinguish expected negative-control failures from fail-closed invariant
  failures. The validation gate also checks claim/manifest agreement,
  metric run-label/value consistency, aggregate count metrics against raw
  lifecycle evidence, rebuildable non-count and dimensioned metrics against
  rebuilt derived evidence, emitted metrics and claims files against their
  validated in-memory objects, manifest/summary/steps/core lifecycle JSONL
  files against their validated in-memory objects, deterministic plot CSVs
  against rebuilt lifecycle-derived CSV contents, selected-candidate to
  inclusion links, prepared/submitted/witness/replay-input identity links
  including expected envelope encryption labels/randomness, chain-event
  summary-to-payload consistency, filtering records against their recorded
  chain-event artifacts,
  inclusion confirmation hashes against the recorded chain-event artifacts for
  the same block identity, verifier queue raw-measurement-to-final-snapshot
  consistency, recorded-replay manifest/capability/source-event requirements
  plus replay-input anchor coverage, projection links against inclusions,
  nonce-only account-state transitions, manifest user uniqueness and
  tx/witness/replay-input user identity links, tx lifecycle stage/status
  vocabularies and manifest tx-source agreement, opening result/payload
  consistency, opened-payload diagnostics against opened-valid opening records,
  error phase/status/user labels with invariant failures treated as validation
  failures, stream-config label, positive numeric bound, arrival-rate, and
  block-time millisecond/second consistency, summary report/step status
  consistency, metric privacy/unit/value consistency, calibration artifact
  kind/mode/backend labels, sample-shape consistency, per-sample calibration
  stream-to-aggregate/proof-corpus consistency, validation-report
  artifact-registry and gate-label consistency, scheduler decisions against
  manifest users and recorded block/anchor
  identities, workload-event kind/transition/consumption consistency plus user
  indices against manifest users, witness/prover manifest binding and remote
  witness-disclosure fail-closed checks, calibrated/proof-corpus label
  consistency, manifest backend label/kind agreement, backend/proof-backend and
  opening/confirmation source label vocabulary consistency, claim-label
  vocabulary consistency, exact structured-claims-to-evidence agreement, and
  block-to-pool-metric consistency.
  Builder-surface validation also rejects unknown candidate statuses, malformed
  deferral reasons, unknown inclusion policies, unknown filtering sources, and
  filtering count increases.
  Consumed `ProofReady` and `VerifyReady` workload events are cross-checked
  against prepared and submitted transaction lifecycle records.

## Remaining After The Harness Milestone

The items below are not blockers for the harness-structure milestone unless
they are explicitly promoted to a new claim-admission requirement. They are the
remaining experiment-production, deployment-scope, or future-hardening work
that must stay outside final paper claims until the matching evidence exists.

- Executable preset replay without operator-supplied environment values. Named
  presets now exist, E6 has an executable local e2e-latency slice, E7 has an
  executable invalid-opening/duplicate-nullifier/malformed-ciphertext/
  invalid-proof/honest-underpriced/forged-underpriced/stale-anchor slice, E8
  has an executable confirmed-nullifier batch/horizon/depth reorg/readmission
  sweep, and E10 has a feature-gated executable Reth canonical-header
  observation slice, an opt-in exact-witness client-preparation smoke path, and
  a `--live-submit-evidence <json>` normalization path for operator-produced
  live submit/include/confirm evidence. That imported JSON must now carry a
  source attestation that is preserved as
  `evidence/live_submission_source.json` and must bind the sidecar run to the
  manifest `chain_id`, `event_source`, `tx_source`, exact-witness support, live
  transport, confirmed-nullifier extraction, a nonzero
  `operator_transcript_hash`, and a deterministic `evidence_records_hash` over
  the imported users, latency steps, and lifecycle record arrays. The import
  path validates the operator JSON against the
  checked-in draft-2020-12 `reth-live-submit-evidence.schema.json`, validates
  supplied lifecycle arrays against their corresponding checked-in artifact
  schemas, and recomputes the evidence-record hash before normalization; bundle
  validation recomputes the same hash from normalized artifacts. Required
  operator latency steps now carry positive elapsed time plus
  `started_at_unix_ms` and `ended_at_unix_ms` timestamps, and bundle validation
  rejects missing, nonpositive, inverted, or out-of-order timestamps for the E10
  prepare, submit, inclusion, and confirmation steps. The input preflight and
  normalized bundle validation also require the source capture-end block to be
  the confirmed-nullifier Reth event, not merely the last observed header in the
  sidecar range. E10 and suite
  presets write
  `operator-input-schemas/reth-live-submit-evidence.schema.json`,
  `operator-input-schemas/schema-index.json`, the nested row schemas under
  `operator-input-schemas/records/`, and a generated
  `operator-input-schemas/README.md` runbook alongside `run-matrix.json` so the
  operator-side JSON contract is part of the planned artifact set. Operators can
  run `ghostpool-harness measure reth-live-submit-evidence-check --input <json>
  --allow-hash-patch` to preflight the full live-submit JSON contract, nested
  lifecycle schemas, source attestation, capture range, users, steps, and
  ordered operator timestamps before long E10 commands. That preflight now
  writes an ephemeral normalized bundle through the artifact writer and requires
  the same bundle semantic validation used by import, so candidate/inclusion,
  witness/prover, replay-input, filtering/event, and source/summary drift fails
  before expensive Reth/SP1 work. They can then run
  `ghostpool-harness measure reth-live-submit-evidence-hash --input <json>
  --out <patched-json>` to compute and fill the same source
  `evidence_records_hash` that import and bundle validation recompute. E10
  preset rows intentionally remain
  dry-run until an operator supplies `--reth-db` and, for the prepare-only
  path, `--witness-rpc` plus a signing scalar while building with
  `--features "reth json-rpc sp1"` and a compiled SP1 ELF for the
  paper-preferred real-proof path, or supplies a validation-passing live-submit
  evidence JSON for the import path. `scripts/e10_live_submit_pack.sh` now
  packages operator-produced source, user, step, and lifecycle record files into
  that live-submit JSON, accepts JSON arrays or JSONL rows, patches
  `source.evidence_records_hash` through the harness, and validates the patched
  JSON before import. `scripts/e10_operator_run.sh` is the
  executable operator handoff for that workflow: it checks the required
  environment, runs canonical-header observation, runs SP1 prepare-only
  evidence with explicit real prover/verifier modes, optionally hashes/imports
  live-submit evidence, and optionally runs the final strict suite aggregate. If
  `GHOSTPOOL_E10_SUITE_ROOT` is set, the wrapper writes E10 bundles into that
  suite root and rejects split output/suite roots so final aggregation cannot
  accidentally miss the new E10 bundles. The wrapper also exposes
  `--preflight-only` to validate required files/directories, strict Cargo
  features, the chain ID, optional exact `tx_source`, the 32-byte signing
  scalar shape, block-range values, optional live-submit contract, and the
  existing suite root before launching long real-environment commands. A
  sanitized environment probe, `scripts/e10_env_probe.sh`, records tool
  availability, configured E10 environment values without leaking signing
  material, optional witness-RPC health, SP1 ELF status, and bounded local Reth
  DB marker candidates. The final suite launcher runs this probe before the
  readiness gate and writes `operator/e10-environment-probe-final.json`, so a
  blocked E10 run has reproducible local-environment evidence instead of an ad
  hoc shell search. The harness and full-goal audits now inspect that generated
  probe report for the expected tool/environment/search fields and redacted
  signing-scalar status instead of treating the probe script alone as evidence.
  `scripts/e10_operator_handoff.sh` writes the concrete
  operator bundle for a suite root: `env.template`,
  `make-disposable-scalar.sh`, an idempotent `commands.sh` driver, the
  live-submit packaging command, the provenance-hashing command,
  `required-inputs.json`, operator templates, README, claim-boundary checklist,
  and a machine-readable handoff manifest. The generated scalar helper writes
  one reusable disposable scalar env file under the suite operator `secrets/`
  directory plus address-only public metadata, and the driver sources that env
  file when present so prepare-only and final runs share the same E10
  transaction lineage. The generated driver records the environment probe
  without stopping on the expected pre-live-submit blocked status, runs
  prepare-only when patched live-submit evidence is absent, and runs the final
  strict aggregate, figure rendering, and completion audit after patched
  live-submit evidence exists. Its generated pack script reports
  missing operator files with their matching templates and rejects
  placeholder-bearing copied templates before packaging evidence. The generated
  README, env template, command script, and claim checklist explicitly require
  the Reth canonical DB-open readiness gate, and both completion audits check
  that the generated handoff has not regressed to a marker-only `mdbx.dat`
  instruction or ambiguous prepare/final sequencing. A
  machine-readable companion gate,
  `scripts/e10_readiness_report.sh`, writes an E10 readiness JSON report for a
  supplied suite root and exits nonzero when final E10 admission is blocked. The
  report keeps already-satisfied suite checks separate from missing external
  operator inputs. Against
  `target/eval/final-suite-official-e3-s1000-890914d-20260521`, it currently passes the
  suite root, assembly manifest, operator wrapper, pre-E10 aggregate, and
  fail-closed aggregate checks, then blocks because the local shell lacks the
  real Reth MDBX database directory containing `mdbx.dat`, witness RPC, signing
  scalar, and operator live-submit evidence. The SP1 ELF check uses
  `GHOSTPOOL_SP1_ELF` when supplied and otherwise defaults to the local
  `target/sp1/ghostpool-sp1-leaf` build output. When a candidate Reth DB marker
  exists, the readiness report opens the database through
  `ghostpool-harness measure reth-db-check` and records a
  `reth_db_canonical_access` result, so a readable `mdbx.dat` marker is not
  enough for final readiness. When prerequisites are absent, the same check is
  recorded as a warning instead of disappearing from the readiness artifact. The
  operator preflight rejects arbitrary existing directories before cargo
  execution and then runs the same `reth-db-check` path
  before SP1 prepare work.
  `cargo run -q -p ghostpool-harness -- measure signing-scalar --output env`
  generates a disposable nonzero secp256k1 scalar through the harness crypto
  parser, and `--check <hex>` validates an externally supplied scalar before it
  is used as `GHOSTPOOL_E10_SIGNING_SCALAR`. The readiness report, environment
  probe, and operator preflight all call that parser, so zero or out-of-range
  secp256k1 values cannot pass by 32-byte shape alone.
  Operators may use `--allow-missing-live-submit` before the live-submit
  transcript exists, but the final E1-E10 admission check must run without that
  relaxation. A fixture/native prepare smoke remains a
  control-plane check only and must not be cited as ZK proof-generation evidence.
  The top-level final production command is
  `scripts/final_paper_suite.sh --suite-root <suite-root>`. It reuses or
  assembles a suite root, runs the E10 readiness gate, runs the E10 operator
  preflight so malformed live-submit evidence fails before long header/prepare
  commands, invokes the real E10 operator workflow only after required external
  inputs exist, runs the fail-closed strict aggregate, and renders paper figures
  only after the complete E1-E10 aggregate passes. Its `--preflight-only` and
  `--prepare-only` modes are partial workflow aids; neither mode completes the
  paper result suite. `--prepare-only` clears any predeclared future
  `GHOSTPOOL_LIVE_SUBMIT_EVIDENCE` path so it can write canonical-header and
  SP1 prepare evidence without importing live-submit records or failing only
  because the patched live-submit file has not been produced yet. The final
  launcher also runs
  `scripts/audit_paper_goal_completion.sh` after figure rendering. That audit
  writes a prompt-to-artifact checklist and fails unless E10 readiness, final
  strict E1-E10 admission, and figure rendering are all satisfied from the same
  audited suite root. If E10 readiness is blocked, the launcher now writes
  `operator/final-paper-suite-report.json` with `run_status=blocked`,
  `blocked_stage=e10_readiness`, `readiness_status=blocked`, failed/warning
  readiness check IDs, and the planned final aggregate/figure paths before
  exiting nonzero, so a result-production attempt always leaves a top-level
  operator artifact. It checks the final package `input_root`/`output_root` and
  the figure manifest aggregate directory, so a complete-looking aggregate or
  figure bundle from another suite cannot satisfy the completion gate. The
  figure renderer itself now refuses incomplete or non-strict-admission suite
  packages by default, requires the canonical 10/10 suite count with E10
  paper-usable, and requires `--allow-incomplete` for diagnostic smoke figures;
  the final-suite launcher does not pass that relaxation.
- Full event-driven scenario execution for every event kind. The current
  `mempool-scale` execution consumes generated `TxArrival`, `ProofReady`,
  `VerifyReady`, `BlockSlot`, `ChainEventReady`, and trace-local `ReplayInput`
  schedules as independent local-stream transitions and records them in
  `evidence/workload_events.jsonl`, and the recorded backend can now replay
  lossless `new-block`/`reorg` chain events with full confirmed-nullifier
  artifacts plus account-state transition lookups. Full bundles now carry
  restricted replay-input rows with signed transactions and exact account proof
  witnesses plus expected encrypted-envelope fingerprints.
  The `recorded-replay` runner consumes those rows plus the source chain events
  and account-state records for deterministic-generated `user-N` client-path
  preparation replay, exact local ciphertext/`tx_commit` reproduction,
  schedule-driven replay-input/arrival/proof/verify stages, source chain-event
  cursor application, and originally submitted pool admission, with source
  user-manifest label/address/tx-source reconciliation. Full bundles now keep
  the source prepared envelope, so opt-in recorded-envelope replay can exercise
  pool admission for arbitrary external user labels without signing-scalar
  disclosure. Full client-preparation replay for arbitrary signer material and
  live/Reth submissions is still missing.
- Complete adversarial workload coverage for broader mixed-rate sweeps. The
  current executable adversarial slice covers forged-envelope underpriced
  admission rejection in addition to invalid opening,
  duplicate-nullifier/replacement-bump rejection, malformed-ciphertext
  commitment rejection, invalid-proof rejection, honest client/prover
  underpriced rejection, and stale-anchor pool rejection. Confirmed-nullifier
  resubmission is covered by the E8 retention/reorg slice. Suite aggregation
  now refuses to count E7 as paper-usable unless all implemented rejection
  classes appear in `plots/rejection-reasons.csv` and 1/10/100-round
  adversarial burst-pressure rows are present, and the local
  `target/eval/e7-adversarial-paper-precheck` aggregate satisfies that local
  E7 gate. This is still local synthetic pressure evidence rather than live
  mixed-rate adversarial traffic.
- Large real proof-corpus replay evidence. The refreshed E5 anchor uses the
  100-sample SP1 compressed proof corpus from the clean E3 verifier-calibration
  bundle. A larger corpus can strengthen statistical precision later, but the
  current 100-sample corpus now satisfies the implemented E5 suite floor;
  fixture-native replay remains useful only for harness smoke and
  reproducibility checks.
- Production-scale verifier-worker queue evidence, scheduler-level worker
  saturation, allocator-level memory profiles, and long-window throughput
  analysis beyond the current harness-level measured verifier queue wrapper,
  configured estimates, measured saturation ratios, process RSS samples,
  resource summaries, throughput windows, and per-stage latency histograms.
- E5 calibrated mempool-scale production refresh when the final paper package
  is rebuilt. The current E4/E5 presets emit 1k/10k/100k below/near/above
  arrival-rate matrices. E5 emits the full 1k/10k/100k `modeled-queue`
  pool/arrival/1/2/4/8-worker matrix plus a 1k-only `proof-corpus-replay`
  anchor matrix. Suite aggregation refuses to count E5 as paper-usable unless
  the modeled matrix is complete with a real verifier-calibration source from a
  clean validation-passing bundle, each row has raw
  prepared/submitted/candidate counts meeting its derived arrival-rate
  transaction count, and the 1k proof-corpus anchor has a validation-passing
  bundle source plus hash-matching, source-manifest-bound proof-corpus metadata.
  The clean E5 package at
  `target/eval/e5-combined-refresh-85fb5a7-20260521/aggregate-strict` satisfies
  the current suite-level E5 gate; a later final paper session should
  re-aggregate it with the final E1-E10 package. Broader
  production-grade queue/scheduler evidence remains outside the current local
  harness artifact set.
- P8 system scenarios: E8 now executes confirmed-nullifier batch,
  retention-horizon, and synthetic reorg-depth sweeps; E7 executes
  rejection-class controls plus a local 1/10/100-round burst-pressure sweep;
  and E6 executes a first local e2e-latency slice. Suite aggregation now
  requires the E8 batch/horizon/depth matrix before counting retention evidence
  complete, and the local
  `target/eval/e8-retention-paper-clean-db5fec5-20260519` aggregate satisfies
  that E8 gate with 54 clean paper-usable runs. Live/Reth execution,
  real-chain extraction, broader latency distributions, and live mixed-rate
  adversarial traffic remain missing.
- Complete artifact schema depth. The JSON and JSONL contracts now carry field
  types, numeric ranges, selected enums, address/hash patterns, and
  privacy-class constants enforced through an external draft-2020-12 validator,
  CSV metrics/plot files now have internal row-level type checks, and the
  validation report now has a cross-field consistency gate for core artifact
  relationships, replay expected-envelope drift, and scheduler manifest/block
  drift. Chain-event artifacts now carry full confirmed-nullifier artifact
  payloads and reorg added/removed block payloads, with validation checking the
  summary counts/nullifier lists against the lossless payloads, filtering
  records against the recorded chain events they cite, inclusion
  `confirmation_artifact_hash` values against the same event artifact set, and
  tx lifecycle rows against the closed stage/status vocabulary plus manifest
  tx-source bindings. Opened-payload diagnostics now require their full payload
  metadata and must link to an opened-valid lifecycle record. Error artifacts
  now distinguish expected negative-control failures from invariant failures and
  make invariant failures non-paper-usable. Workload-event artifacts now use a
  closed event-kind/transition vocabulary and fail validation when a transition
  does not match its event kind and consumed state. Witness/prover artifacts now
  close the built-in backend/provider vocabularies and fail validation on prover
  manifest drift, unsupported remote witness disclosure, and JSON-RPC disclosure
  drift. Calibration labels now fail closed when non-calibrated runs carry
  calibration metadata, unknown models appear, or proof-corpus replay metadata is
  incomplete or not manifest-bound. The suite still needs broader nested
  external-struct typing beyond the current proof-corpus, filtering, event,
  workload, tx lifecycle, opening diagnostic, witness, prover-report, and
  recorded-envelope coverage, plus broader semantic and cross-file constraints.
- Final cross-experiment E1-E10 suite package. The aggregate command now emits
  `paper-package.json`, `figures.csv` source traces, and
  `figures/<figure-input>.csv` plot-ready bundles for compatible run groups,
  and `aggregate --suite` now accepts heterogeneous families and writes an
  E1-E10 `suite_summary` with explicit coverage requirements for every
  experiment family. Suite admission is split into the default
  `--paper-admission development` mode and the final
  `--paper-admission strict` mode. Development admission keeps fixture/native
  E10 prepare evidence usable for fast wiring and artifact development; strict
  admission requires the `reth-sp1-prepare` tier before the E10 prepare path can
  support the Reth-anchored proof-generation claim. The suite summary records
  the selected admission mode and E10 evidence tiers. E10's suite requirement is
  now fail-closed across Reth headers, exact-witness preparation, and live
  submit/include/confirm latency evidence with `live_submission_transport=true`,
  confirmed-nullifier event artifacts, lifecycle artifact files, required
  latency steps, operator source attestation present, a shared chain domain, a
  shared canonical Reth anchor across the three E10 pieces, and a shared
  prepared transaction lineage key across the prepare and live-submit pieces, so
  header-only and prepare-only artifacts are incomplete by design.
  `aggregate --suite --require-complete-suite` is now the fail-closed final
  package gate for the selected admission mode; for paper claims it must be run
  as `aggregate --suite --paper-admission strict --require-complete-suite`. It
  leaves `paper-package.json` and the blocker summary behind for diagnosis, then
  fails unless the suite summary is complete. Paper-facing CSV outputs preserve
  the evidence-mode context that prevents fixture, calibrated,
  proof-corpus-replay, SP1, and Reth/operator rows from being mistaken for one
  another: `claims.csv`, `figures.csv`, and figure bundle metadata include chain
  source, proof modes, proof backend, calibration model/source, proof-corpus
  hash/source-manifest-hash/size/sampling/binding, chain-evidence label,
  ZK-evidence label,
  unsupported claims, and limitations as appropriate. The historical local clean
  package at
  `target/eval/combined-e1-e9-plus-e5-28ee3c9-20260520/aggregate-f07fcfc`
  previously reached 9/10 paper-usable experiments, but a refreshed strict gate
  at
  `target/eval/combined-e1-e9-plus-e5-28ee3c9-20260520/aggregate-strict-214ffd2`
  reports 8/10 because it still contains the old E5 proof-corpus-replay rows
  and E10 is absent. A standalone refreshed E5 strict package at
  `target/eval/e5-combined-refresh-85fb5a7-20260521/aggregate-strict` reports
  E5 `present-paper-usable`. `scripts/assemble_final_suite.sh` now materializes
  a final-suite-ready root by skipping stale base E3/E5 runs and injecting the
  refreshed E3 real SP1 verifier replay sweep plus the refreshed E5 package;
  the verified root at
  `target/eval/final-suite-official-e3-s1000-890914d-20260521/aggregate-strict-pre-e10`
  reports 9/10, with E1 through E9 `present-paper-usable` and E10 missing. The
  fail-closed diagnostic at
  `target/eval/final-suite-official-e3-s1000-890914d-20260521/aggregate-strict-require-complete-missing-e10-abs`
  exits nonzero and writes the same E10-only blocker package with absolute
  input/output provenance. The
  top-level `preset suite` command now plans the full suite and final aggregate
  command, but it still
  only produces a runnable plan; paper-ready completeness requires executing or
  replacing the claim-gated rows with real artifacts. Real E2/E3 SP1 compressed
  calibration artifacts are now available in this workspace and satisfy the
  suite-level E2/E3 gates, and the refreshed standalone E5 package satisfies the
  current suite-level E5 gate. The final gate still cannot pass until an
  operator-produced Reth-backed E10 live-submission bundle is supplied alongside
  the local/evidence bundles; the current `reth-live-prepare` path is
  exact-witness prepare-only evidence, not live-submission evidence.
  `scripts/verify_harness_structure.sh --suite-root
  target/eval/final-suite-official-e3-s1000-890914d-20260521` is the current
  focused harness milestone gate. It verifies required test names before
  filtered tests, shell syntax, whitespace, temporary E10 handoff regeneration
  from the checked-in generator, E10 provenance-helper redaction, diagnostic
  pre-E10 figure rendering, incomplete-suite figure rejection, the full-goal
  audit blocker set, and the harness-structure audit.

## Current Verification Commands

```text
cargo fmt --all -- --check
cargo check -p ghostpool-harness
cargo test -p ghostpool-harness
cargo check -p ghostpool-harness --features sp1
cargo test -p ghostpool-harness --features sp1 sp1
cargo run -p ghostpool-harness -- run local-stream --profile evidence --artifact-mode full
cargo run -p ghostpool-harness -- run mempool-scale --pool-size 10 --blocks 2 --artifact-mode summary
cargo run -p ghostpool-harness -- run mempool-scale --pool-size 4 --blocks 2 --users generated:4 --verify-workers 2 --artifact-mode full
cargo run -p ghostpool-harness -- run mempool-scale --pool-size 1000 --blocks 2 --dry-run
cargo run -p ghostpool-harness -- run mempool-scale --pool-size 4 --blocks 2 --seeds 1,2 --repetitions 2 --warmup-runs 1 --dry-run
cargo run -p ghostpool-harness -- preset e4 --scale smoke --seeds 1,2 --repetitions 2 --warmup-runs 1
cargo run -p ghostpool-harness -- preset e4 --scale paper --seeds 0 --run-id e4-fixture-paper-precheck --out target/eval/e4-fixture-paper-precheck
bash target/eval/e4-fixture-paper-precheck/reproduce.sh
cargo run -p ghostpool-harness -- aggregate target/eval/e4-fixture-paper-precheck --suite --out target/eval/e4-fixture-paper-precheck/aggregate
cargo run -p ghostpool-harness -- preset suite --scale smoke --run-id suite-smoke-plan-precheck --out target/eval/suite-smoke-plan-precheck
cargo run -p ghostpool-harness -- run local-stream --users generated:1 --blocks 1 --txs-per-block 1 --builder-capacity 0 --seeds 3,4 --repetitions 1
cargo run -p ghostpool-harness -- run local-stream-e2e --artifact-mode full
cargo run -p ghostpool-harness -- preset e6 --scale smoke
cargo run -p ghostpool-harness -- run adversarial --artifact-mode full --users generated:3
cargo run -p ghostpool-harness -- run adversarial --profile evaluation --artifact-mode summary --users generated:3 --rounds 1 --block-time-ms 1000 --seed 0 --run-id e7-adversarial-rounds-1-precheck --out target/eval/e7-adversarial-paper-precheck/runs/e7-adversarial-rounds-1-precheck
cargo run -p ghostpool-harness -- run adversarial --profile evaluation --artifact-mode summary --users generated:30 --rounds 10 --block-time-ms 1000 --seed 0 --run-id e7-adversarial-rounds-10-precheck --out target/eval/e7-adversarial-paper-precheck/runs/e7-adversarial-rounds-10-precheck
cargo run -p ghostpool-harness -- run adversarial --profile evaluation --artifact-mode summary --users generated:300 --rounds 100 --block-time-ms 1000 --seed 0 --run-id e7-adversarial-rounds-100-precheck --out target/eval/e7-adversarial-paper-precheck/runs/e7-adversarial-rounds-100-precheck
cargo run -p ghostpool-harness -- aggregate target/eval/e7-adversarial-paper-precheck --suite --out target/eval/e7-adversarial-paper-precheck/aggregate
cargo run -p ghostpool-harness -- run retention --artifact-mode full
cargo run -p ghostpool-harness -- run retention --artifact-mode full --confirmed-batch-size 3 --reorg-horizon-blocks 128 --reorg-depth-blocks 2
cargo run -p ghostpool-harness -- preset e8 --scale smoke
cargo run -p ghostpool-harness -- preset e8 --scale paper --run-id e8-retention-paper-precheck --out target/eval/e8-retention-paper-precheck
bash target/eval/e8-retention-paper-precheck/reproduce.sh
cargo run -p ghostpool-harness -- aggregate target/eval/e8-retention-paper-precheck --suite --out target/eval/e8-retention-paper-precheck/aggregate
cargo run -p ghostpool-harness -- calibrate prover --samples 3
cargo run -p ghostpool-harness -- calibrate verifier --samples 3
cargo run -p ghostpool-harness --features sp1 -- calibrate prover --proof-backend sp1-compressed --sp1-elf target/sp1/ghostpool-sp1-leaf --samples 3
cargo run -p ghostpool-harness --features sp1 -- calibrate verifier --proof-backend sp1-compressed --sp1-elf target/sp1/ghostpool-sp1-leaf --samples 1 --concurrency 1 --run-id e3-sp1-smoke-s1-c1 --out target/eval/e3-sp1-smoke-s1-c1
cargo run -p ghostpool-harness --features sp1 -- calibrate verifier --proof-backend sp1-compressed --sp1-elf target/sp1/ghostpool-sp1-leaf --samples 1 --concurrency 2 --proof-corpus-source target/eval/e3-sp1-smoke-s1-c1/calibration/proof-corpus.jsonl --run-id e3-sp1-smoke-import-s1-c2 --out target/eval/e3-sp1-smoke-import-s1-c2
cargo run -p ghostpool-harness --features sp1 -- preset e2 --scale smoke --sp1-elf target/sp1/ghostpool-sp1-leaf
cargo run -p ghostpool-harness --features sp1 -- preset e3 --scale paper --sp1-elf target/sp1/ghostpool-sp1-leaf --run-id e3-sp1-paper-plan-precheck --out target/eval/e3-sp1-paper-plan-precheck
cargo run -p ghostpool-harness -- run mempool-scale --pool-size 2 --blocks 1 --users generated:2 --verifier-mode calibrated --calibration-model proof-corpus-replay --calibration-source target/eval/<verifier-calibration-run>/calibration/proof-corpus.jsonl --artifact-mode full
cargo run -p ghostpool-harness -- measure envelope-size --samples 3
cargo run -p ghostpool-harness -- measure envelope-size --samples 100 --run-id e9-envelope-size-paper-precheck --out target/eval/e9-envelope-size-paper-precheck
cargo run -p ghostpool-harness -- aggregate target/eval/e9-envelope-size-paper-precheck --suite --out target/eval/e9-envelope-size-paper-precheck-aggregate
cargo run -p ghostpool-harness -- aggregate target/eval/<run-id>
cargo run -p ghostpool-harness -- aggregate target/eval/<suite-root> --suite
cargo run -p ghostpool-harness -- aggregate target/eval/<suite-root> --suite --paper-admission strict --require-complete-suite
python3 scripts/render_paper_figures.py target/eval/<suite-root>/aggregate
GHOSTPOOL_RETH_DB=<reth-db> \
GHOSTPOOL_WITNESS_RPC=<rpc> \
GHOSTPOOL_E10_SIGNING_SCALAR=<hex> \
GHOSTPOOL_SP1_ELF=target/sp1/ghostpool-sp1-leaf \
scripts/e10_env_probe.sh --suite-root target/eval/<suite-root>
scripts/e10_operator_handoff.sh --suite-root target/eval/<suite-root>
GHOSTPOOL_RETH_DB=<reth-db> \
GHOSTPOOL_WITNESS_RPC=<rpc> \
GHOSTPOOL_E10_SIGNING_SCALAR=<hex> \
GHOSTPOOL_SP1_ELF=target/sp1/ghostpool-sp1-leaf \
scripts/e10_readiness_report.sh --suite-root target/eval/<suite-root> --allow-missing-live-submit
scripts/e10_live_submit_pack.sh \
  --source <source.json> \
  --users <users.jsonl> \
  --steps <steps.jsonl> \
  --events <events.jsonl> \
  --txs <txs.jsonl> \
  --witnesses <witnesses.jsonl> \
  --replay-inputs <replay-inputs.jsonl> \
  --filtering <filtering.jsonl> \
  --inclusion-candidates <inclusion-candidates.jsonl> \
  --inclusions <inclusions.jsonl> \
  --out target/eval/<suite-root>/operator/reth-live-submit-evidence.raw.json \
  --patched-out target/eval/<suite-root>/operator/reth-live-submit-evidence.patched.json
GHOSTPOOL_RETH_DB=<reth-db> \
GHOSTPOOL_WITNESS_RPC=<rpc> \
GHOSTPOOL_E10_SIGNING_SCALAR=<hex> \
GHOSTPOOL_SP1_ELF=target/sp1/ghostpool-sp1-leaf \
GHOSTPOOL_E10_SUITE_ROOT=target/eval/<suite-root> \
scripts/e10_operator_run.sh
GHOSTPOOL_RETH_DB=<reth-db> \
GHOSTPOOL_WITNESS_RPC=<rpc> \
GHOSTPOOL_E10_SIGNING_SCALAR=<hex> \
GHOSTPOOL_SP1_ELF=target/sp1/ghostpool-sp1-leaf \
GHOSTPOOL_E10_SUITE_ROOT=target/eval/<suite-root> \
GHOSTPOOL_LIVE_SUBMIT_EVIDENCE=target/eval/<suite-root>/operator/<live-submit>.json \
scripts/e10_readiness_report.sh --suite-root target/eval/<suite-root>
GHOSTPOOL_RETH_DB=<reth-db> \
GHOSTPOOL_WITNESS_RPC=<rpc> \
GHOSTPOOL_E10_SIGNING_SCALAR=<hex> \
GHOSTPOOL_SP1_ELF=target/sp1/ghostpool-sp1-leaf \
GHOSTPOOL_LIVE_SUBMIT_EVIDENCE=target/eval/<suite-root>/operator/<live-submit>.json \
scripts/final_paper_suite.sh --suite-root target/eval/<suite-root>
scripts/audit_paper_goal_completion.sh --suite-root target/eval/<suite-root>
scripts/verify_harness_structure.sh --suite-root target/eval/final-suite-official-e3-s1000-890914d-20260521
```

## Claim Discipline

The implemented slice supports local synthetic actor-boundary, fixture-verifier
scale, and artifact-discipline claims when validation passes. It does not
support claims of 100k real proof-bound transaction admission,
production-admission ZK completion, on-chain GhostPool state mutation from
E10, exact EVM execution cost, live Ethereum txpool behavior, Reth
payload-builder integration, or calibrated proof-cost evidence from fixture
calibration or fixture proof corpora. Reth-anchored SP1 prepare evidence may
support a real proof-backend generation claim for that client path, but not
deployment, txpool, inclusion, or production-admission claims by itself.
