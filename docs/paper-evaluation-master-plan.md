# GhostPool Paper Evaluation Master Plan

Date: 2026-05-18

Status: harness-structure milestone complete as of the 2026-05-20 checkpoint.
This document consolidates the paper experiment plan, ideal harness design,
evidence contract, and benchmark boundary into the source-of-truth plan for
using the paper-complete evaluation harness.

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

The harness-structure implementation now turns these requirements into code,
schemas, commands, metrics, and validation gates. No remaining harness-design
ambiguity is known at this checkpoint. The current clean final-result checkpoint
is `target/eval/final-suite-local-e10-clean-a53f760-20260521`: its strict final
aggregate admits E1 through E10, its E10 package includes the `reth-header`,
`reth-sp1-prepare`, and `reth-live-submit-operator` evidence tiers, and its
paper figures are rendered under `paper-figures/`.

Implementation status is tracked in
[`paper-evaluation-gap-checklist.md`](./paper-evaluation-gap-checklist.md).
That checklist records which parts of this plan are implemented by the current
`ghostpool-harness` and which parts remain claim-gated.
The current full-objective completion audit is
[`paper-evaluation-completion-audit.md`](./paper-evaluation-completion-audit.md).
It maps the active objective to concrete artifacts and records the current
clean final-result checkpoint and its completion-audit status.
The harness-structure milestone itself is checked by
`scripts/audit_harness_structure_completion.sh`; this audit may report
`status=complete` only when the harness artifacts are complete and the
remaining full-result blockers are limited to external E10 production, final
strict aggregation, and paper figures.

## Harness Completion Milestone

Date: 2026-05-20

This section is the master plan for finishing the harness-structure milestone.
It intentionally stops before producing the final full paper result suite. The
purpose of this milestone is to make the harness a fair, reproducible, and
claim-disciplined experiment environment so that a later clean session can
focus on experiment production.

The concrete completion target for this milestone is:

- the harness defines one fair experiment protocol for each paper claim class;
- every claim has an explicit evidence requirement and an explicit limitation;
- the E4/E5 scale matrix and the E10 Reth/operator boundary are documented and
  enforced well enough that incomplete evidence cannot be mistaken for a final
  paper result;
- `preset`, `run-matrix.json`, `reproduce.sh`, bundle validation, suite
  aggregation, and figure-input generation are aligned with that protocol;
- the remaining work after this milestone is only experiment production,
  final aggregation, and figure polishing.

The non-goal for this milestone is a tamper-proof artifact notarization system.
The harness should still fail closed on dirty provenance, incompatible suite
coverage, stale claim labels, and missing E10 evidence, but the central
paper requirement is fairness and claim/evidence alignment, not adversarial
artifact custody.

### Architecture Summary

The harness is organized as a five-stage evidence pipeline:

1. `preset` writes the planned experiment protocol: experiment metadata,
   `run-matrix.json`, `reproduce.sh`, planning schemas, and operator-input
   schemas when a run needs external Reth evidence.
2. `run`, `calibrate`, and `measure` execute a single row or measurement and
   emit a normalized bundle under `target/eval/<run-id>/`.
3. Bundle validation checks labels, schemas, privacy boundaries, exact anchors,
   lifecycle counts, calibration metadata, structured claims, provenance, and
   reproducibility.
4. `aggregate --suite` performs heterogeneous E1-E10 coverage admission and
   writes `paper-package.json`, `summary.csv`, `claims.csv`, `validation.csv`,
   `figures.csv`, and plot-ready per-figure CSV bundles. The default
   `--paper-admission development` mode keeps fixture/native proof evidence
   usable for fast harness development; `--paper-admission strict` is the final
   paper-claim gate and requires the E10 Reth prepare tier to include real SP1
   compressed proof evidence.
5. The paper consumes only validation-passing, paper-usable figure inputs whose
   claim labels match the evidence class. The standalone `claims.csv`,
   `figures.csv`, and generated figure bundles carry the same evidence-mode
   context used for admission: chain backend/source, prover and verifier modes,
   proof backend, calibration model/source, proof-corpus hash/source-manifest
   hash/size/sampling, proof-corpus binding, chain-evidence label,
   ZK-evidence label, unsupported claims, and limitations where applicable.

This architecture is intentionally conservative. Local synthetic evidence can
support actor-boundary and scaling claims, calibrated verifier evidence can
support modeled scale claims, proof-corpus replay can anchor verifier cost at
the 1k level, and real Reth claims require real operator/Reth evidence. The
artifact pipeline exists to keep these evidence classes separated.

### Current Harness Status

As of the 2026-05-21 checkpoint, the harness structure supports the planned
paper-evaluation flow:

- E1 through E4 and E6 through E9 have validation-passing, paper-usable local
  artifacts in the current clean aggregate checkpoint;
- E3 now has a refreshed real SP1 compressed verifier replay sweep at
  `target/eval/e3-sp1-replay-s1000-890914d-20260521`: four concurrency rows
  (`1`, `2`, `4`, `8`), 1000 verifier invocations per row, and 100 unique
  source proofs replayed by deterministic round-robin sampling;
- E5 has a refreshed strict aggregate at
  `target/eval/e5-combined-refresh-85fb5a7-20260521/aggregate-strict` with 48
  validation-passing, paper-usable runs: the 36-row `modeled-queue` matrix plus
  the 12-row 1k `proof-corpus-replay` verifier-cost anchor matrix;
- the local E1-E9 evidence plus refreshed E3 and E5 has been assembled into
  `target/eval/final-suite-official-e3-s1000-890914d-20260521` by
  `scripts/assemble_final_suite.sh`; its strict pre-E10 aggregate admits E1
  through E9 and reports only E10 as missing, while the fail-closed
  `aggregate-strict-require-complete-missing-e10-abs` diagnostic exits nonzero
  with the same E10-only blocker and absolute input/output provenance;
- aggregate figure bundling separates incompatible CSV headers instead of
  merging heterogeneous sources;
- E10 suite admission already requires three distinct evidence pieces:
  canonical Reth headers, exact-witness prepare-only evidence, and
  live-submit/include/confirm evidence; those pieces must share a chain domain
  and canonical Reth anchor, and the prepare/live-submit pieces must share a
  prepared transaction lineage key (`anchor`, `nullifier`, and `tx_commit`).
  The operator preflight and normalized bundle validation also require the
  live-submit source capture-end block to be the confirmed-nullifier Reth event,
  so a sidecar range that ends at a plain header cannot enter final admission.
  The suite summary now records the observed E10 evidence tiers (`reth-header`,
  `reth-exact-witness-prepare`, `reth-sp1-prepare`,
  `reth-live-submit-operator`) and the active admission mode;
- E10 presets export operator schemas, a generated operator README, and
  operator action templates for those external evidence-production steps, while
  the executable run matrix remains limited to rows that can run without fake
  placeholder inputs.
- `scripts/e10_readiness_report.sh` now provides a machine-readable final E10
  readiness gate. Against
  `target/eval/final-suite-official-e3-s1000-890914d-20260521`, it passes the suite
  root, assembly manifest, operator-wrapper, pre-E10 aggregate, and fail-closed
  aggregate checks, then exits nonzero because the current shell still lacks
  a real Reth MDBX database directory containing `mdbx.dat`, witness RPC,
  disposable signing scalar, and operator-produced live-submit evidence. The
  SP1 ELF check uses `GHOSTPOOL_SP1_ELF` when supplied and otherwise defaults
  to `target/sp1/ghostpool-sp1-leaf`, so a locally built default ELF is not
  treated as an external operator input. When a candidate Reth DB marker exists,
  the readiness report also opens that DB through
  `ghostpool-harness measure reth-db-check` and verifies canonical header access
  before reporting the DB as ready. The report always emits a
  `reth_db_canonical_access` check, so missing prerequisites are visible as a
  skipped/warned DB-open gate rather than an absent field.
- `scripts/final_paper_suite.sh` is the checked-in end-to-end final-suite
  launcher. It either reuses an assembled suite root or calls
  `scripts/assemble_final_suite.sh`, runs the E10 readiness gate, runs the
  operator workflow preflight before long E10 commands, executes the real E10
  operator workflow only when the required external inputs exist, runs the
  strict `--require-complete-suite` aggregate, and renders paper figures only
  after the complete E1-E10 package is admitted. The operator preflight first
  rejects non-MDBX paths such as `/tmp`, then opens the Reth DB through
  `ghostpool-harness measure reth-db-check` to verify canonical-header access
  before SP1 prepare work starts. Its `--prepare-only` mode is explicitly
  partial: it clears any predeclared future `GHOSTPOOL_LIVE_SUBMIT_EVIDENCE`
  path, may write Reth header and SP1 prepare bundles into the suite root, and
  skips live-submit import plus final aggregation until live-submit evidence is
  available. When readiness is blocked, the launcher still writes
  `operator/final-paper-suite-report.json` with `run_status=blocked`,
  `blocked_stage=e10_readiness`, the readiness report path, failed/warning
  readiness check IDs, and the planned final aggregate/figure paths, so the
  operator handoff and next experiment session have one top-level status
  artifact instead of only shell output.
- `scripts/render_paper_figures.py` is fail-closed by default: it refuses to
  render paper figures unless `paper-package.json` reports passing validation,
  paper-usable rows, all required experiments present, and all required
  experiments paper-usable under `admission_mode=strict`, with the canonical
  ten-experiment suite count. Its output set includes named paper-specific
  figures for suite admission, E2 real prover latency, E3 verifier
  latency/throughput, E4/E5 mempool scale, E5 modeled queue depth, E7
  adversarial rejection coverage, E8 mixed plaintext-DLEQ/encrypted nullifier
  namespace evidence, E9 per-transaction artifact size, and stage-latency p95,
  so these claims are not only hidden in the JSON manifest. The explicit
  `--allow-incomplete` flag is reserved for diagnostic smoke figures and is not used by
  `scripts/final_paper_suite.sh`. The renderer also writes `figure-index.md`
  and `figure-index.csv` with LaTeX labels, captions, supported claims, and
  scope boundaries; the full-goal audit requires that metadata for final
  figures. The current diagnostic SVG package is
  `target/eval/final-suite-official-e3-s1000-890914d-20260521/diagnostic-paper-figures-missing-e10`;
  it is reviewable for E1-E9 figure shape, but its manifest records
  `allow_incomplete=true` and `E10=missing`, so it is not final paper evidence.
- `scripts/audit_paper_goal_completion.sh` is the machine-readable full-goal
  completion audit. It maps the objective to concrete artifacts and fails
  unless the master plan, harness-structure audit script, harness scripts,
  assembled suite root, concrete E10 operator handoff bundle, clean E1-E9
  pre-E10 package, ready E10 inputs, final strict E1-E10 aggregate, and rendered
  figures all exist and agree. The figure gate checks that the manifest points
  back to the admitted final package, that the manifest's aggregate directory
  matches the audited final strict aggregate, and that every listed SVG output
  exists and is nonempty. The final aggregate gate also verifies the package
  `input_root` and `output_root` against the audited suite root and requested
  final aggregate directory. Against the current suite root it passes the harness-structure
  items and blocks on E10 readiness, the incomplete final strict E1-E10
  aggregate, and final figures rendered from that complete aggregate. The final
  figure check rejects manifests rendered with
  `--allow-incomplete` and requires the manifest's embedded suite summary to
  report `admission_mode=strict`, E10 paper usability, the canonical
  ten-experiment suite count, complete required coverage, and the named
  paper-specific figure kinds.
- `scripts/audit_harness_structure_completion.sh` is the separate milestone
  audit for this session boundary. It verifies the source-of-truth documents,
  harness launchers, final-suite-ready E1-E9 root, fail-closed complete-suite
  diagnostic, concrete E10 handoff templates, readiness boundary, and full-goal
  audit blocker set. It is deliberately not a substitute for the full
  paper-result audit.
- `scripts/verify_harness_structure.sh` is the focused operator verification
  launcher for the harness milestone. It first checks that the required E4, E5,
  E10, and dirty-provenance test names are still present in
  `cargo test -- --list`, then runs the actual filtered test gates, shell
  syntax checks, whitespace check, temporary E10 handoff regeneration,
  diagnostic pre-E10 SVG rendering, full-goal audit, and harness-structure
  audit. The temporary handoff check verifies that the checked-in generator can
  still produce syntax-valid commands, provenance, and live-submit packaging
  scripts with the expected input/command metadata and prepare/final
  sequencing. The diagnostic figure check renders the strict pre-E10 package
  only with `--allow-incomplete`, verifies the generated SVG outputs, requires
  the visible named paper-specific figures, and confirms that the same package
  is rejected without that flag.
  This prevents a stale cargo test filter from looking like a successful
  focused verification run after running zero tests, and prevents figure
  renderer readiness from being inferred only from code inspection.
- `scripts/e10_operator_provenance.sh` computes the operator-side source
  provenance fields required by the live-submit source attestation from real
  operator-supplied files: the exact command/config file, the raw transcript
  file or transcript directory, the Reth DB marker, and sanitized endpoint
  labels. The focused harness verifier smoke-tests this helper with a temporary
  transcript directory and checks hash shape plus endpoint secret redaction.
- `scripts/e10_live_submit_pack.sh` packages operator-produced E10 live-submit
  source, user, step, and lifecycle record files into the checked-in
  `reth-live-submit-evidence.schema.json` input shape. It accepts JSON arrays or
  JSONL rows, runs the existing harness preflight with `--allow-hash-patch`,
  writes the patched `source.evidence_records_hash`, and validates the patched
  JSON before import. It does not synthesize evidence; it only reduces manual
  JSON assembly risk for the real operator sidecar output.
- `scripts/e10_env_probe.sh` records sanitized local Reth/operator readiness:
  tool availability, configured E10 environment variables without private scalar
  disclosure, optional witness-RPC health, SP1 ELF path status, and bounded
  Reth DB marker candidates. Against this shell it records no `reth` binary, no
  candidate Reth DB markers under `/home/wonjae` at depth 6, and missing E10
  environment variables, matching the readiness blocker. The harness and
  full-goal audits inspect the generated
  `operator/e10-environment-probe-final.json` report for the expected
  tool/environment/search fields and redacted scalar status, rather than
  accepting script existence as sufficient evidence. The witness-RPC probe
  timeout is controlled by the same `--rpc-timeout`/
  `GHOSTPOOL_E10_RPC_TIMEOUT` setting used by the final launcher.
- `scripts/e10_operator_handoff.sh` writes a concrete operator handoff bundle
  for a suite root: `env.template`, `make-disposable-scalar.sh`, an idempotent
  `commands.sh` driver, a live-submit packaging command, a provenance-hashing command,
  `required-inputs.json`, operator
  JSON/JSONL templates, a claim-boundary checklist, README, and
  `handoff-manifest.json`. Generated commands use shell-safe quoted paths. The
  driver records environment probe output without stopping on the expected
  pre-live-submit blocked status, then runs prepare-only when patched
  live-submit evidence is absent and runs the final strict aggregate, figure
  rendering, and completion audit when that evidence is present. The
  generated pack script fails with file-by-file template guidance when operator
  inputs are absent and rejects placeholder-bearing copied templates before
  packaging evidence. The generated provenance command calls
  `scripts/e10_operator_provenance.sh` to hash the operator command/config and
  raw sidecar/RPC transcript, redact endpoint credentials/query strings, and
  produce `source-provenance.json` fields to copy into `source.json`; it does
  not contact endpoints or create evidence. The bundle is metadata only and
  explicitly says that E10 claims still require real operator evidence, strict
  final aggregation, and a complete audit. The generated scalar helper writes
  one reusable disposable scalar env file under the suite operator `secrets/`
  directory plus address-only public metadata, and `env.template`/`commands.sh`
  source that file when present. This keeps the prepare-only and final E10 runs
  on the same transaction lineage without committing signing material. The
  helper uses the checked scalar-generation command
  `cargo run -q -p ghostpool-harness -- measure signing-scalar --output json`,
  and readiness, environment probing, and operator preflight validate supplied
  scalar values through that parser as nonzero secp256k1 scalars, not only as
  32-byte hex strings. The handoff also exposes
  the exact-block `eth_getProof` witness-RPC readiness gate in the environment
  template, command sequence, README, and claim-boundary checklist, and exposes
  the shared `GHOSTPOOL_E10_RPC_TIMEOUT` control so operators can tune slow
  witness RPC probes without bypassing `scripts/final_paper_suite.sh`.

The remaining gap after the harness milestone is therefore experiment
production, not an unresolved harness-design question: an operator must produce
a real validation-passing E10 Reth live-submit bundle, the final E1-E10 suite
aggregate must be run with the refreshed E5 and E10 bundles included, and the
admitted figure inputs must be rendered and reviewed as paper figures.

### E10 Real-Reth And Proof Path

E10 is the external-validity bridge between the local/calibrated paper harness
and a real Ethereum client environment. The intended paper-preferred path is:

1. observe canonical block anchors from a read-only Reth database;
2. obtain exact-block account/storage witnesses through JSON-RPC
   `eth_getProof`;
3. prepare a GhostPool encrypted transaction against that real Reth anchor;
4. generate proof evidence with a real backend, preferably SP1 compressed when
   the SP1 ELF is available;
5. submit the prepared GhostPool artifact through the local/operator
   GhostPool lifecycle rather than mutating Ethereum chain state;
6. verify and import the resulting lifecycle evidence as normal paper
   artifacts.

This does not turn E10 into a production deployment claim. GhostPool is not
deployed to the chain in this milestone, and E10 does not claim that the
GhostPool result mutates canonical Ethereum state. The claim is that every part
that can realistically be connected to the live client environment is connected
to Reth: the chain anchor, exact witness source, proof-producing client
preparation path, and operator-produced submit/include/confirm lifecycle. The
parts that cannot be reflected on-chain without a production deployment remain
inside the GhostPool harness/operator environment and are labeled accordingly.

Real proof generation is therefore part of the preferred E10 evidence package,
but it is not allowed to overstate the result. Fixture/native proof-shaped
artifacts remain non-ZK evidence; SP1 compressed artifacts are real proof-backend
evidence, but still not production-admission ZK completion or on-chain
deployment evidence unless a future admission-grade deployment path exists.

For result production without a separately installed Reth node, the harness also
provides a local E10 lab path:

- `ghostpool-harness measure e10-devnet-fixture` creates a small real
  Reth-MDBX database with canonical headers and an exact-block account proof
  state file for the disposable E10 signer;
- `scripts/e10_devnet_witness_rpc.py` serves that state through the same
  `eth_chainId`, `eth_blockNumber`, and exact-block `eth_getProof` RPC methods
  checked by the normal E10 readiness gate;
- `ghostpool-harness measure e10-local-operator-evidence` derives
  live-submit/include/confirm operator evidence from the concrete SP1 prepare
  bundle and the fixture's confirmation block, then the normal
  `scripts/final_paper_suite.sh` path validates, imports, strictly aggregates,
  and renders figures.

This path is valid for local Reth/operator lab evidence and paper-method
figures when labeled that way. It is deliberately not a synced-mainnet,
production txpool, production payload-builder, or on-chain GhostPool state
mutation claim.

The implementation deliberately separates fast harness iteration from final
paper admission:

- `aggregate --suite` or `aggregate --suite --paper-admission development`
  accepts fixture/native prepare evidence for E10 wiring, artifact-shape,
  schema, aggregation, and figure-input development;
- `aggregate --suite --paper-admission strict --require-complete-suite`
  requires the same E10 structure plus the `reth-sp1-prepare` tier: the
  prepare bundle must be Reth-backed, exact-witness, `prover_mode=real`,
  `proof_backend=sp1-compressed`, retain passing `txs.jsonl`,
  `witnesses.jsonl`, and `replay_inputs.jsonl`, and carry an SP1 prover report
  with proof identity fields.

This split is required for engineering velocity. Fixture/native E10 rows may
complete the development suite, but they are explicitly classified as
development evidence and cannot satisfy strict paper admission for the
Reth-anchored proof-generation claim.

### Fairness Contract

All comparative paper claims must be evaluated under a shared experiment
contract:

- the compared rows use the same workload family, pool-size point, arrival-rate
  point, block schedule, seed/repetition policy, user-generation policy, and
  artifact mode unless the difference is the controlled variable;
- fixture, calibrated, and real proof-cost evidence are never mixed into one
  unlabeled result;
- local synthetic, recorded replay, JSON-RPC, Reth prepare-only, and Reth
  live-submit evidence are never merged into one unlabeled chain result;
- E4 fixture scale and E5 calibrated scale share the 1k/10k/100k pool-size
  axis and below/near/above capacity-relative arrival-rate axis;
- E5 modeled-queue rows are the primary 10k/100k scale evidence, and the 1k
  proof-corpus-replay rows are a verifier-cost anchor, not proof that every
  10k/100k synthetic envelope carried a matching real proof;
- E5 calibrated rows count only when their referenced verifier calibration or
  proof corpus source belongs to a clean, validation-passing
  `verifier-calibration` artifact bundle, and proof-corpus replay rows bind
  every corpus entry to the recorded proof-corpus source manifest hash plus the
  public-input hash and proof-size fields; the run's own `proof_manifest_hash`
  remains the generated-workload proof backend identity;
- E10 live submission, inclusion, confirmation, and latency claims require a
  real operator-produced Reth live-submit bundle, not a header-only or
  prepare-only run.

The paper may claim that the harness compares methods fairly only for rows that
share this contract. If a row intentionally changes the contract, that row is
an ablation and must be labeled as such.

### Claim-To-Evidence Map

Allowed claim classes after the harness milestone:

| Claim class | Required evidence | Allowed scope | Explicit limitation |
| --- | --- | --- | --- |
| Actor-boundary correctness | E1 full local-stream bundle with client-path and encrypted builder-surface claims | Local protocol-flow correctness | Not live Ethereum txpool or Reth payload-builder behavior |
| Exact-anchor client workflow | Witness reports matching envelope anchors, replay inputs when full mode is required | Harness client preparation path | Not arbitrary external wallet behavior |
| Encrypted builder surface | Builder-visible candidate records and boundary audit | Builder policy sees public encrypted-candidate metadata only | Not opened-payload builder handoff |
| Fixture mempool scale | E4 full pool-size x arrival matrix | Non-cryptographic scaling and artifact-contract stress | Not ZK proof-cost evidence |
| Real prover/verifier micro-cost | E2/E3 real calibration artifacts with sample floors and clean provenance | Backend micro-cost distributions | Not system-level 100k proof-bound admission by itself |
| Calibrated large-scale verifier pressure | E5 modeled-queue matrix sourced from a clean, validation-passing real verifier-calibration bundle | Deterministic queue-scale behavior at 1k/10k/100k | Not wall-clock real verification for every transaction |
| 1k verifier-cost anchor | E5 1k proof-corpus-replay matrix with validation-passing corpus source and proof-corpus source-manifest/public-input/proof-size binding | Real proof verification replay anchor for verifier pressure | Not proof-envelope matching for generated workload unless separately proven |
| Local e2e latency | E6 local-stream-e2e lifecycle and latency artifacts | Local prepare/submit/include/confirm timing | Not live-network latency |
| Adversarial rejection behavior | E7 required rejection classes and pressure points | Implemented local adversarial controls | Not live mixed-rate adversarial network traffic |
| Retention and reorg behavior | E8 batch x horizon x depth matrix | Local confirmed-nullifier retention and synthetic reorg rollback | Not live L1/L2 reorg economics |
| Shared plaintext/encrypted nullifier namespace | E8 mixed namespace row with an encrypted candidate removed by a plaintext-DLEQ confirmed artifact for the same nullifier | Local evidence that plaintext transaction artifacts and encrypted GhostPool envelopes share the confirmed-nullifier namespace | The mixed row uses a deterministic local artifact stream; live Reth extraction still requires E10 operator evidence |
| Reth canonical observation | E10 `reth-live` canonical new-block events | Canonical Reth header observation | Not tx submission or inclusion |
| Reth exact-witness prepare and proof generation | E10 `reth-live-prepare` exact-block witness, prepared tx evidence, proof backend identity, and, for the paper-preferred path, SP1 compressed proof generation artifacts | Prepare-only client/witness/proof bridge bound to a real Reth anchor | Not txpool admission, inclusion, confirmation, latency, on-chain state mutation, or production-admission ZK completion |
| Reth live submit/include/confirm | E10 validation-passing operator live-submit import with source attestation, raw transcript hash, lifecycle records, positive latency steps, confirmed-nullifier event artifacts, and contiguous capture range | Real operator/Reth sidecar evidence for live transport and confirmation path | Operator attestation plus deterministic source-to-record hash binding and raw transcript digest, not independently signed sidecar provenance |

Disallowed claim classes remain disallowed until separate evidence exists:

- 100k real proof-bound transaction admission unless all corresponding proofs
  are generated and verified for the run;
- production-admission zero-knowledge completion from fixture or calibrated
  rows;
- live Ethereum txpool, payload-builder handoff, inclusion, confirmation, or
  latency from local synthetic evidence;
- live Reth txpool submission, inclusion, confirmation, or latency from
  `reth-live` or `reth-live-prepare` alone;
- on-chain GhostPool state mutation from E10; E10 binds to real Reth
  anchors/witnesses but keeps GhostPool execution in the harness/operator
  environment;
- exact EVM execution or gas-accounting claims from nonce-only local synthetic
  projection.

### Harness Completion Slices

The following slices are the completed harness-structure work record. Future
changes to this milestone area should continue to follow the same cycle:

1. Plan: state the claim/fairness risk the slice closes.
2. Implement: update code, schemas, presets, or docs with the smallest durable
   change that closes the risk.
3. Review: check the result against the claim-to-evidence map and the
   non-negotiable invariants.
4. Verify: run focused tests or command smoke checks and record any remaining
   experiment-production gap.

#### Slice H1. Fairness And Claim Contract

Status: implemented.

Goal: make the fair experiment protocol the center of the harness milestone.

Implementation:

- keep this section as the source of truth for the harness-completion milestone;
- keep E4/E5/E10 wording aligned with the claim-to-evidence map;
- state clearly that 100k modeled scale and 1k proof-corpus replay answer
  different questions and must not be collapsed into one "real 100k proof"
  claim;
- keep "existing method is more accurate" or "GhostPool is more accurate"
  claims out of scope unless a matched baseline and metric are added.

Review:

- every allowed claim has a concrete artifact family;
- every artifact family has a limitation;
- no claim relies on a proxy signal alone.

Verification:

```text
rg -n "100k real|live Reth|proof-corpus|modeled-queue|claim" docs/paper-evaluation-master-plan.md
```

#### Slice H2. Fair Matrix Design

Status: implemented.

Goal: ensure the experiment matrices encode fair comparisons.

Implementation:

- maintain E4 and E5 pool-size points at 1k, 10k, and 100k;
- maintain below/near/above capacity-relative arrival-rate points;
- maintain E5 verifier-worker points at 1, 2, 4, and 8;
- maintain E5 as two evidence tracks:
  `modeled-queue` for the full scale matrix and `proof-corpus-replay` for the
  1k verifier-cost anchor matrix;
- ensure suite coverage describes missing scale points by axis value, not only
  by run count.

Review:

- the same workload and arrival semantics are used across comparable rows;
- each controlled variable appears explicitly in run IDs, manifests, and figure
  input metadata;
- proof-cost model differences are labels, not hidden configuration changes.

Verification:

```text
cargo test -p ghostpool-harness aggregate_suite_accepts_complete_e4_fixture_matrix
cargo test -p ghostpool-harness aggregate_suite_requires_e5_modeled_matrix_and_replay_anchor_metadata
```

#### Slice H3. Reproducibility Surface

Status: implemented.

Goal: make the next clean experiment session operationally simple.

Implementation:

- keep `preset suite`, `preset e5`, and `preset e10` aligned with this fairness
  contract;
- ensure `run-matrix.json`, `experiment.toml`, `reproduce.sh`, planning
  schemas, operator-input schemas, and operator runbooks are emitted where
  needed;
- keep E10 operator schema and runbook export coupled to the preset so external
  evidence is produced against the same contract the harness imports;
- keep E10 operator action templates in `preset.json` so the canonical-header,
  exact-witness prepare, and live-submit import steps are visible without
  polluting `run-matrix.json` with non-executable placeholder rows;
- keep long calibration support resumable through partial streams rather than
  manual artifact surgery.

Review:

- a future session can start from a clean commit and run the generated
  `reproduce.sh` without rediscovering the protocol;
- failed or incomplete experiments produce diagnostic artifacts rather than
  silent omissions.

Verification:

```text
cargo run -p ghostpool-harness -- preset suite --scale smoke --out target/eval/<suite-plan>
cargo run -p ghostpool-harness -- preset e5 --scale paper --out target/eval/<e5-plan>
```

#### Slice H4. Minimal Claim Admission Gates

Status: implemented.

Goal: prevent only the paper-dangerous promotions.

Implementation:

- keep bundle validation fail-closed on dirty worktree or unknown revision;
- keep `aggregate --suite --require-complete-suite` failing unless all E1-E10
  required coverage passes under the selected admission mode;
- keep `aggregate --suite --paper-admission development` as the fast harness
  gate and `aggregate --suite --paper-admission strict --require-complete-suite`
  as the final paper-claim gate;
- keep E5 incomplete unless both the full modeled-queue matrix and 1k
  proof-corpus-replay anchor matrix satisfy calibration/corpus metadata gates;
- keep E10 incomplete unless canonical headers, exact-witness prepare-only
  evidence, and live submit/include/confirm evidence all validate, share a
  chain domain and canonical Reth anchor, and link the prepare/live-submit rows
  through the same prepared transaction lineage key;
- in strict admission, keep E10 incomplete unless the prepare evidence reaches
  the `reth-sp1-prepare` tier;
- keep figure bundles restricted to validation-passing, paper-usable plot
  sources.

Review:

- no local synthetic artifact can satisfy a live Reth claim;
- no calibrated artifact can satisfy a real proof-bound 100k admission claim;
- no header-only or prepare-only Reth run can satisfy live-submit coverage.

Verification:

```text
cargo test -p ghostpool-harness aggregate_suite_requires_e10_reth_live_submission_package
cargo test -p ghostpool-harness aggregate_suite_strict_e10_requires_sp1_prepare_tier
cargo test -p ghostpool-harness aggregate_require_complete_suite_fails_after_writing_incomplete_package
cargo test -p ghostpool-harness aggregate_keeps_dirty_runs_out_of_paper_usable_outputs
```

#### Slice H5. Harness Milestone Review And Handoff

Status: implemented.

Goal: close the harness milestone and leave only experiment production.

Implementation:

- update [`paper-evaluation-gap-checklist.md`](./paper-evaluation-gap-checklist.md)
  with the harness milestone status;
- record that complete paper results still require real E10 operator/Reth
  evidence, final E1-E10 aggregation, and paper-grade figures;
- commit the docs/code checkpoint from a clean worktree.

Review:

- the master plan distinguishes harness completion from experiment completion;
- every remaining item is an experiment-production task, not an unresolved
  harness-design ambiguity;
- the next session can use the harness without reopening the architecture
  decision.

Verification:

```text
cargo fmt --all -- --check
cargo test -p ghostpool-harness -- --list
cargo test -p ghostpool-harness aggregate_suite
cargo test -p ghostpool-harness dirty_runs
scripts/verify_harness_structure.sh --suite-root target/eval/final-suite-official-e3-s1000-890914d-20260521
git diff --check
```

### Harness Milestone Exit Criteria

This harness milestone is complete when:

- this master plan contains the fairness contract, claim-to-evidence map, slice
  plan, and remaining experiment-production list;
- the gap checklist agrees that harness-structure work is complete or lists
  only explicit implementation defects;
- focused tests for E4/E5/E10 suite admission and dirty-provenance exclusion
  pass in the current checkout, or any skipped test has a concrete reason;
- `git diff --check` passes;
- the checkpoint is committed.

As of the 2026-05-20 checkpoint, these exit criteria are satisfied for the
harness-structure milestone. The final paper-result milestone is intentionally
not complete: it still requires a real validation-passing E10 operator/Reth
live-submit bundle, a final strict E1-E10 aggregate, and paper figure rendering
from the admitted aggregate outputs.

Verification run for the checkpoint:

```text
cargo test -p ghostpool-harness
cargo clippy -p ghostpool-harness --all-targets -- -D warnings
cargo fmt --all -- --check
git diff --check
```

This milestone is not the full paper-complete evaluation. The full evaluation
is complete only after a later clean experiment session imports a real E10
operator/Reth live-submit bundle, runs the final E1-E10 suite aggregate, and
generates the paper figures.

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
- E5 suite admission resolves calibration and corpus sources back to their
  source artifact bundle and requires clean provenance, `validation.status=pass`,
  `paper_usable=true`, and a passing validation entry for the referenced file.
- A `proof-corpus-replay` run remains `calibrated` unless every replayed proof
  is generated for and bound to the matching synthetic envelope.
- Proof-corpus replay metadata must be canonical: the sampling label is
  `deterministic-seeded-round-robin:<u64 seed>`, the seed must match the run
  stream seed, and the corpus must use zero-based contiguous sample indices
  with proof-corpus source-manifest/public-input/proof-size binding.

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
- support explicit verifier proof-corpus replay, where `--samples` counts
  actual verifier invocations and the calibration artifact records
  `evidence_kind=proof-corpus-replay`, `unique_proof_count`, and
  `verification_invocations`; this is the preferred 1k verifier figure path
  when generating 1000 unique SP1 proofs is too expensive;
- emit per-sample calibration evidence as a final validated
  `calibration/samples.jsonl` file and as incremental partial JSONL checkpoint
  streams during long real prover/verifier calibration runs; calibration
  commands must refuse to overwrite nonempty calibration outputs by default and
  support explicit `--resume` continuation from validated partial streams;
- in the full suite preset, route E3 verifier calibration to the matching E2
  prover-calibration corpus when both experiments are planned together;
- record corpus hash, size, sampling policy, backend labels, and binding status;
- aggregate E5 calibrated rows by resolving the referenced calibration/corpus
  source files back to clean, validation-passing verifier-calibration bundles
  and rejecting missing, fixture, undersampled, hash-mismatched, or unbundled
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
- implement E8 nullifier retention, pruning, synthetic reorg cost, and a
  mixed plaintext-DLEQ/encrypted namespace row;
- keep unsupported live/Reth claims gated; executable Reth slices may claim
  only the concrete canonical-header artifacts and prepare-only exact-witness
  artifacts they record.

Verification:

```text
cargo run -p ghostpool-harness -- run adversarial --artifact-mode summary --users generated:3 --rounds 1
cargo run -p ghostpool-harness -- run retention --artifact-mode summary
cargo run -p ghostpool-harness -- run retention --artifact-mode full --confirmed-batch-size 2 --reorg-depth-blocks 2
cargo run -p ghostpool-harness -- run retention --artifact-mode full --confirmation-kind plaintext-dleq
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
- render admitted figure bundles into deterministic SVG review figures with
  `scripts/render_paper_figures.py`, keeping the validated CSVs as the source
  of truth and requiring an explicit `--allow-incomplete` flag for diagnostic
  smoke figures from incomplete suites;
- generate minimal paper evaluation package index and suite coverage summary;
- ensure every figure can be traced to run IDs and validation status.

Verification:

```text
cargo run -p ghostpool-harness -- aggregate target/eval/<experiment-id>
cargo run -p ghostpool-harness -- aggregate target/eval/<suite-root> --suite
python3 scripts/render_paper_figures.py target/eval/<suite-root>/aggregate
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
2. E2 prover calibration with 100 to 1000 samples when feasible. The preset
   supports `--samples <N>` so a result campaign can raise this without editing
   generated commands by hand.
3. E3 verifier calibration with concurrency sweep. For the preferred 1k
   real-verifier figure campaign, first produce or reuse a 100+ row real SP1
   `proof-corpus.jsonl`, then run
   `preset e3 --scale paper --samples 1000 --calibration-source <proof-corpus.jsonl>`;
   the generated commands add `--proof-corpus-replay`, so the figure claims
   1000 actual verifier invocations over the explicitly reported unique proof
   corpus rather than 1000 unique proof generations.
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
9. E8 confirmed-nullifier retention/reorg/readmission experiment, including a
   mixed row where a plaintext-DLEQ confirmation removes an encrypted
   GhostPool candidate with the same `NullifierIndex`.
10. E10 Reth evidence package with canonical header observations,
    exact-witness prepare-only client evidence, real proof generation on the
    paper-preferred SP1 path, and live submit/include/confirm latency evidence
    imported from operator-produced real sidecar/Reth runs when operator
    infrastructure is available. If the operator must use a fixture/native
    prover for a smoke run, that bundle remains useful control-plane evidence
    but cannot support a ZK proof-generation claim. The import path validates
    the operator JSON against the checked-in draft-2020-12 input schema and
    validates supplied lifecycle arrays against the checked-in artifact schemas.
    The live-submit source attestation must preserve operator provenance,
    endpoint fingerprints, a raw operator transcript hash, a deterministic hash
    over the imported users, latency steps, and lifecycle record arrays, and a
    contiguous captured Reth block range. Required operator latency steps must
    also carry positive elapsed time plus operator-observed start/end
    timestamps in required prepare, submit, inclusion, and confirmation order,
    and suite aggregation must count live-submit evidence only when the source,
    event, witness, replay-input, transaction, inclusion, filtering, and
    positive-latency artifacts all validate and the header, prepare, and submit
    rows share the same chain domain. E10 and suite
    preset artifacts include the
    operator schema under
    `operator-input-schemas/`, an operator schema index, a generated
    `operator-input-schemas/README.md` runbook, and the nested record schemas
    required for preflight validation before execution. The harness also
    exposes `ghostpool-harness measure reth-live-submit-evidence-check --input
    <json> --allow-hash-patch` so operators can preflight the full JSON,
    nested lifecycle schemas, source attestation, capture range, users, latency
    steps with ordered operator timestamps, computed hash, and the same
    normalized bundle semantic validation used by import before long runs.
    It also exposes
    `ghostpool-harness measure reth-live-submit-evidence-hash --input <json>
    --out <patched-json>` so operators can compute the exact source
    `evidence_records_hash` without reimplementing the artifact hash framing.
    `scripts/e10_operator_run.sh` is the checked-in operator workflow wrapper
    for the real-environment path: it runs the header observation, SP1
    prepare-only evidence, optional live-submit evidence patch/import, and
    optional final strict suite aggregate from environment-supplied paths. When
    `GHOSTPOOL_E10_SUITE_ROOT` is supplied, the wrapper writes E10 bundles into
    that same suite root before aggregation, rejects split output/suite roots,
    and runs the SP1 prepare step with explicit real prover/verifier modes so
    it can satisfy strict E10 admission when the external Reth and operator
    inputs are present. The wrapper also supports `--preflight-only`, which
    validates the required paths, chain ID, optional exact `tx_source`, 32-byte
    signing scalar shape, strict-evidence Cargo features, block-range
    arguments, optional live-submit contract, and existing suite-root directory
    before launching long E10 commands.
    `scripts/e10_readiness_report.sh` is the checked-in machine-readable
    readiness gate for the same path. It writes
    `operator/e10-readiness-report.json` under a supplied suite root, exits
    nonzero when final E10 admission is blocked, and records exactly which
    checks pass, warn, or fail without fabricating operator evidence. The
    readiness and operator preflight paths actively probe the configured witness
    RPC for `eth_chainId`, `eth_blockNumber`, and exact-block `eth_getProof`, so
    an E10 run cannot pass readiness merely because a URL was supplied. The
    same `--rpc-timeout`/`GHOSTPOOL_E10_RPC_TIMEOUT` setting is threaded through
    the environment probe, readiness report, operator preflight, prepare run,
    and final run.
    Operators may run it with `--allow-missing-live-submit` before the sidecar
    transcript has been produced, but final suite admission must be checked
    without that flag.
    `scripts/final_paper_suite.sh` is the top-level final production command:
    it gates readiness, runs `scripts/e10_operator_run.sh --preflight-only`,
    runs `scripts/e10_operator_run.sh`, writes the final strict aggregate, and
    renders figures from that aggregate. It is fail-closed: if E10 readiness or
    operator preflight fails, the script stops before E10 execution; if strict
    aggregation fails, figure rendering is skipped. A readiness-blocked run
    still writes `operator/final-paper-suite-report.json` with
    `blocked_stage=e10_readiness`, readiness status, failed/warning readiness
    check IDs, and planned aggregate/figure paths, so failed production
    attempts remain reproducible artifacts rather than shell-only state. It
    also exposes
    `--rpc-timeout` as the top-level control for launcher-managed witness RPC
    probes instead of requiring operators to invoke lower-level scripts directly
    to tune slow endpoints.
    `scripts/e10_live_submit_pack.sh` is the operator-side packaging helper for
    the live-submit JSON consumed by that workflow; it composes source/users/
    steps/records files, patches the evidence-record hash through the harness,
    and rejects schema or lifecycle drift before import.
    `scripts/e10_env_probe.sh` runs before the final launcher readiness gate and
    leaves `operator/e10-environment-probe-final.json`, making Reth DB/RPC/tool
    discovery and missing environment variables reproducible.
    `scripts/e10_operator_handoff.sh` is the concrete suite-root handoff for
    the operator: it writes the exact environment template, command sequence,
    reusable disposable-scalar secret helper, required-input manifest, operator
    input templates, claim-boundary checklist, shell-safe command strings,
    pack-time missing-input diagnostics, and placeholder rejection needed to
    produce Reth header, SP1 prepare, live-submit packaging, final aggregate,
    and completion-audit artifacts. The scalar helper writes a secret env file
    plus address-only public metadata and is smoke-tested to avoid leaking the
    scalar in public metadata. The handoff text mirrors the active readiness
    gate that requires exact-block `eth_getProof`, not just a reachable witness
    URL, and carries the same `GHOSTPOOL_E10_RPC_TIMEOUT` setting through the
    generated command sequence.
    `scripts/audit_harness_structure_completion.sh` is the explicit
    harness-milestone gate. It returns complete only when the harness,
    final-suite-ready E1-E9 artifacts, E10 handoff bundle, readiness boundary,
    and full-goal blocker set agree that the remaining work is external E10
    production, final aggregation, and figures.
    After rendering figures, it runs
    `scripts/audit_paper_goal_completion.sh` so a successful final run leaves a
    machine-readable prompt-to-artifact completion checklist under
    `operator/paper-goal-completion-audit.json`; that checklist dereferences the
    top-level `operator/final-paper-suite-report.json`, rendered figure
    manifest, final aggregate, and listed SVG files. It verifies that the
    final-suite report matches the readiness report's status and failed/warning
    readiness check IDs, that the final aggregate belongs to the audited suite
    root, and that figure files exist, rather than trusting manifests alone.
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
- Reth-anchored GhostPool proof generation when E10 prepare is run with a real
  proof backend such as SP1 compressed and the resulting manifest/prover reports
  validate; this is proof-backend evidence, not on-chain deployment evidence;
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
- production-admission ZK completion or on-chain GhostPool state mutation from
  Reth-anchored SP1 prepare evidence alone;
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
