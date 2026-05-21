# GhostPool Paper Evaluation Completion Audit

Date: 2026-05-21

This audit is maintained as a living completion checklist for the current
paper-evaluation harness checkpoints. Use the git history for the exact commit
that introduced each checkpointed change.

Status: full paper-result objective is not complete. The harness-structure
milestone is complete, but the full active objective still requires real E10
operator/Reth evidence, a final strict E1-E10 aggregate, and paper-grade figure
rendering from that final aggregate.

## Objective Restatement

The active objective is to implement the full GhostPool paper evaluation
harness described by [`paper-evaluation-master-plan.md`](./paper-evaluation-master-plan.md)
with no quality compromise, following the ideal architecture, and with
experiments clear and strong enough to support top-tier security-conference
claims.

Concrete success criteria:

1. The harness architecture is fair, reproducible, and claim-disciplined.
2. Every paper claim has a concrete evidence family and an explicit limitation.
3. Presets, run matrices, schemas, validation, aggregation, and figure inputs
   are aligned with the claim/evidence contract.
4. E1 through E10 are admitted by a final strict suite aggregate.
5. E10 includes real Reth canonical-header evidence, exact-witness SP1 prepare
   evidence, and validation-passing operator live-submit/include/confirm
   evidence.
6. The final aggregate produces admitted figure inputs, and paper figures are
   rendered and reviewed from those inputs.

## Prompt-To-Artifact Checklist

| Requirement | Evidence inspected | Current status |
| --- | --- | --- |
| Use `docs/paper-evaluation-master-plan.md` as source of truth | Master plan source-of-truth order and completion milestone | Passed for harness structure. The document now marks the harness-structure milestone complete and separates it from the final paper-result milestone. |
| Follow ideal architecture | Master plan architecture summary; evidence contract; claim-to-evidence map | Passed for harness structure. The pipeline is `preset` -> single-run bundle -> validation -> suite aggregate -> figure inputs. |
| Fair experiments | Master plan fairness contract; E4/E5/E8/E10 gate descriptions | Passed for harness structure. E4/E5 share scale axes, E5 separates modeled-queue scale from 1k proof-corpus replay, E8 now includes the mixed plaintext-DLEQ/encrypted namespace row needed for the shared-nullifier claim, and E10 live claims require real operator evidence. |
| Explicit claim limitations | Master plan claim-to-evidence map; `docs/evidence-contract.md` ledger | Passed for harness structure. Local, calibrated, real proof, and Reth/operator claims are separated. |
| Harness-structure completion audit | `scripts/audit_harness_structure_completion.sh`; `target/eval/final-suite-official-e3-s1000-890914d-20260521/operator/harness-structure-completion-audit-current.json` | Passed. This separate milestone audit reports `status=complete` for the harness structure while preserving that the full paper-result audit remains blocked only on E10 readiness, the final strict suite, and final paper figures. A readiness report that claims `status=ready` must also carry `reth_db_canonical_access=pass`, so stale marker-only reports cannot satisfy the harness milestone. |
| Reproducible planning surface | `preset`, `run-matrix.json`, `reproduce.sh`, planning schemas, E10 operator schema/runbook export documented and tested by harness tests | Passed for harness structure. E10 operator steps are emitted as operator actions rather than fake executable rows, and the preset writes a versioned operator README beside the E10 input schemas. |
| Bundle validation and paper admission | `validation.json` gates, schema contracts, `aggregate --suite`, `--paper-admission strict`, `--require-complete-suite`; harness test suite | Passed for harness structure. Dirty provenance, schema drift, lifecycle drift, unsupported labels, missing E5 metadata, missing E8 mixed namespace evidence, and incomplete E10 evidence are fail-closed. |
| Paper-facing claim labels | `claims.csv`, `figures.csv`, figure bundle metadata, `paper-package.json` | Passed for harness structure. Standalone CSV outputs preserve chain source, proof modes, proof backend, calibration model/source, proof-corpus hash/source-manifest-hash/size/sampling/binding, chain evidence, ZK evidence, unsupported claims, and limitations so fixture/calibrated/SP1/Reth rows are not flattened. |
| E5 calibrated source integrity | `crates/harness/src/main.rs` requires E5 calibration/corpus sources to live in clean validation-passing verifier-calibration bundles; tests reject unbundled and validation-failed sources | Passed. Current code binds E5 modeled-queue and proof-corpus-replay admission to validation-passing source bundles, and proof-corpus replay entries must match the recorded proof-corpus source manifest hash plus public-input/proof-size bindings while the run `proof_manifest_hash` remains the generated-workload backend identity. |
| E1-E9 local paper artifacts | `target/eval/final-suite-official-e3-s1000-890914d-20260521/aggregate-strict-pre-e10/paper-package.json` | Reassembled into the current final-suite-ready root. The pre-E10 strict aggregate admits E1 through E9 as `present-paper-usable`, with 123 validation-passing paper-usable runs and no dirty tracked worktree. |
| E3 real verifier replay | `target/eval/e3-sp1-replay-s1000-890914d-20260521`; current suite E3 rows | Passed. The current suite injects four real SP1 compressed verifier replay rows at concurrency 1, 2, 4, and 8, with 1000 verifier invocations per row over 100 unique source proofs sampled by deterministic round-robin replay. This supports paper figures as a real verifier-cost replay campaign, not a claim of 4000 unique proof generations. |
| E8 mixed plaintext/encrypted namespace evidence | E8 strict suite coverage requirement; `evidence/inclusion_candidates.jsonl` and `evidence/filtering.jsonl` for the mixed retention run | Passed for harness structure. The mixed row records an encrypted candidate nullifier and a plaintext-DLEQ confirmed artifact with the same `nullifier_index`, non-null `plaintext_certificate_hash`, and `candidate_count_before > 0`, `candidate_count_after = 0`. Suite admission requires this row before E8 is paper-usable. |
| E5 matrix evidence | `target/eval/e5-combined-refresh-85fb5a7-20260521/aggregate-strict/paper-package.json` | Passed under the current gate. The 36-row modeled-queue matrix and 12-row 1k proof-corpus-replay anchor are both admitted; E5 reports `present-paper-usable`, `observed_run_count=48`, `paper_usable_run_count=48`, and `dirty_worktree_run_count=0`. |
| Final-suite assembly | `scripts/assemble_final_suite.sh`; `target/eval/final-suite-official-e3-s1000-890914d-20260521/assembly-manifest.json` | Passed. The assembly script skipped stale base E3/E5 runs, injected four refreshed E3 rows and 48 refreshed E5 rows, and the current suite root carries 123 pre-E10 runs. It remains ready for `GHOSTPOOL_E10_SUITE_ROOT=<root> scripts/e10_operator_run.sh`. |
| Strict final suite | `target/eval/final-suite-official-e3-s1000-890914d-20260521/aggregate-strict-pre-e10/paper-package.json`; `target/eval/final-suite-official-e3-s1000-890914d-20260521/aggregate-strict-require-complete-missing-e10-abs/paper-package.json` | Not complete. The current final-suite-ready aggregate is 9/10: E1-E9 are paper-usable and E10 is the only missing experiment. The fail-closed `--require-complete-suite` gate writes diagnostics with absolute input/output provenance and exits nonzero with the same E10-only blocker. |
| E10 canonical Reth header evidence | Strict aggregate E10 coverage requirements | Missing in current final suite. No E10 Reth-backed header run is present in the inspected strict aggregate. |
| E10 exact-witness SP1 prepare evidence | Strict aggregate E10 `reth-sp1-prepare` requirement; `target/sp1/ghostpool-sp1-leaf` exists | Missing in current final suite. The SP1 ELF exists locally, but no Reth DB, witness RPC, signing scalar, or prepare bundle is present in the aggregate. |
| E10 operator live-submit/include/confirm evidence | Operator import schema, source attestation hash checks, required step timestamps, strict aggregate E10 live-submit requirement | Missing. No validation-passing operator-produced live-submit bundle is present. The harness contract now requires required live-submit latency steps to include positive elapsed time plus ordered operator start/end timestamps, and it rejects operator source ranges whose capture-end block is not the confirmed-nullifier Reth event. |
| E10 source provenance | `operator_transcript_hash`, `evidence_records_hash`, shared chain-domain, shared anchor, shared transaction lineage gates; `scripts/e10_operator_provenance.sh` | Implemented but not satisfied by current artifacts because the live-submit bundle is absent. The provenance helper hashes the operator command/config file and raw sidecar/RPC transcript, redacts endpoint credentials/query strings before fingerprinting endpoint labels, writes `source-provenance.json`, and is smoke-tested by the harness verifier. |
| E10 environment probe | `scripts/e10_env_probe.sh`; `target/eval/final-suite-official-e3-s1000-890914d-20260521/operator/e10-environment-probe-final.json` | Passed for harness structure and blocked for this shell. The probe records missing real Reth/operator environment variables, default SP1 ELF status, and sanitized environment status without exposing signing material. The harness and full-goal audits inspect this generated probe report for the expected tool/environment/search fields and redacted signing-scalar status, so the audit no longer trusts only that the probe script exists. A configured Reth DB path must be a directory containing a readable `mdbx.dat`; arbitrary existing directories are blocked before E10 execution. Witness-RPC probe timeout is controlled by `--rpc-timeout` or `GHOSTPOOL_E10_RPC_TIMEOUT`, matching the final launcher path. |
| E10 operator handoff bundle | `scripts/e10_operator_handoff.sh`; `target/eval/final-suite-official-e3-s1000-890914d-20260521/operator/e10-operator-handoff/` | Passed for harness structure. The generated bundle contains `env.template`, `make-disposable-scalar.sh`, an idempotent `commands.sh` driver, live-submit packaging command, provenance hashing command, `required-inputs.json`, operator JSON/JSONL templates, `claim-boundary-checklist.md`, README, and `handoff-manifest.json` for the concrete suite root. `make-disposable-scalar.sh` writes one reusable disposable scalar env file under the suite operator `secrets/` directory plus address-only public metadata, so prepare-only and final runs can share the same E10 transaction lineage without committing signing material. The driver records environment probe output without stopping on the expected pre-live-submit blocked status, sources that scalar env file when present, runs prepare-only when patched live-submit evidence is absent, and runs the final strict aggregate, figure rendering, and completion audit after patched live-submit evidence exists. The generated pack command reports missing operator files with matching template paths and rejects placeholder-bearing copied templates before packaging evidence, while preserving the claim boundary that no E10 result exists until real operator evidence, strict aggregation, and the completion audit pass. The harness and full-goal audits now also verify that the handoff exposes the Reth canonical DB-open readiness gate instead of only the `mdbx.dat` marker, the exact `eth_getProof` RPC readiness gate instead of only URL presence, top-level RPC timeout control, the reusable disposable scalar secret handoff instead of a raw-only placeholder, provenance hashing guidance, and the prepare/final sequencing cues. |
| E10 operator workflow wrapper | `scripts/e10_operator_run.sh`; shell syntax, help, and preflight checks | Passed for harness structure. The wrapper now routes E10 outputs into `GHOSTPOOL_E10_SUITE_ROOT` when final aggregation is requested, rejects split output/suite roots, passes explicit `reth-live` event-source labels, exposes chain ID, optional exact `tx_source`, and block-range controls, runs the SP1 prepare path with `--prover-mode real --verifier-mode real`, and supports `--preflight-only` for path, Reth MDBX marker, canonical-header DB-open, witness RPC `eth_getProof` capability, feature, scalar, range, live-submit contract, ordered step timestamps, normalized bundle semantic validation, and suite-root validation before long E10 commands. |
| E10 live-submit packer | `scripts/e10_live_submit_pack.sh`; checked-in live-submit schema and hash/preflight commands | Passed for harness structure. The packer composes operator-produced source, users, steps, and lifecycle record arrays into the checked-in live-submit evidence shape, accepts JSON arrays or JSONL rows, runs the existing preflight with hash patching and normalized bundle semantic validation, writes the patched `evidence_records_hash`, and validates the patched JSON before import. It does not synthesize operator evidence. |
| E10 readiness report | `scripts/e10_readiness_report.sh`; `target/eval/final-suite-official-e3-s1000-890914d-20260521/operator/e10-readiness-report-final.json` | Passed for harness structure and blocked for final results in this shell. The report passes the suite root, assembly manifest, operator wrapper, pre-E10 aggregate, fail-closed aggregate, and local SP1 ELF checks, then exits nonzero with explicit missing-input failures for the real Reth MDBX database directory, witness RPC, and disposable signing scalar; operator live-submit evidence is a final-readiness requirement and an explicit warning only when `--allow-missing-live-submit` is used for preflight/prepare-only staging. If `GHOSTPOOL_SP1_ELF` is unset, the readiness report uses `target/sp1/ghostpool-sp1-leaf` as the default local ELF path. Supplied signing scalars are validated through `ghostpool-harness measure signing-scalar --check`, so zero or out-of-range secp256k1 values cannot pass readiness by shape alone. A configured witness RPC must also answer `eth_chainId`, `eth_blockNumber`, and `eth_getProof` for an exact block identifier, so URL presence alone cannot pass readiness; the probe timeout is the same `--rpc-timeout`/`GHOSTPOOL_E10_RPC_TIMEOUT` control exposed by the final launcher. The JSON now also lists the required external inputs and ordered next steps from environment probe through final figure rendering. |
| E10 Reth DB readiness | `scripts/e10_readiness_report.sh`; `ghostpool-harness measure reth-db-check` | Passed for harness structure. A readable `mdbx.dat` marker is no longer enough for readiness: the readiness report always records `reth_db_canonical_access`, marks it `warn` when prerequisites are absent, and opens the DB through the harness Reth provider when a candidate DB path exists and numeric inputs are valid. Canonical-header access failure remains a hard readiness failure. |
| Final paper-suite launcher | `scripts/final_paper_suite.sh`; `scripts/assemble_final_suite.sh` generated README/manifest commands | Passed for harness structure. The top-level launcher reuses or assembles the suite root, runs the E10 readiness gate, runs the E10 operator preflight before long E10 commands, runs the real E10 operator workflow only after required external inputs exist, executes the strict fail-closed aggregate, and renders figures only after the complete E1-E10 package is admitted. `--rpc-timeout` or `GHOSTPOOL_E10_RPC_TIMEOUT` controls all launcher-managed witness RPC probes across environment probe, readiness, operator preflight, prepare, and final run. `--preflight-only` and `--prepare-only` are explicit partial modes and do not complete the paper suite; `--prepare-only` clears future live-submit evidence paths so it cannot import live-submit records or fail only because the patched evidence path has not been produced yet. The renderer itself now refuses incomplete suite packages unless `--allow-incomplete` is passed for diagnostic smoke figures, and the final-suite launcher does not use that relaxation. The launcher now writes `final-paper-suite-report.json` even when E10 readiness blocks, with `run_status=blocked`, `blocked_stage=e10_readiness`, readiness status, failed/warning readiness check IDs, and planned output paths. After final aggregation it records the completion-audit status in the same report and exits nonzero unless the audit passes. |
| Harness verification launcher | `scripts/verify_harness_structure.sh` | Passed for harness structure. The launcher checks `cargo test -p ghostpool-harness -- --list` for the required E4, E5, E8, E10, and dirty-provenance test names before running filtered tests, so stale filters cannot silently pass after running zero tests. It then runs formatting, focused suite-admission tests, shell syntax checks, `git diff --check`, final-suite blocked-readiness report smoke testing, temporary E10 handoff regeneration, disposable-scalar handoff smoke testing, E10 provenance-helper smoke testing, diagnostic pre-E10 SVG rendering, the full-goal audit, and the harness-structure audit for the suite root. The final-suite smoke proves the top-level launcher exits nonzero with missing real E10 inputs while writing `final-paper-suite-report.json` with `blocked_stage=e10_readiness`. The temporary handoff check proves the checked-in generator can still emit syntax-valid command/provenance/pack scripts and machine-readable command/input metadata with the prepare/final sequencing cues, and that the generated scalar helper writes a secret env file while keeping public metadata scalar-free. The diagnostic figure check renders the strict pre-E10 package only with `--allow-incomplete`, verifies nonempty SVG outputs, requires named paper-specific figure kinds for suite admission, E2, E3, E4/E5, E5, E7, E8, E9, and latency p95, and confirms the renderer rejects that same incomplete package without the diagnostic flag. The provenance smoke check verifies 32-byte hash shape, directory transcript hashing, and endpoint secret redaction. |
| Full-goal completion audit | `scripts/audit_paper_goal_completion.sh`; `target/eval/final-suite-official-e3-s1000-890914d-20260521/operator/paper-goal-completion-audit-current.json` | Passed for harness structure and correctly blocked for full-goal completion. The audit maps the prompt to concrete artifacts, passes the master plan, harness scripts, suite root, assembly manifest, pre-E10 E1-E9 package checks, the top-level final-suite report, and clean worktree check, then fails on E10 readiness, the incomplete final strict E1-E10 aggregate, and final figures from that complete aggregate. A future ready E10 report must include a passing `reth_db_canonical_access` check, so stale marker-only readiness reports cannot complete the audit. The audit now also compares `operator/final-paper-suite-report.json` against the readiness report, including suite root, readiness report path, readiness status, and failed/warning readiness check IDs, so a stale blocked-run summary cannot satisfy the prompt-to-artifact checklist. The final strict package must report `input_root` as the audited suite root and `output_root` as the requested final aggregate, preventing paper evidence from being spliced in from a different run. When final figures exist, the audit also checks that the figure manifest points to the admitted final package and matching final aggregate directory, was not rendered with `--allow-incomplete`, embeds `admission_mode=strict`, reports the canonical 10/10 suite count with E10 paper-usable, includes the named paper-specific figure kinds, and lists nonempty SVG outputs. |
| Current diagnostic paper figures | `target/eval/final-suite-official-e3-s1000-890914d-20260521/diagnostic-paper-figures-missing-e10/manifest.json`; `figure-index.md`; `figure-index.csv` | Draft-only. The renderer produced 10 nonempty SVGs from the current absolute-path fail-closed aggregate, including E2, E3, E4/E5, E7, E8, E9, and latency-p95 figures, plus markdown/CSV figure indexes with LaTeX labels, captions, claims, and scope boundaries. The manifest records `allow_incomplete=true`, `paper_usable_experiment_count=9`, and `E10=missing`, so these are useful for figure drafting and review but not final admitted paper evidence. |
| Final paper figures | Figure input generation and renderer exist; E10-complete strict aggregate absent | Not complete. Rendering final paper figures before a complete strict aggregate would produce incomplete paper evidence. The renderer now requires `admission_mode=strict`, canonical 10/10 suite coverage, E10 paper usability, named paper-specific outputs, caption/claim/scope metadata, and markdown/CSV figure indexes by default; `--allow-incomplete` is available only for diagnostic smoke rendering and records that relaxation in the figure manifest. |

## Evidence Commands Run

The audit inspected the worktree, master plan, gap checklist, evidence contract,
E10 operator scripts, checked-in schemas, SP1 ELF presence, and existing
aggregate packages.

Representative commands:

```text
git status --short --branch
git rev-parse --short HEAD
jq '{suite:.suite_summary, validation:.validation_summary}' target/eval/combined-e1-e9-plus-e5-28ee3c9-20260520/aggregate-f07fcfc/paper-package.json
jq '{suite:.suite_summary, validation:.validation_summary}' target/eval/combined-e1-e9-plus-e5-28ee3c9-20260520/aggregate-strict-6a7f367/paper-package.json
jq '{suite:.suite_summary, validation:.validation_summary}' target/eval/e5-sp1-modeled-paper-seed0-55d0169-20260520/aggregate-28ee3c9/paper-package.json
test -x target/sp1/ghostpool-sp1-leaf
env | rg '^(GHOSTPOOL|RETH|SP1|RPC|ETH|DATABASE|DB)_'
find /home/wonjae -maxdepth 6 -type f '(' -name mdbx.dat -o -name mdbx.lck -o -name CURRENT -o -name LOCK ')' 2>/dev/null | rg -i 'reth|mdbx|ethereum|mainnet|sepolia|holesky|chain'
bash -n scripts/e10_operator_run.sh
bash scripts/e10_operator_run.sh --help
bash -n scripts/e10_readiness_report.sh
bash scripts/e10_readiness_report.sh --help
bash -n scripts/e10_env_probe.sh
bash scripts/e10_env_probe.sh --help
scripts/e10_env_probe.sh --suite-root target/eval/final-suite-ready-e10-9891326-20260521 --search-root /home/wonjae --max-depth 6
bash -n scripts/e10_operator_handoff.sh
bash scripts/e10_operator_handoff.sh --help
scripts/e10_operator_handoff.sh --suite-root target/eval/final-suite-ready-e10-9891326-20260521 --sp1-elf target/sp1/ghostpool-sp1-leaf
bash -n scripts/e10_operator_provenance.sh
bash scripts/e10_operator_provenance.sh --help
scripts/e10_operator_provenance.sh --command-file <operator-command.txt> --transcript <raw-transcript-dir> --reth-db <reth-mdbx-db-directory> --witness-rpc <witness-rpc-url> --submission-endpoint <submission-endpoint-or-label> --out <source-provenance.json>
bash -n scripts/e10_live_submit_pack.sh
bash scripts/e10_live_submit_pack.sh --help
scripts/e10_live_submit_pack.sh --compose-only --source <(jq -n '{...}') --users <(jq -n '[...]') --steps <(jq -n '[]') --events <(jq -n '[]') --txs <(jq -n '[]') --witnesses <(jq -n '[]') --replay-inputs <(jq -n '[]') --filtering <(jq -n '[]') --inclusion-candidates <(jq -n '[]') --inclusions <(jq -n '[]') --out /tmp/e10-pack-smoke.json
bash -n scripts/final_paper_suite.sh
bash scripts/final_paper_suite.sh --help
bash -n scripts/audit_paper_goal_completion.sh
bash scripts/audit_paper_goal_completion.sh --help
bash -n scripts/audit_harness_structure_completion.sh
bash scripts/audit_harness_structure_completion.sh --help
scripts/verify_harness_structure.sh --suite-root target/eval/final-suite-ready-e10-9891326-20260521
scripts/audit_harness_structure_completion.sh --suite-root target/eval/final-suite-ready-e10-9891326-20260521
GHOSTPOOL_RETH_DB=/tmp GHOSTPOOL_WITNESS_RPC=http://127.0.0.1:8545 GHOSTPOOL_E10_SIGNING_SCALAR=0x0000000000000000000000000000000000000000000000000000000000000007 GHOSTPOOL_SP1_ELF=target/sp1/ghostpool-sp1-leaf bash scripts/e10_operator_run.sh --preflight-only
GHOSTPOOL_RETH_DB=/tmp GHOSTPOOL_WITNESS_RPC=http://127.0.0.1:8545 GHOSTPOOL_E10_SIGNING_SCALAR=0x0000000000000000000000000000000000000000000000000000000000000007 GHOSTPOOL_SP1_ELF=target/sp1/ghostpool-sp1-leaf GHOSTPOOL_E10_CHAIN_ID=abc bash scripts/e10_operator_run.sh --preflight-only
cargo check -p ghostpool-harness --features "reth json-rpc sp1"
cargo test -p ghostpool-harness --features "reth json-rpc sp1" reth_db_check_command_preflights_canonical_header_access
cargo test -p ghostpool-harness --features reth
cargo test -p ghostpool-harness --features reth reth_live_submit_evidence_check_command_preflights_contract
cargo test -p ghostpool-harness --features reth e10_preset_writes_operator_live_submit_input_schema
cargo test -p ghostpool-harness --features reth e10
cargo test -p ghostpool-harness --features reth reth_live_submit
cargo test -p ghostpool-harness aggregate_suite_requires_e5_modeled_matrix_and_replay_anchor_metadata
cargo test -p ghostpool-harness aggregate_suite_audits_e5_calibration_source_files
cargo test -p ghostpool-harness aggregate_suite_rejects_e10_without_shared_chain_domain
cargo test -p ghostpool-harness -- --list
cargo test -p ghostpool-harness aggregate_suite
cargo test -p ghostpool-harness dirty_runs
cargo test -p ghostpool-harness
cargo clippy -p ghostpool-harness --all-targets --features reth -- -D warnings
cargo clippy -p ghostpool-harness --all-targets -- -D warnings
cargo fmt --all -- --check
git diff --check
cargo run -p ghostpool-harness -- aggregate target/eval/combined-e1-e9-plus-e5-28ee3c9-20260520 --suite --paper-admission strict --require-complete-suite --out target/eval/combined-e1-e9-plus-e5-28ee3c9-20260520/aggregate-strict-214ffd2
scripts/assemble_final_suite.sh --out target/eval/final-suite-ready-e10-9891326-20260521 --aggregate
jq '{validation_summary, suite_summary}' target/eval/final-suite-ready-e10-9891326-20260521/aggregate-strict-pre-e10/paper-package.json
cargo run -p ghostpool-harness -- aggregate target/eval/final-suite-ready-e10-9891326-20260521 --suite --paper-admission strict --require-complete-suite --out target/eval/final-suite-ready-e10-9891326-20260521/aggregate-strict-require-complete-missing-e10
jq '{validation_summary, suite_summary:{present_experiment_count:.suite_summary.present_experiment_count,paper_usable_experiment_count:.suite_summary.paper_usable_experiment_count,all_required_present:.suite_summary.all_required_present,all_required_paper_usable:.suite_summary.all_required_paper_usable}}' target/eval/final-suite-ready-e10-9891326-20260521/aggregate-strict-require-complete-missing-e10/paper-package.json
scripts/e10_readiness_report.sh --suite-root target/eval/final-suite-ready-e10-9891326-20260521 --out target/eval/final-suite-ready-e10-9891326-20260521/operator/e10-readiness-report.json
GHOSTPOOL_SP1_ELF=target/sp1/ghostpool-sp1-leaf scripts/e10_readiness_report.sh --suite-root target/eval/final-suite-ready-e10-9891326-20260521 --out target/eval/final-suite-ready-e10-9891326-20260521/operator/e10-readiness-report-sp1.json
scripts/final_paper_suite.sh --suite-root target/eval/final-suite-ready-e10-9891326-20260521 --preflight-only --allow-missing-live-submit
python3 scripts/render_paper_figures.py target/eval/final-suite-ready-e10-9891326-20260521/aggregate-strict-pre-e10 --out target/eval/final-suite-ready-e10-9891326-20260521/aggregate-strict-pre-e10/diagnostic-paper-figures --allow-incomplete
python3 scripts/render_paper_figures.py target/eval/final-suite-ready-e10-9891326-20260521/aggregate-strict-pre-e10 --out /tmp/ghostpool-should-not-render-final
scripts/audit_paper_goal_completion.sh --suite-root target/eval/final-suite-ready-e10-9891326-20260521
```

The `/tmp` Reth DB preflight and the invalid `GHOSTPOOL_E10_CHAIN_ID=abc`
preflight are expected-failure checks. They confirm the wrapper rejects
arbitrary non-MDBX directories and malformed chain IDs before long E10 commands.
The full-feature `reth-db-check` build/test confirms the preflight command path
is available with the same `reth json-rpc sp1` features used by the E10 operator
launcher.
The historical refreshed strict aggregate is also an expected-failure check: it
writes a diagnostic `paper-package.json` and exits nonzero because that aggregate
still contains old E5 proof-corpus-replay artifacts and because E10 is absent.
After the audit, E5 was refreshed separately at
`target/eval/e5-combined-refresh-85fb5a7-20260521/aggregate-strict`; that
standalone E5 package passes strict E5 admission. E3 was then refreshed at
`target/eval/e3-sp1-replay-s1000-890914d-20260521` with 1000 real verifier
invocations per concurrency row over a 100-proof source corpus. The current
final-suite-ready local root is
`target/eval/final-suite-official-e3-s1000-890914d-20260521`; its strict
pre-E10 aggregate admits E1 through E9 and reports only E10 as missing. The
fail-closed `--require-complete-suite` aggregate against the same root writes
an absolute-path diagnostic package and exits nonzero with the E10-only blocker:
missing canonical Reth headers, SP1 exact-witness prepare, live-submit/include/
confirm latency, shared chain domain, shared canonical anchor, and shared
prepared transaction lineage.
The E10 environment probe found no relevant configured Reth/operator
environment variables in this session, no `reth` binary on `PATH`, and no Reth
DB marker candidates under `/home/wonjae` at depth 6. The SP1 ELF exists at
`target/sp1/ghostpool-sp1-leaf` and is now the default when
`GHOSTPOOL_SP1_ELF` is unset; the Reth database, witness RPC, signing scalar,
and operator live-submit evidence are absent. Therefore a real E10 run cannot
be produced honestly from the current local shell state.

The machine-readable readiness reports preserve that boundary: they mark the
assembled suite and fail-closed diagnostic as passing, but keep the final E10
state `blocked` until the external Reth/operator inputs are supplied.

The final paper-suite launcher preserves the same boundary at the workflow
level: in this shell it exits during readiness rather than running a partial
aggregate or rendering incomplete figures, while still writing
`operator/final-paper-suite-report.json` as the top-level blocked-run artifact
with the concrete failed and warning readiness check IDs.
The current diagnostic pre-E10 figure package renders 10 SVG review figures
only with `--allow-incomplete`, records `allow_incomplete=true` in the
manifest, and the same renderer refuses incomplete strict packages without the
flag. These diagnostic figures are useful for figure drafting and renderer
review but are not final admitted paper evidence.
The E10 provenance-helper smoke uses temporary operator command/transcript files
and a temporary MDBX marker to verify that `source_command_hash` and
`operator_transcript_hash` are 32-byte hashes, directory transcripts are hashed
through a deterministic manifest, and witness RPC credentials/query strings are
not copied into the emitted fingerprint.
The full-goal audit records that same conclusion as a machine-readable
prompt-to-artifact checklist: the current blockers are E10 readiness, the final
strict E1-E10 aggregate, and final figures.
The harness-structure audit records the complementary milestone decision:
the harness itself is complete, and the only remaining full-result work is real
E10 operator/Reth evidence, the final strict E1-E10 aggregate, and figures from
that aggregate.

## Missing Work

The remaining work is experiment production, not harness architecture:

1. Use the assembled suite root
   `target/eval/final-suite-official-e3-s1000-890914d-20260521` or rebuild it with
   `scripts/assemble_final_suite.sh`.
2. Provide E10 operator environment:
   `GHOSTPOOL_RETH_DB`, `GHOSTPOOL_WITNESS_RPC`,
   `GHOSTPOOL_E10_SIGNING_SCALAR`, and `GHOSTPOOL_LIVE_SUBMIT_EVIDENCE` for
   final admission. `GHOSTPOOL_SP1_ELF` is optional when the default local ELF
   exists at `target/sp1/ghostpool-sp1-leaf`.
3. Run `scripts/e10_readiness_report.sh --suite-root <suite-root>
   --allow-missing-live-submit` before the first operator run to confirm local
   paths and the pre-E10 suite state without requiring a live-submit transcript
   that has not been produced yet.
4. Run `scripts/e10_operator_run.sh` to produce canonical-header and SP1
   exact-witness prepare bundles. When targeting the final suite, set
   `GHOSTPOOL_E10_SUITE_ROOT=<suite-root>` so the wrapper writes the E10 bundles
   directly under the suite root that will be aggregated.
5. Produce real operator files under `<suite-root>/operator`: `source.json`,
   `users.jsonl`, `steps.jsonl`, `events.jsonl`, `txs.jsonl`,
   `witnesses.jsonl`, `replay-inputs.jsonl`, `filtering.jsonl`,
   `inclusion-candidates.jsonl`, and `inclusions.jsonl`. The generated
   handoff bundle contains `required-inputs.json`, templates, and
   `claim-boundary-checklist.md`, but templates are not evidence. Run
   `compute-provenance.sh` on the real operator command/config and raw
   sidecar/RPC transcript, then copy its `source_json_fields` into
   `source.json`. The source attestation must include nonzero
   `operator_transcript_hash`, endpoint fingerprints, and a contiguous Reth
   capture range. Package and preflight the files through `pack-live-submit.sh`;
   it rejects missing or placeholder-filled operator files before running
   `ghostpool-harness measure reth-live-submit-evidence-check --allow-hash-patch`,
   which also runs normalized bundle semantic validation before long E10 work,
   and fills `source.evidence_records_hash` through
   `ghostpool-harness measure reth-live-submit-evidence-hash`.
6. Run `scripts/final_paper_suite.sh --suite-root <suite-root>` with the E10
   environment configured. Use `--rpc-timeout` or
   `GHOSTPOOL_E10_RPC_TIMEOUT` when the witness RPC needs a longer probe
   timeout. The launcher imports the live-submit JSON, runs the final strict
   aggregate, and renders figures only if the aggregate succeeds.
8. If running the lower-level pieces manually, import the live-submit JSON
   through the harness and include the resulting bundle in the E1-E10 suite
   root, then run the final strict aggregate:

```text
cargo run -p ghostpool-harness -- aggregate <suite-root> --suite --paper-admission strict --require-complete-suite --out <strict-out>
```

8. Render and review paper figures from the admitted final aggregate outputs.

## Completion Decision

Do not mark the active full objective complete yet. The harness-structure
milestone is complete and committed, with
`scripts/audit_harness_structure_completion.sh` providing the machine-readable
harness-only gate. The full objective still requires the final strict paper
suite and figures. E1 through E9 are now assembled into a final-suite-ready root
with refreshed E5, but the full suite remains blocked by missing E10
real-Reth/operator evidence and final E1-E10 fail-closed re-aggregation.
