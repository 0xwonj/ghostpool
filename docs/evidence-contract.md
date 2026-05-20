# GhostPool Evidence Contract

Date: 2026-05-21

Status: Harness-structure milestone complete and audited. The full paper-result
suite remains blocked on real E10 operator/Reth evidence, final strict E1-E10
aggregation, and paper figures. This document defines which implementation
claims are currently supported, which are blocked, and what artifact metadata
every future proof or benchmark result must carry.

The contract is intentionally conservative. A claim is not paper-usable unless
it maps to a concrete test, benchmark, manifest, artifact, or explicit
limitation.

Paper-facing experiment definitions live in
[`paper-experiment-plan.md`](./paper-experiment-plan.md). That document defines
which experiments should be run, how harness results should be labeled, and
which limitations must appear with each result.

The ideal harness control, measurement, artifact, and claim-audit surface for
those experiments is defined in
[`paper-experiment-harness-design.md`](./paper-experiment-harness-design.md).

## Status Labels

| Status | Meaning |
| --- | --- |
| Implemented and tested | The code path exists and has focused tests. |
| Implemented and audited harness milestone | The harness control structure exists, has machine-checkable audit coverage, and still separates final-result blockers from completed structure. |
| Benchmark-backed | The code path has reproducible benchmark artifacts. |
| Emulated evidence | The measured path exists only through an explicit emulation or fixture. |
| Scaffolded but not evidence | Interfaces or negative tests exist, but positive production evidence is missing. |
| Research-only | The work is useful for analysis but is not the Ethereum-compatible production line. |
| Out of scope | The base protocol and paper should not claim it. |

## Current Evidence Ledger

| Claim or capability | Status | Current evidence | Paper use | Next owner |
| --- | --- | --- | --- | --- |
| Production-shaped encrypted admission pipeline | Implemented and tested | `ghostpool-mempool` admission checks domain, commitments, nullifier state, freshness, and proof reports. Tests are fixture-backed. | Architecture claim only; not ZK performance evidence. | Milestone 2 |
| Builder-visible encrypted inclusion candidate API | Implemented and tested | `ghostpool-mempool` exposes `EncryptedInclusionCandidate` values after anchor, base-fee, replacement, expiry, and confirmed-nullifier revalidation. The default `ghostpool-harness local-stream` path selects only this encrypted surface and does not require opening/decryption. | Local protocol-flow simulation claim only. Not direct Reth txpool or payload-builder integration. Not opened-payload builder handoff. | Closed in local stream slice |
| Block-indexed confirmed-nullifier retention | Implemented and tested | `ghostpool-mempool` stores confirmed nullifier artifacts by block identity and supports reorg rollback in mock tests. | Internal lifecycle claim. Not real-chain extraction evidence yet. | Closed in Milestone 3 |
| Reth-backed canonical anchor lookup | Implemented and tested | Reth provider can support public anchor access. | Anchor lookup claim only. Not txpool, builder, or nullifier-event integration. | Milestone 5 |
| Reth exact-witness prepare-only bridge | Implemented control-plane evidence | `ghostpool-harness run reth-live --backend reth --reth-db <path> --witness-rpc <url> --prepare-signing-scalar <hex>` switches the executed bundle to `scenario=reth-live-prepare` when built with `--features "reth json-rpc"`. It observes canonical Reth `new-block` events, attaches JSON-RPC EIP-1898 `eth_getProof` as the exact-block witness provider, prepares one local encrypted EIP-1559 transaction, and requires full artifacts so `txs.jsonl`, `witnesses.jsonl`, and `replay_inputs.jsonl` retain the audited prepare evidence. The paper-preferred E10 operator action builds with `--features "reth json-rpc sp1"` and supplies `--proof-backend sp1-compressed --sp1-elf <SP1_ELF>` so this Reth-anchored prepare path also generates real proof-backend evidence and records the proof identity/prover report in the normal artifact contract. Suite aggregation records E10 evidence tiers; `--paper-admission development` accepts `reth-exact-witness-prepare` for fast wiring, while `--paper-admission strict` requires `reth-sp1-prepare` with `prover_mode=real`, `proof_backend=sp1-compressed`, passing prepare artifacts, and an SP1 prover report. | Prepare-only client/witness/proof evidence bound to a real Reth anchor. Fixture/native prepare smoke runs are not ZK evidence and cannot satisfy strict paper admission. SP1 prepare evidence is real proof-backend evidence, but it deliberately records `submitted=0` and does not support live txpool submission, payload-builder handoff, inclusion, confirmation, latency, confirmed-nullifier extraction, on-chain state mutation, or production-admission ZK completion claims. | Active paper harness work |
| Reth live-submit evidence import | Implemented normalization gate | `ghostpool-harness run reth-live --backend reth --artifact-mode full --live-submit-evidence <json>` imports operator-produced `reth-live-submit` evidence into the normal artifact contract. The input carries manifest users, required positive-latency steps, lifecycle records, and a required source attestation that is preserved as `evidence/live_submission_source.json`. The import first validates the operator JSON against the checked-in draft-2020-12 `reth-live-submit-evidence.schema.json`, validates each supplied lifecycle array against the corresponding checked-in artifact schema, then validation requires `live_submission_transport=true`, exact witness records, replay inputs, selected builder-visible candidates, inclusions, filtering records, canonical Reth `new-block` events with confirmed-nullifier artifacts, the required prepare/submit/include/confirm latency step IDs with positive elapsed time and operator-observed `started_at_unix_ms` / `ended_at_unix_ms` timestamps in required-step order, and source metadata binding the sidecar run to `chain_id`, `event_source`, `tx_source`, exact-witness support, live transport, confirmed-nullifier extraction, operator code revision, command hash, operator transcript hash, evidence-records hash, Reth database fingerprint, witness RPC fingerprint, submission endpoint fingerprint, and a contiguous first-to-last captured Reth block range whose capture-end block is the confirmed-nullifier Reth event. The evidence-records hash is recomputed over the imported users, latency steps, and lifecycle record arrays during import and again during bundle validation; `ghostpool-harness measure reth-live-submit-evidence-check --input <json> --allow-hash-patch` preflights the full operator JSON contract, nested lifecycle schemas, source attestation, capture range, confirmed capture-end event, ordered step timestamps, and computed hash, then writes an ephemeral normalized bundle through the same artifact writer and requires bundle validation to pass so cross-file semantic drift fails before long E10 work. `ghostpool-harness measure reth-live-submit-evidence-hash --input <json> --out <patched-json>` exposes the same hash computation for operator-side source construction. Suite aggregation counts the live-submit evidence only when the event, witness, replay-input, tx, inclusion, filtering, latency, and live-submission-source artifacts all pass validation, the Reth event stream contains confirmed-nullifier artifacts, the source capture-start block supplies the shared E10 submit anchor, the source capture-end block is itself a confirmed-nullifier Reth event, and header/prepare/submit rows share the same `chain_id` and protocol version. The E10 and suite presets write `operator-input-schemas/reth-live-submit-evidence.schema.json`, `operator-input-schemas/schema-index.json`, the required nested record schemas under `operator-input-schemas/records/`, and `operator-input-schemas/README.md` so the operator-side JSON contract and runbook are versioned with the run plan. | This is an import and validation path, not a local live txpool implementation. Paper live-submission claims require an operator-produced source JSON from a real sidecar/Reth run; this workspace still has no such bundle. Source provenance is operator attestation plus deterministic source-to-record hash binding, raw step timestamps, and a raw transcript digest, not a signed independently verified sidecar-provenance proof. | Active paper harness work |
| Reth confirmed-nullifier extraction | Scaffolded but not standalone evidence | `ChainEvent` carries typed artifacts, and the harness can record canonical Reth `new-block` observations. Audited Reth confirmed-nullifier extraction is currently available only through the operator-produced live-submit import contract. | Do not claim real-chain shared namespace or live extraction unless a validation-passing E10 live-submit bundle supplies the confirmed-nullifier artifacts. | Milestone 5 |
| Shared nullifier namespace across encrypted and plaintext paths | Implemented and audited harness milestone | Encrypted and plaintext confirmed-nullifier artifacts converge into the same mempool retained set; plaintext adapter verifies signed transaction binding plus DLEQ; the E8 retention preset now includes a mixed namespace row whose artifact stream contains an encrypted candidate and a plaintext-DLEQ confirmed artifact for the same nullifier. Suite admission requires the mixed row before E8 is paper-usable. | Closed-domain or sidecar-artifact-stream claim. Not live Ethereum extraction unless E10 operator/Reth evidence supplies the real confirmed-nullifier artifacts. | Active paper harness work |
| Plaintext DLEQ cryptography | Implemented and tested | `ghostpool-crypto` builds and verifies DLEQ certificates with transcript binding. | Crypto primitive claim. | Closed in Milestone 3 |
| Plaintext DLEQ admission | Implemented and tested | `ghostpool-chain::ethereum::plaintext` verifies signed EIP-1559 transaction plus certificate and emits `ConfirmedNullifierArtifact::PlaintextDleq` behind the `ethereum-plaintext` feature. | Sidecar artifact claim only until live integration exists. | Closed in Milestone 3 |
| Native statement relation | Implemented and tested | `ghostpool-statement` checks the reference relation over private witnesses, derives `payload_commitment` from the signed transaction, and enforces the production secp256k1-ECIES/ChaCha20-Poly1305 encrypted-envelope binding with unsupported suites fail-closed. | Reference relation claim only. Not a ZK proof claim. | Milestone 2 |
| Native statement negative coverage | Implemented and tested | Focused tests map the high-value `StatementError` branches, with explicit unreachable-by-construction notes. | Reference-relation regression claim only. | Closed in Milestone 2 |
| Manifest-bound verifier boundary | Implemented and tested | `ghostpool-proof-types`, `ghostpool-verifier`, and verifier backends bind protocol hash, manifest hash, mode, public inputs, and the encryption binding suite. | Architecture and safety claim. | Milestone 2 |
| SP1 verifier adapter | Implemented and tested | `ghostpool-verifier-backends` verifies bounded SP1 proof envelopes, checks the GhostPool public-values journal before SDK verification, binds the SP1 program vkey hash, circuit verifier-key hash, and circuit/proof artifact version `v6.1.0`, and accepts a valid compressed SP1 production-fixture proof through the real SP1 verifier. Groth16/PLONK verifier wiring remains available, but no PLONK artifact is required for Milestone 4. | Real SP1 verifier-boundary and compressed proof verification claim only. Do not use compressed mode as ZK or production-admission evidence. | Closed in Milestone 4 |
| SP1 compressed proof generation | Implemented and tested | `ghostpool-prover-backends` has a local SP1 CPU prover host; the SP1 guest ELF builds with `cargo prove build --locked -p ghostpool-sp1-leaf-guest --elf-name ghostpool-sp1-leaf --output-directory target/sp1 --rustflags=-Cjump-tables=no`; the ignored compressed production e2e passed with `cargo test -p ghostpool-prover-backends --features sp1 --test sp1_production sp1_compressed_proof_verifies_against_production_fixture -- --ignored --nocapture` and verified a real compressed SP1 proof in 173.94s on the current host. | Real SP1 zkVM integration evidence only. Do not claim zero-knowledge privacy, production admission, or benchmark-backed performance from this compressed proof. | Closed in Milestone 4 |
| Admission-eligible ZK proof generation | Research-only | PLONK/GNARK wrapping is intentionally not a Milestone 4 blocker. The expected production path is a later custom-circuit/Plonky3-style backend or another admission-grade ZK proof system. | Do not claim production-admission ZK proof completion yet. | Future custom-circuit milestone |
| RISC Zero verifier adapter | Scaffolded but not evidence | Verifier wiring and negative/fail-closed tests exist. No checked-in valid receipt artifact. | Do not claim real RISC Zero proving evidence yet. | Future backend milestone |
| RISC Zero proof generation | Scaffolded but not evidence | No concrete RISC Zero proving host exists. | Do not cite RISC Zero proof-generation time. | Future backend milestone |
| Client-side exact-block witness workflow | Implemented and tested | `ghostpool-client` has the long-lived client/config/request/report/provider boundary, exact-block witness-provider validation, JSON-RPC EIP-1898 request construction, signer boundary, production encryption adapter, and native-checking preparation tests. | User-side preparation architecture claim. The compressed SP1 fixture is real SP1 integration evidence, not final production-admission ZK evidence. | Closed in Milestone 4 |
| Remote prover privacy | Implemented and tested | Milestone 4 production config is local-prover only; client preparation rejects remote witness disclosure for this path and reports local witness handling. | Local-prover privacy claim only. Remote proving remains unsafe/out of scope. | Milestone 4 |
| Poseidon2 commitment suite | Research-only | Suite abstraction exists; only Keccak v1 resolves. | Do not claim Poseidon2 support. | Milestone 6 |
| zk-native ablation | Research-only | No separate statement, suite, or artifact exists. | Future ablation only. | Milestone 6 |
| Local synthetic stream harness | Implemented and tested | `ghostpool-harness run local-stream` writes the paper artifact bundle under `target/eval/<run-id>/`: `manifest.json`, `summary.json`, structured `claims.json`, `validation.json`, `metrics/`, `plots/`, `schemas/`, `evidence/`, and reproducibility files. Local stream runs use the real client preparation path, exact-anchor account witnesses, fixture-native proof boundary, mempool admission, encrypted candidate selection, nonce-only synthetic projection, selected-candidate rechecks, and canonical confirmed-nullifier filtering. | Paper harness claims may cite only backend labels and claim boundaries present in the artifact bundle. Fixture-native proof is not ZK or production-admission evidence. Local synthetic chain data is not real-chain performance evidence. | Paper control-plane slice |
| Paper harness control plane | Implemented and audited harness milestone | `ghostpool-harness` exposes `run`, `calibrate`, `measure`, `aggregate`, and `preset` commands, normalized public labels, structured claims, validation gates, summary/full artifact modes, fixture calibration artifacts with bounded verifier concurrency sampling, feature-gated `sp1-compressed` calibration via `--sp1-elf`, SP1-aware E2/E3 preset command generation, aggregate CSV output, a `paper-package.json` index, `figures.csv` run/validation traces for all discovered plot sources, plot-ready `figures/<figure-input>.csv` aggregate bundles filtered to validation-passing paper-usable plot sources, deterministic SVG rendering from admitted figure bundles via `scripts/render_paper_figures.py`, heterogeneous `aggregate --suite` output with an E1-E10 `suite_summary`, explicit `--paper-admission development|strict` suite modes, a fail-closed `aggregate --suite --require-complete-suite` package gate that writes diagnostics before returning nonzero on incomplete E1-E10 coverage under the selected admission mode, generic plot CSV inputs, generic seed/repetition/warmup orchestration, named E1-E10 preset matrices including E4/E5 1k/10k/100k below/near/above capacity-relative arrival-rate sweeps, E5 modeled-queue calibrated-model variants across the full matrix, and E5 proof-corpus-replay variants for the 1k anchor matrix, nested matrix output directories, event/workload generation, valid-fresh `mempool-scale` event schedules, trace-local `ReplayInput` schedules, `evidence/workload_events.jsonl` schedule provenance with consumed/unconsumed transition labels, local consumption of generated `ReplayInput`/`TxArrival`/`ProofReady`/`VerifyReady`/`BlockSlot`/`ChainEventReady` transitions, a finite recorded `new-block`/`reorg` event replay source for lossless current `events.jsonl` records with full confirmed-nullifier artifacts, recorded account-state transition lookup from artifact bundles, replay-input expected-envelope fingerprints and restricted source envelopes for exact local ciphertext/`tx_commit` reproduction plus opt-in envelope replay, recorded-replay workload traces that consume replay-input/arrival/proof/verify stages and apply source chain events through a recorded cursor, an executable local-stream e2e latency slice, an executable adversarial invalid-opening/duplicate-nullifier/malformed-ciphertext/invalid-proof/honest-underpriced/forged-underpriced/stale-anchor slice with sanitized rejection-reason plot input and 1/10/100-round burst-pressure preset rows, an executable confirmed-nullifier batch/retention-horizon/reorg-depth/readmission slice, a feature-gated executable Reth canonical-header observation slice requiring `--features reth` and `--reth-db`, a feature-gated Reth exact-witness prepare-only slice requiring `--features "reth json-rpc"` plus `--witness-rpc`, logical-delay verifier wrapping, deterministic modeled-queue verifier service-time reporting, measured harness verifier-worker queue wrapping for non-modeled mempool-scale runs with per-block snapshots, modeled-queue per-block snapshots and per-verification queue-wait/service records, measured saturation ratios, prover/verifier calibration proof-corpus emission, proof-corpus replay with source-manifest/public-input/proof-size binding, and corpus hash metadata, checked-in artifact contract schemas with type-rich JSON/JSONL coverage for core bundles, calibration, stream-accounting, builder-visible, restricted lifecycle evidence, manifest `run.users`, `run.stream_config`, `run.backend_capabilities`, manifest-bound proof identity fields, typed summary scenario steps, closed lifecycle status enums/constants, required embedded verifier queue snapshot counters, and selected nested proof-corpus/filtering/event/witness/prover-report/recorded-envelope structs, artifact contract validation for emitted JSON/JSONL/CSV files with external draft-2020-12 validation plus internal CSV row-type/privacy/consistency checks including metrics/claims-file-to-validated-object, manifest-summary-steps-lifecycle-file-to-validated-object, manifest-user uniqueness and user-scoped tx/witness/replay/workload references, event-summary-to-payload, filtering-to-chain-event, inclusion-confirmation-to-chain-event, verifier-queue raw-measurement-to-snapshot, count-metric-to-evidence, rebuildable-derived-metric-to-evidence, deterministic-plot-csv-to-evidence, recorded-replay source-event/replay-input anchor coverage and interleaved workload-stage coverage, projection-link-to-inclusion, nonce-only account-state transition, stage-event-to-lifecycle checks, block-level measured-queue/configured-estimate/resource/latency histogram plot inputs, summary-mode lifecycle aggregate validation, E4/E5 suite evidence-volume floors for raw prepared/submitted/candidate counts derived from each arrival-rate point, E5 modeled-queue and 1k proof-corpus-replay coverage that require validation-passing real calibration or corpus-source bundles plus the full required worker matrix, E10 evidence-tier reporting, strict E10 SP1 prepare admission, E10 suite coverage that refuses to complete on header-only or prepare-only Reth artifacts and requires validation-passing live-submission events, witnesses, replay inputs, txs, inclusions, filtering, positive-latency, and source-attestation files, E10 shared-anchor binding where the submit anchor comes from the operator source capture-start block, the source capture range must be contiguous, and the source capture-end block must be a confirmed-nullifier Reth event, and fail-closed rejection of fixture calibrated verifier sources as calibrated evidence. The current gap list is `docs/paper-evaluation-gap-checklist.md`. | Supports the completed, audited harness-structure milestone for local synthetic, read-only Reth-header, prepare-only exact-witness Reth, and operator-imported live-submit evidence paths. Proof-corpus replay over insecure-native corpora is fixture/reference evidence only; the E5 modeled-queue gate consumes real SP1 verifier calibration metadata, and the 1k proof-corpus-replay gate now requires current source-manifest/public-input/proof-size binding before it can satisfy suite-level E5 admission. Current recorded backend event replay covers lossless current `new-block` and `reorg` records with full confirmed-nullifier artifacts, restricted account-state transition lookups, replay-input client preparation for deterministic generated `user-N` signers with exact local encrypted-envelope reproduction plus schedule-driven source-event application, and opt-in recorded-envelope replay for non-generated labels without signing-scalar disclosure; arbitrary-signer client-preparation replay and full artifact-bundle replay over live/Reth txpool or payload behavior still require richer replay support. Current adversarial burst-pressure rows are local synthetic controls, not live mixed-rate adversarial traffic. Current Reth evidence observes canonical headers and can prepare one exact-witness local encrypted transaction, but txpool admission, payload-builder integration, live e2e latency, and audited confirmed-nullifier extraction remain unsupported unless future backend capabilities and lifecycle records say otherwise. Current queue outputs are harness-level measured verifier-wrapper or modeled-queue evidence plus configured estimates, saturation ratios, and per-verification records, not a production async verifier-worker subsystem. Workload schedule provenance records local generated replay, stage, and chain-observation events as consumed, and `recorded-replay` now consumes restricted client-path or recorded-envelope rows plus source chain events through an interleaved replay workload, but operator-produced live-submission source bundles are still missing. Suite mode audits heterogeneous E1-E10 coverage and can fail closed with `--require-complete-suite`; final paper-claim admission should use `--paper-admission strict --require-complete-suite`, while development admission intentionally allows fixture/native E10 proof evidence for harness wiring. The final-suite-ready root at `target/eval/final-suite-ready-e10-9891326-20260521` already includes the refreshed E5 package and admits E1-E9 under strict pre-E10 aggregation; a complete paper-usable E1-E10 suite still requires a validation-passing operator-supplied Reth live-submission bundle, final strict E1-E10 aggregation, rendered paper figures, and a passing full-goal audit. Does not yet support large real proof-corpus replay evidence beyond the 1k anchor, full recorded/live submission replay, production verifier-queue evidence, live/Reth e2e latency, complete nested external-struct and broader cross-file artifact validation. | Active paper harness work |
| Local synthetic 1k/10k/25k/100k mempool-scale execution | Benchmark-backed local-synthetic evidence | `cargo run -p ghostpool-harness -- run mempool-scale --pool-size 1000 --blocks 1 --artifact-mode summary --run-id mempool-scale-1000-precheck --out target/eval/mempool-scale-1000-precheck` completed and wrote a passing bundle: `validation.status=pass`, `paper_usable=true`, `prepared=1000`, `submitted=1000`, `candidate_records=1000`, 2003 `steps.jsonl` rows, and 3002 workload-event rows. The 10k proof-index command with `--pool-size 10000`, `--run-id mempool-scale-10000-proofindex-precheck`, and `--out target/eval/mempool-scale-10000-proofindex-precheck` completed in 0:38.03 with max RSS 804884 KB and passed with `prepared=10000`, `submitted=10000`, and `candidate_records=10000`. The 25k command with `--run-id mempool-scale-25000-proofindex-precheck` completed in 1:23.70 with max RSS 423576 KB and passed with `prepared=25000`, `submitted=25000`, and `candidate_records=25000`. The 100k command with `--pool-size 100000`, `--run-id mempool-scale-100000-proofindex-precheck`, and `--out target/eval/mempool-scale-100000-proofindex-precheck` completed in 5:25.16 with max RSS 1625340 KB and passed with `prepared=100000`, `submitted=100000`, `candidate_records=100000`, `selected_candidates=0`, `inclusions=0`, `confirmed_artifacts=0`, `filtering_records=1`, and `errors=0`. Generated `user-N` keys now support indices beyond the previous one-byte limit, local synthetic account snapshots use a shared proof-node index instead of per-account trie rebuilds, summary-mode bundles keep lifecycle aggregates without restricted rows, large step files are flushed before final validation, and mempool-scale wrapper artifacts relabel inherited local-stream reports/workload provenance to `mempool-scale`. | Cite only as local synthetic fixture-verifier scale evidence and artifact-contract validation evidence. Do not cite as production async verifier-worker evidence, calibrated real proof-cost evidence, real proof-bound 100k admission evidence, Reth txpool/payload-builder evidence, or live-chain performance. | Active paper harness work |
| E9 envelope-size measurement | Paper-sampled local measurement evidence | `cargo run -p ghostpool-harness -- measure envelope-size --samples 100 --run-id e9-envelope-size-paper-precheck --out target/eval/e9-envelope-size-paper-precheck` completed and wrote a passing bundle with `validation.status=pass`, `paper_usable=true`, `summary.reports[0].scenario=envelope-size-analysis`, `summary.reports[0].workload=samples:100`, and counts `prepared=100`, `submitted=100`, `selected_candidates=100`, `inclusions=100`, `confirmed_artifacts=100`, `errors=0`. `cargo run -p ghostpool-harness -- aggregate target/eval/e9-envelope-size-paper-precheck --suite --out target/eval/e9-envelope-size-paper-precheck-aggregate` marks E9 `present-paper-usable` with the sample-floor requirement passing. | Cite as local envelope-size/artifact-size measurement evidence only. It is not real-chain txpool, payload-builder, calibrated proof-cost, or production-admission ZK evidence. | Active paper harness work |
| E2 SP1 prover calibration | Paper-sampled real SP1 compressed calibration evidence | `cargo run -p ghostpool-harness --features sp1 -- calibrate prover --proof-backend sp1-compressed --sp1-elf target/sp1/ghostpool-sp1-leaf --samples 100 --resume --run-id e2-sp1-paper-s100-codex-20260519 --out target/eval/e2-sp1-paper-s100-codex-20260519` completed with `validation.status=pass`, `paper_usable=true`, `run.prover_mode=real`, `proof_backend=sp1-compressed`, 100 `calibration/samples.jsonl` rows, 100 `calibration/samples.partial.jsonl` rows, 100 `calibration/proof-corpus.jsonl` rows, and 100 `calibration/proof-corpus.partial.jsonl` rows. The aggregate reports 100 latency/size samples, proof size 1,272,804 bytes, min prover latency 143,318,216,409 ns, and max prover latency 145,942,289,072 ns. | Cite as real SP1 compressed prover calibration and E2 paper-sample evidence. It is still not production-admission ZK completion, admission-grade proof-system evidence, live/Reth txpool evidence, or E5 calibrated matrix evidence by itself. | Active paper harness work |
| E3 SP1 verifier calibration sweep | Paper-sampled real SP1 compressed verifier evidence | The E3 verifier sweep reused the E2 paper corpus with `--proof-corpus-source target/eval/e2-sp1-paper-s100-codex-20260519/calibration/proof-corpus.jsonl` and completed four 100-sample rows: `target/eval/e3-sp1-paper-s100-c1-codex-20260519`, `target/eval/e3-sp1-paper-s100-c2-codex-20260519`, `target/eval/e3-sp1-paper-s100-c4-codex-20260519`, and `target/eval/e3-sp1-paper-s100-c8-codex-20260519`. All four validate with `validation.status=pass`, `paper_usable=true`, `kind=verifier`, `mode=real`, `backend=sp1-compressed`, 100 final sample rows, 100 proof-corpus rows, and matching partial streams. The harness now also supports `preset e3 --scale paper --samples 1000 --calibration-source <proof-corpus.jsonl>`, which emits `--proof-corpus-replay` rows and records 1000 actual verifier invocations with explicit `unique_proof_count` metadata. Observed latency ranges were c1 42,315,481-57,777,198 ns, c2 42,739,595-64,548,267 ns, c4 43,149,280-64,664,634 ns, and c8 44,322,350-70,547,636 ns. | Cite as real SP1 compressed verifier calibration and E3 concurrency-sweep evidence. Replayed 1k campaigns must be described as actual verifier invocations over the reported unique proof corpus, not as 1000 unique proof generations. It is still not production-admission ZK completion, production verifier-worker evidence, live/Reth txpool evidence, or E5 calibrated matrix evidence by itself. | Active paper harness work |
| E4 fixture mempool-scale matrix | Paper-scale local fixture-verifier matrix evidence | `cargo run -p ghostpool-harness -- preset e4 --scale paper --seeds 0 --run-id e4-fixture-paper-precheck --out target/eval/e4-fixture-paper-precheck` generated the 9 required pool/arrival rows for 1k/10k/100k pools crossed with below/near/above capacity-relative arrival rates. `bash target/eval/e4-fixture-paper-precheck/reproduce.sh` completed all 9 summary-mode `mempool-scale` runs. `cargo run -p ghostpool-harness -- aggregate target/eval/e4-fixture-paper-precheck --suite --out target/eval/e4-fixture-paper-precheck/aggregate` reports `validation_summary.run_count=9`, `passing_run_count=9`, `paper_usable_run_count=9`, `all_validation_passed=true`, `all_paper_usable=true`, and suite E4 status `present-paper-usable` with all 9 required pool/arrival values observed. | Cite as local synthetic fixture-verifier scale and artifact-contract evidence only. It is not calibrated proof-cost evidence, real proof-bound admission, production verifier-queue evidence, Reth txpool/payload-builder behavior, or live-chain performance. | Active paper harness work |
| E5 calibrated source audit and matrix | Implemented and refreshed strict E5 package available | `aggregate --suite` counts E5 `modeled-queue` rows only when their referenced verifier calibration JSON exists, is `kind=verifier`, is `mode=real`, meets the 100-sample paper floor, belongs to a clean validation-passing `verifier-calibration` bundle with a passing `calibration/verifier-calibration.json` file entry, and the row has raw prepared/submitted/candidate counts meeting the derived arrival-rate transaction count. `proof-corpus-replay` rows count only for the 1k anchor matrix when their referenced corpus JSONL belongs to a clean validation-passing verifier-calibration bundle with a passing `calibration/proof-corpus.jsonl` file entry, has at least 100 schema-valid rows, hashes exactly to the manifest proof-corpus hash, binds every entry to the manifest `proof_corpus_manifest_hash` plus public-input hash and proof-size fields, and the row has the same raw evidence-volume floor. Focused aggregate tests reject missing, fixture, undersampled, hash-mismatched, manifest-hash-mismatched, unbundled, validation-failed, and zero-volume sources. The refreshed strict E5 package at `target/eval/e5-combined-refresh-85fb5a7-20260521/aggregate-strict` contains the 36-row modeled-queue 1k/10k/100k x below/near/above x 1/2/4/8 worker matrix plus the refreshed 12-row 1k proof-corpus-replay anchor matrix, reports E5 `present-paper-usable`, and validates 48/48 paper-usable runs with zero dirty-worktree runs. | Cite the modeled-queue rows as calibrated local synthetic verifier-pressure evidence; cite the 1k real-corpus verifier-cost anchor from the refreshed strict E5 package. It is not production async verifier-worker evidence, live/Reth evidence, or proof that every 10k/100k generated envelope carried a matching real proof. | Active paper harness work |
| E7 adversarial workload controls | Paper-sampled local negative-control evidence | `cargo run -p ghostpool-harness -- run adversarial --profile evaluation --artifact-mode summary --users generated:{3,30,300} --rounds {1,10,100} --block-time-ms 1000 --seed 0` completed for the three paper pressure points under `target/eval/e7-adversarial-paper-precheck/runs/`, and every run validates with `validation.status=pass` and `paper_usable=true`. `cargo run -p ghostpool-harness -- aggregate target/eval/e7-adversarial-paper-precheck --suite --out target/eval/e7-adversarial-paper-precheck/aggregate` marks E7 `present-paper-usable`; suite coverage observes all 7 rejection classes (`invalid-opening`, `duplicate-nullifier-or-replacement`, `malformed-ciphertext`, `invalid-proof`, `honest-underpriced`, `forged-underpriced`, `stale-anchor`) and all required pressure rounds 1/10/100. The adversarial filtering rows now reference recorded synthetic chain-event hashes instead of zero hashes, so artifact consistency validates. | Cite as local synthetic adversarial negative-control and pressure evidence only. It is not live mixed-rate adversarial traffic, real-chain txpool behavior, Reth payload-builder behavior, or production network evidence. | Active paper harness work |
| E8 retention/reorg matrix | Paper-sampled local reorg/readmission evidence | `cargo run -p ghostpool-harness -- preset e8 --scale paper --run-id e8-retention-paper-precheck --out target/eval/e8-retention-paper-precheck` generated 54 rows over confirmed-nullifier batch sizes 1/100/1000, horizons 64/256, depths 1/2/8, and seeds 0/1/2. `bash target/eval/e8-retention-paper-precheck/reproduce.sh` completed all 54 summary-mode retention runs. `cargo run -p ghostpool-harness -- aggregate target/eval/e8-retention-paper-precheck --suite --out target/eval/e8-retention-paper-precheck/aggregate` reports `validation_summary.run_count=54`, `passing_run_count=54`, `paper_usable_run_count=54`, `all_validation_passed=true`, `all_paper_usable=true`, and suite E8 status `present-paper-usable` with all 18 required batch/horizon/depth values observed. | Cite as local synthetic confirmed-nullifier retention, reorg rollback, and readmission matrix evidence only. It is not live/Reth extraction, real-chain reorg, payload-builder, or broader latency/distribution evidence. | Active paper harness work |
| Recorded replay inputs | Limited client-path and envelope replay implemented | Full local/adversarial/retention bundles include restricted `evidence/replay_inputs.jsonl` rows with signed transaction bytes, signed transaction hash, exact anchor, `AccountProofWitness`, `WitnessProviderReport`, expected encrypted-envelope commitments, ciphertext hash/length, deterministic local encryption seed/domain, and the source prepared `recorded_envelope`; validation checks encoded signed transaction length/hash, recorded-envelope fingerprint consistency, and exact linkage to prepared lifecycle records. Current `evidence/events.jsonl` rows carry lossless confirmed-nullifier artifacts and reorg added/removed block payloads, and `RecordedBackend::from_event_records` can replay those finite chain events. `RecordedBackend::from_lifecycle_records` promotes replay-input rows into an exact account-proof provider, loads recorded account-state transitions, and replays lossless source chain events. `ghostpool-harness run recorded-replay --source-bundle <bundle>` reconstructs deterministic generated `user-N` signers, derives or reuses a replay workload trace, consumes replay-input/arrival/proof/verify stages, applies recorded source chain events just in time for anchor context and chain-event-ready observations, reconciles replay rows against source user manifest label/address/tx-source entries, reruns client preparation with the recorded local encryption seed/domain when the signer can be reconstructed, asserts nullifier, payload commitment, ciphertext commitment/hash, and `tx_commit`, and resubmits only source transactions that were originally submitted with `ok` status. With `--allow-recorded-envelope-replay`, non-`user-N` labels can replay the source envelope through pool admission without exporting signing scalars. | Generated-signer rows exercise client-path fixture replay; opt-in recorded-envelope rows exercise admission/submission replay only. Do not claim arbitrary-signer client-preparation replay, live/Reth txpool or payload behavior, live submissions, or real-chain performance evidence. | Active paper harness work |
| Ethereum compatibility tax measurement | Research-only | Hash/crypto boundaries allow measurement design; no benchmarks exist. | Future ablation/evaluation claim only. | Milestone 6 |
| Private future transactions | Out of scope | Explicit non-goal in the protocol spec. | Do not claim. | None |
| Fee/gas privacy | Out of scope | Public metadata is deliberately visible. | Do not claim. | None |
| Network-origin privacy | Out of scope | Explicit non-goal. | Do not claim. | None |
| Builder privacy or MEV prevention | Out of scope | Explicit non-goal. | Do not claim. | None |
| Account abstraction or EIP-7702 support | Out of scope | Explicit non-goal. | Do not claim. | None |

Artifact validation now treats tx lifecycle rows as a closed vocabulary: tx
stages are limited to `prepared` and `submitted`, status labels are limited by
stage, tx rows require commitment/ciphertext/provenance fields, and manifest
user `tx_source` drift is a consistency failure.
Opened-payload diagnostics also require payload hash/length, exact anchor, and
admission/opening block metadata, and validation rejects diagnostics that are
not linked to an `opened-valid` opening lifecycle record.
Error artifacts use closed phase/status vocabularies; `expected-failure` rows
can support negative-control claims, while `invariant-failure` rows fail the
paper-usable consistency gate.
Workload-event artifacts use closed event-kind and transition vocabularies, and
validation binds each transition to the event kind and consumed/unconsumed state
that produced it.
Witness/prover artifacts use closed built-in backend, proof-mode, and
witness-provider vocabularies. Validation binds prover reports to the manifest
proof identity and rejects remote witness disclosure or JSON-RPC disclosure
metadata that contradicts the provider kind.
Calibration metadata is paper-usable only when a calibrated mode names an
implemented model. Proof-corpus replay must carry a valid corpus hash, nonzero
size, deterministic sampling label, and manifest-bound corpus binding.
Claim labels for builder surface, client path coverage, chain evidence, and
local synthetic projection are closed vocabularies so label drift cannot promote
or weaken a claim silently.
Builder-visible lifecycle artifacts also use closed vocabularies for candidate
status, candidate deferral reason, inclusion policy, and filtering source.
Validation rejects selected/exposed candidates that carry deferral reasons,
deferred candidates without known deferral reasons, unknown inclusion policies,
unknown filtering sources, and filtering rows whose candidate or pool counts
increase across confirmation.
Manifest stream configuration labels are closed as part of the paper artifact
contract: inclusion policy, clock mode, state projection, opening policy,
base-fee policy, arrival model, and workload mix must use known labels or
recognized generated workload-mix patterns. Validation rejects unknown stream
execution-policy labels, unknown workload-mix labels or patterns, nonpositive
block, timing, worker, pool, or in-flight bounds, invalid arrival-rate labels,
and block-time second values that do not match the millisecond setting.
Summary artifacts also use closed status labels. Scenario reports must use the
known completed-report label, and step measurements must use the known
successful-step label; validation fails if a bundle rewrites those labels while
keeping the counts and metrics otherwise plausible.
Metric artifacts use a single aggregate privacy class and a closed unit
vocabulary for counts, seconds, throughput, queue depth, worker count, ratios,
nanoseconds, and bytes. Validation rejects unknown metric units, non-aggregate
metric privacy labels, empty metric labels, non-finite values, and empty
dimension keys or values.
Calibration artifacts use closed kind, mode, and backend labels. The prover
calibration artifact must be `kind=prover`, the verifier calibration artifact
must be `kind=verifier`, modes are limited to fixture or real execution, and
backends are limited to the built-in insecure-native or `sp1-compressed`
implementations. Samples and concurrency must be positive, latency and size
sample arrays must be nonempty, and limitation text must be present.
Calibration bundles also include `calibration/samples.jsonl`; validation binds
each row to the aggregate latency/size arrays and the corresponding proof-corpus
manifest hash, public-input hash, and proof-size fields. Long calibration runs
additionally leave incremental `calibration/*.partial.jsonl` checkpoint streams
before the final bundle is written. Calibration commands refuse nonempty final
or partial calibration outputs unless `--resume` is supplied; resumed runs
validate the partial proof-corpus and sample streams before continuing and still
write a fresh final validated bundle.
Manifest and claims artifacts also close the claim-critical backend labels.
`manifest.run.chain_backend`, `manifest.run.chain_backend_kind`, and
`claims.backend` must use the built-in chain backend vocabulary, and the
manifest backend label must agree with its serialized backend kind.
`manifest.run.proof_backend` and `claims.proof_backend` are limited to the
implemented proof backend labels. `manifest.run.opening_source` and
`manifest.run.confirmation_source` are limited to the harness-emitted opening
and confirmation source labels; user/operator event and transaction source
labels remain separately recorded. `claims.zk_evidence_label` is also a closed
vocabulary, and the full `claims.json` object must match the structured claims
derived from the manifest and lifecycle evidence. Unsupported-claim and
limitation entries must be nonempty. `sp1-compressed` proof evidence must
machine-emit unsupported zero-knowledge privacy and production-admission claims
plus a limitation that confines the evidence to verifier-boundary and zkVM
integration claims.
Verifier queue evidence carries a closed `evidence_kind` label. Real monitored
queue rows use `measured-wall-clock`; deterministic modeled-queue rows use
`modeled-queue`. Figure input bundles also repeat prover/verifier mode,
calibration model, proof-corpus hash/source-manifest hash/binding, and chain/ZK evidence labels so a
plot-ready CSV cannot silently mix fixture, calibrated, modeled, replay, and
real evidence classes.
The validation report is also closed over the artifact registry and gate
vocabulary. `validation.json` must contain one file-validation row per checked
artifact contract, use known path/schema/privacy-class/status labels, and carry
exactly the expected validation gates: config, schema, boundary, anchor, count,
consistency, calibration, claim, provenance, and reproducibility. The
provenance gate fails closed unless the artifact records a concrete git revision
and `dirty_worktree=false`, so a locally valid development run cannot be
paper-usable until it is regenerated from a clean checkout.

## Required Artifact Metadata

Every proof, benchmark, or paper-evaluation artifact must record:

- code revision;
- dirty-worktree status;
- command line;
- feature flags;
- crate/package and target;
- backend manifest hash;
- proof mode;
- proof backend kind;
- commitment suite ID;
- nullifier H2C suite ID;
- encryption binding suite ID;
- admission domain ID;
- chain ID;
- protocol version;
- fork ruleset ID;
- hardware model;
- OS and kernel version;
- Rust toolchain;
- relevant SDK versions;
- workload configuration;
- random seed where applicable;
- real vs emulated integration label;
- local vs remote prover profile;
- witness-disclosure statement.

Proof-corpus replay metadata must also be canonical. `proof_corpus_sampling`
uses `deterministic-seeded-round-robin:<u64 seed>` without alternate numeric
spellings; suite aggregation only counts a replay row when that seed matches the
run stream seed, the corpus JSONL has zero-based contiguous `sample_index`
values, every entry is bound to the recorded proof-corpus source manifest hash
and public-input hash, and the recorded proof size matches the serialized proof
payload.

Benchmark artifacts must additionally record:

- warmup policy;
- sample count;
- concurrency level;
- input sizes;
- pool size;
- reorg horizon;
- freshness window;
- proof sizes;
- failure/rejection class distribution.

Proof artifacts must additionally record:

- proof envelope serialization ID;
- manifest file path or embedded manifest hash;
- public input hash;
- journal schema hash where applicable;
- guest image ID or verifying key hash;
- prover report;
- verifier report.

## Do Not Cite As Paper Evidence

The following are useful implementation or regression tools, but they are not
paper evidence for the corresponding production claims:

- fixture proofs;
- `InsecureFixtureVerifier`;
- native reference checking as zero-knowledge evidence;
- invalid-proof rejection tests as positive zkVM evidence;
- SP1/RISC Zero fail-closed skeleton behavior as real proving;
- Reth anchor/header lookup as txpool, builder, or nullifier-extractor
  integration;
- `reth-live-prepare` as live txpool submission, payload-builder, inclusion,
  confirmation, latency, or confirmed-nullifier extraction evidence;
- mock chain events as real confirmed-nullifier ingestion;
- emulated handoff as live Reth integration;
- zk-native ablation numbers as Ethereum-compatible performance;
- remote proving paths that receive private witnesses or signing scalars as
  privacy-preserving user flows.

## Claim Admission Rule

A paper-facing claim may be promoted only when it has one of:

- a focused test path;
- a reproducible benchmark artifact;
- a manifest-bound proof artifact;
- a documented emulation label;
- or an explicit limitation entry.

Claims without one of these remain scaffolded, research-only, or out of scope.
