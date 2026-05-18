# GhostPool Forward Implementation Plan

Date: 2026-05-12

Status: canonical forward plan for post-5R implementation work. This document
supersedes `docs/implementation-master-plan.md` for future execution planning.
The older master plan and `docs/design/phase-*` files remain useful historical
records and closure evidence, but future work should be planned from this file.

This plan deliberately avoids using the old phase map as the organizing
structure. It starts from the current codebase, current protocol scope, and the
paper/evidence gaps that remain after the crypto, primitives, and commitments
boundary refactor.

## 1. Planning Inputs

This document was prepared from:

- the current workspace source under `crates/`;
- [`protocol-spec.md`](./protocol-spec.md);
- [`rust-architecture.md`](./rust-architecture.md);
- [`paper-storyline.md`](./paper-storyline.md);
- [`ethresearch-ghostpool.md`](./ethresearch-ghostpool.md);
- the public EthResearch post:
  <https://ethresear.ch/t/ghostpool-hiding-identity-critical-metadata-in-encrypted-mempool-admission/24327>;
- the closed design records under [`design/`](./design/);
- read-only implementation, cryptography, architecture, and paper-evidence
  review passes.

The guiding target is still narrow:

```text
private head-of-line admission for encrypted Ethereum transactions
-> manifest-bound leaf proof verification
-> shared nullifier namespace
-> encrypted inclusion-candidate selection by the local builder surface
-> nonce-only local synthetic projection and confirmed-nullifier filtering
-> reproducible evidence for the paper
```

## 2. Current Baseline

The current implementation has the right high-level shape:

- `ghostpool-primitives` owns protocol data, suite identifiers, digest newtypes,
  and canonical encoding.
- `ghostpool-commitments` owns GhostPool-controlled public commitment suites.
  The active implementation is `Keccak256WireV1`.
- `ghostpool-crypto` owns secp256k1 H2C, Gamma derivation, DLEQ, SEC1 point
  handling, signing scalar handling, and Ethereum address derivation.
- `ghostpool-chain` owns chain anchor and event traits, with mock support,
  Reth anchor DB support, and the optional `ethereum-plaintext` adapter from a
  signed EIP-1559 transaction and public certificate to a confirmed-nullifier
  artifact.
- `ghostpool-statement` owns the deterministic native reference relation,
  including fail-closed encrypted-envelope binding.
- `ghostpool-proof-types` owns proof manifests, proof metadata, journal schemas,
  and manifest hashing.
- `ghostpool-verifier` owns the verifier port and verification reports.
- `ghostpool-verifier-backends` owns fixture, native reference, SP1, and RISC
  Zero verifier adapters.
- `ghostpool-prover` is a backend-neutral prover port, but concrete prover
  implementations live outside validator and mempool dependencies.
- `ghostpool-prover-backends` contains the Milestone 4 SP1 leaf prover host,
  guest wiring, and real compressed proof generation/verification path. PLONK
  wrapping remains an optional experiment, not a Milestone 4 blocker.
- `ghostpool-client` contains the user-side witness, proving, encryption, and
  envelope preparation pipeline for Milestone 4.
- `ghostpool-opening` owns opening state and scheme-neutral opening adapters.
- `ghostpool-mempool` owns admission, verified-pool lifecycle, confirmed
  nullifier retention, replacement, opening application, and builder-ready
  handoff checks.
- `ghostpool-validator` is the assembly crate for config, RPC, node wiring, and
  verifier backend selection.

The current baseline is not enough for paper-grade production claims:

- real-chain confirmed-nullifier extraction is not implemented on the Reth path;
- the plaintext DLEQ inclusion path is implemented through the sidecar artifact
  boundary, but no live Reth/block-body extractor exists yet;
- the real SP1 prover adapter, guest, and compressed proof artifact are
  implemented and verified locally, but admission-eligible ZK proof generation
  remains future custom-circuit work; RISC Zero remains a later backend
  integration;
- no benchmark or evaluation harness exists yet;
- Reth support is anchor-oriented and does not yet prove live txpool or
  payload-builder integration;
- Poseidon2 is not implemented as a real commitment suite;
- zk-native ablation is not implemented and should remain separate from the
  Ethereum-compatible production line.

## 3. Non-Negotiable Invariants

### 3.1 Privacy Boundary

Validator and mempool code must never fetch private account witnesses for
encrypted submissions. Address-dependent witness fetching belongs to the
client/prover side.

Allowed validator-side chain access:

```text
canonicality
freshness
state root lookup by public anchor
base fee lookup by public anchor or current head
ordered public chain events
confirmed nullifier artifacts
```

Forbidden validator-side access for encrypted admission:

```text
eth_getProof(hidden_address, ...)
private witness construction
signing scalar handling
prover SDKs or guest build tooling
```

### 3.2 Hash And Suite Boundary

Ethereum-required hashes are not suite-selected:

- transaction signing hashes;
- address derivation semantics;
- MPT/account trie keys;
- account proof verification inputs.

They remain Ethereum Keccak/secp256k1/RLP/MPT semantics in the production
Ethereum-compatible line.

GhostPool-owned commitments are suite-selected through `CommitmentSuite`:

- `payload_commitment`;
- `public_meta_commitment`;
- `ciphertext_commitment`;
- `tx_commit`;
- `nullifier_index_from_sec1_gamma`;
- `leaf_public_inputs_hash`;
- `leaf_public_input_encoding_hash`;
- `protocol_hash`.

Nullifier H2C is a separate suite boundary owned by `ghostpool-crypto`. The
production v1 line remains RFC 9380 secp256k1 XMD:SHA-256 because plaintext
DLEQ compatibility depends on the Ethereum signing key and secp256k1 public
key relation.

### 3.3 Proof Boundary

Production admission is manifest-bound. Fixture, native reference, dev, and fake
proof paths are never production proof systems and must not become paper
evidence for ZK claims.

Every admissible proof backend must bind:

- statement identity;
- public input encoding identity;
- commitment suite ID;
- nullifier H2C suite ID;
- encryption binding suite ID;
- fork ruleset ID;
- admission domain ID;
- verifier identity;
- proof mode;
- program or verifier-key identity;
- statement limits;
- proof serialization identity.

### 3.4 Research Isolation

Poseidon2 and zk-native ablations are valuable, but they must not pollute the
Ethereum-compatible production line.

Allowed:

- a real Poseidon2 `CommitmentSuite` implementation with vectors, manifest
  binding, and cross-suite rejection tests;
- a separate zk-native ablation branch or feature set with distinct statement
  and suite identifiers;
- benchmark output clearly labeled as ablation evidence.

Forbidden:

- generic Ethereum hash abstraction in production code;
- placeholder Poseidon2 code without vectors or proof integration;
- using zk-native ablation results as evidence for the Ethereum-compatible
  protocol;
- changing active v1 semantics under the same manifest identifiers.

## 4. Execution Model

The plan is organized as milestones. A milestone is the amount of work that
should be planned, implemented, reviewed, and verified as one coherent batch.
Inside each milestone, execution slices preserve the finer-grained task list.

This keeps the roadmap readable while still making implementation ownership
concrete.

```text
Milestone 1: Evidence And Protocol Contract
Milestone 2: Protocol Correctness Closure
Milestone 3: Shared Nullifier Namespace
Milestone 4: SP1 Client And Real Proving
Milestone 5: Integration And Evaluation
Milestone 6: Compatibility Tax And Research Ablations
Milestone 7: Paper Artifact Hardening
```

The next blocking work is not a protocol version bump. It is closing the current
evidence and production gaps around artifacts, nullifier visibility, real
proving, and measurement.

## 5. Milestone: Evidence And Protocol Contract

### Goal

Freeze what the repository is allowed to claim and what future implementation
work must produce as artifacts.

### Execution Slices

**Evidence Contract**

- Add [`evidence-contract.md`](./evidence-contract.md) as the canonical claim
  and artifact evidence ledger.
- Create a claim-to-evidence table with status values:
  - implemented and tested;
  - benchmark-backed;
  - emulated evidence;
  - scaffolded but not evidence;
  - research-only;
  - out of scope.
- Add a "do not cite as paper evidence" list for fixture proofs, native
  reference checking as ZK evidence, invalid-proof smoke tests, Reth anchor
  lookup alone, and zk-native ablation as Ethereum-compatible performance.
- Define required metadata for every proof and benchmark artifact: git revision,
  feature flags, backend manifest hash, proof mode, commitment suite ID,
  nullifier H2C suite ID, encryption binding suite ID, admission domain ID,
  hardware/OS metadata, and workload configuration.

**Protocol Artifact Formats**

- Add [`protocol-artifacts.md`](./protocol-artifacts.md) as the canonical v1
  artifact-format reference.
- Define the confirmed-nullifier artifact format for encrypted inclusions,
  plaintext DLEQ inclusions, block identity, ordering inside a block, reorg
  rollback metadata, and retention horizon semantics.
- Define the plaintext DLEQ certificate carrier: compressed SEC1 `Gamma`, proof
  scalars, transaction signing hash binding, admission domain binding, and suite
  identifiers.
- Define proof artifact layout for SP1 proofs, RISC Zero receipts, manifests,
  public input files, witness-disclosure reports, and backend-specific
  provenance metadata.
- Rename fixture-specific active proof fields to neutral names before treating
  proof envelopes as canonical artifacts.
- Decide native witness encoding ownership: keep it test-only if it remains a
  verifier-backend helper, or move it to a neutral witness codec only if real
  prover and guest programs need a stable shared format.
- Add format vectors and round-trip tests.

### Crate Ownership

- `ghostpool-primitives`: protocol-visible artifact and certificate data.
- `ghostpool-proof-types`: proof envelopes, manifests, journals, and artifact
  metadata.
- `ghostpool-crypto`: DLEQ proof object semantics.
- `ghostpool-chain`: chain event artifact transport.

### Evidence Gate

This milestone is complete when later implementation work can use stable
artifact formats and a paper writer can see which claims are supported,
blocked, emulated, research-only, or out of scope.

### Closure

Closed on 2026-05-13 with:

- [`evidence-contract.md`](./evidence-contract.md);
- [`protocol-artifacts.md`](./protocol-artifacts.md);
- neutral `provenance_metadata` proof-envelope field names in place of
  fixture-specific active envelope metadata.

Verification:

```bash
cargo fmt --check
cargo test -p ghostpool-proof-types -p ghostpool-verifier-backends --all-targets
git diff --check -- docs/forward-implementation-plan.md docs/evidence-contract.md docs/protocol-artifacts.md README.md crates/proof-types/src/proof_data.rs crates/verifier-backends/src/sp1.rs crates/verifier-backends/src/risc0.rs
```

## 6. Milestone: Protocol Correctness Closure

### Goal

Close known correctness, boundary, and reporting gaps before building more
surface area on top of the current architecture.

### Execution Slices

**Admission And Lifecycle Correctness**

- Add a final freshness/current-head recheck at final insertion after proof
  verification, not only at pre-proof admission and builder handoff.
- Keep current-head, base-fee, replacement, payload-commitment, and
  confirmed-nullifier rechecks before builder-ready release.
- Audit permanent vs retryable admission classifications such as `should_drop()`.

**Statement Negative Coverage**

- Expand native statement negative tests for nullifier mismatch, `tx_commit`
  mismatch, `public_meta_commitment` mismatch, invalid account proof,
  malformed/non-canonical/trailing transaction bytes, high-s signatures, zero or
  out-of-range signature scalars, invalid recovery ID, contract-account
  rejection, sender secret/address mismatch, sender code present, base-fee and
  fee-cap edges, and arithmetic overflow.
- Track statement negative coverage as a matrix from every `StatementError`
  variant to at least one focused test unless the variant is unreachable by
  construction.

**Fixture, Dev, And Error Surface Cleanup**

- Keep fixture constructors behind `test-utils` or test-only modules.
- Ensure public manifest APIs cannot accidentally promote fixture/dev modes.
- Standardize library errors on typed `thiserror` errors and crate-specific
  result aliases.
- Keep `eyre`/`color-eyre` at binary/reporting boundaries only, and do not add
  `anyhow`.
- Add stable admission rejection codes and expose structured RPC rejection
  reasons instead of string-only submit errors.
- Preserve typed sources for logs and diagnostics.

**Boundary Cleanup**

- Revisit `chain::StateProvider` ownership. Validator-facing chain APIs should
  remain public-anchor-only; private witness/state fetching should move behind
  client or witness boundaries before exact-block proving expands.
- Decide repository policy for archived Rust code: move stale active-looking
  Rust code out of search/build scope, or clearly mark it as historical and
  excluded from active review.

### Crate Ownership

- `ghostpool-mempool`: insertion freshness, lifecycle, rejection
  classification, and confirmed-nullifier handling.
- `ghostpool-statement`: negative tests and error taxonomy.
- `ghostpool-proof-types`: proof envelope field cleanup and manifest policy.
- `ghostpool-verifier-backends`: fixture/dev gating.
- `ghostpool-validator`: structured RPC rejection mapping.
- `ghostpool-chain`: state-provider boundary cleanup.
- All library crates: error convention cleanup where needed.

### Evidence Gate

This milestone is complete when the production-shaped path has no known
correctness gaps that are merely hidden by fixture tests.

### Closure

Closed on 2026-05-13 with
[`protocol-correctness-closure.md`](./protocol-correctness-closure.md).

Implemented outputs:

- final post-proof anchor freshness and anchor-field recheck before verified
  pool insertion;
- final insertion lifecycle stamping from the same head height used by that
  freshness recheck;
- stable `ghostpool_mempool::RejectionCode` values and structured RPC submit
  errors with `code`, `error`, `retriable`, and `should_drop`;
- expanded native statement negative coverage tied to `StatementError`
  variants.

Verification:

```bash
cargo fmt --check
cargo test -p ghostpool-mempool -p ghostpool-validator -p ghostpool-statement --all-targets
cargo test -p ghostpool-validator --test e2e_rpc
cargo check --workspace --all-targets
cargo clippy -p ghostpool-mempool -p ghostpool-validator -p ghostpool-statement --all-targets -- -D warnings
git diff --check
```

## 7. Milestone: Shared Nullifier Namespace

### Goal

Make the shared nullifier namespace enforceable beyond an in-memory closed
domain, or explicitly scope the paper to a closed admission-domain assumption.

### Execution Slices

**Confirmed-Nullifier Events**

- Implement a Reth-side nullifier artifact extractor or explicitly provide a
  sidecar event source with deterministic ordering.
- Ensure `ChainEvent` values carry extracted nullifiers for new canonical blocks
  and reorg-added blocks.
- Keep Reth lifecycle/event wiring disabled until extractor and ordered notifier
  semantics are implemented; anchor lookup alone is not enough to enable a real
  lifecycle provider.
- Ensure reorg rollback removes only nullifiers introduced by reverted blocks.
- Add conflict handling for duplicate nullifier artifacts across different
  block identities.

**Plaintext DLEQ Admission**

- Wire the existing DLEQ cryptography into a real plaintext compatibility path.
- Verify from ordinary transaction signature recovery: recover `pk`, derive
  `address`, derive `B_slot`, verify DLEQ, and compute `nullifier_index` through
  `CommitmentSuite`.
- Decide where plaintext artifacts enter: validator RPC, sidecar block log,
  builder handoff artifact, or a deliberately closed prototype path.
- Add replay and cross-domain rejection tests.
- Document delayed deanonymization: if the same slot later appears through the
  plaintext path, the public DLEQ certificate links the nullifier to visible
  `(address, nonce)`.

**Retention And Reorg Tests**

- Add tests for encrypted nullifier confirmation, plaintext DLEQ nullifier
  confirmation, reorg rollback, duplicate artifact conflict, and retention
  pruning.

### Crate Ownership

- `ghostpool-chain`: public event source, Reth extraction boundary, inclusion
  artifact extraction.
- `ghostpool-mempool`: block-indexed retention and reorg application.
- `ghostpool-primitives`: artifact and certificate data if they are protocol
  objects.
- `ghostpool-crypto`: DLEQ verification.
- `ghostpool-commitments`: nullifier index from `Gamma`.
- `ghostpool-validator` or a future plaintext adapter crate: plaintext
  admission wiring.

### Evidence Gate

This milestone is complete when encrypted and plaintext slot-consuming events
inside the GhostPool admission domain reach the same confirmed-nullifier view.

If this milestone is not complete, the paper must state a closed
admission-domain assumption and must not claim plaintext/encrypted coexistence
on real Ethereum.

### Closure

Closed on 2026-05-13 with
[`shared-nullifier-namespace-closure.md`](./shared-nullifier-namespace-closure.md).

Implemented outputs:

- protocol-visible confirmed-nullifier and plaintext DLEQ certificate artifact
  types;
- chain events carrying ordered `ConfirmedNullifierArtifact` values instead of
  raw nullifier lists;
- mempool domain/suite/shape validation before confirmed-nullifier mutation;
- `ghostpool-chain::ethereum::plaintext` adapter that verifies signed EIP-1559
  transaction binding plus DLEQ and emits a plaintext confirmed-nullifier
  artifact behind the `ethereum-plaintext` feature;
- encrypted and plaintext artifacts converging into the same retained
  confirmed-nullifier store.

Reth block-body extraction remains future integration work. The Milestone 3
implementation chooses the deterministic sidecar artifact stream boundary.

Verification:

```bash
cargo fmt --check
cargo test -p ghostpool-primitives -p ghostpool-chain -p ghostpool-mempool --all-targets
cargo test -p ghostpool-chain --features ethereum-plaintext --all-targets
cargo test -p ghostpool-validator --all-targets
cargo test -p ghostpool-validator --test e2e_rpc
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
git diff --check
```

## 8. Milestone: SP1 Client And Real Proving

### Goal

Build the missing end-to-end path from a signed transaction and exact-block
witness to a production-bound encrypted envelope plus a real compressed SP1
proof artifact.

This milestone closes real SP1 zkVM integration evidence. It does not close the
future production-admission ZK proof backend; compressed SP1 remains
non-admission-eligible and is not claimed zero-knowledge.

The normative execution plan for this milestone is
[`milestone-4-sp1-client-real-proving.md`](./milestone-4-sp1-client-real-proving.md).
This milestone is intentionally SP1-only. RISC Zero integration is deferred
until the SP1 path has frozen the witness schema, public-output journal, proof
artifact layout, client API, and runtime policy flow.

### Execution Slices

**Client And Witness Workflow**

- Extend `ghostpool-client` as the active user-side crate.
- Define `PrivateWitnessProvider`.
- Enforce exact-block witness queries through EIP-1898 block hash or equivalent
  exact anchors, and fail closed for latest-only witness providers.
- Build envelope construction from a signed EIP-1559 transaction, public chain
  anchor, EIP-1186 account proof witness, encryption adapter, commitment suite,
  nullifier H2C suite, and proof backend.
- Implement and bind the production
  `ghostpool/encryption-binding/secp256k1-ecies-chacha20poly1305-sha256/v1`
  suite in client, native checker, proof manifest, SP1 guest, verifier,
  mempool, and validator paths. Unsupported suites must fail closed.
- Keep raw signing scalar export out of normal APIs. If raw scalar use remains
  necessary for experiments, make it explicit, unsafe-labeled, and unavailable
  in normal client flows.
- Add local-only proving mode.
- Add remote-prover disclosure types that state exactly what witness material
  leaves the user machine.
- Ensure `ghostpool-validator` and `ghostpool-mempool` do not depend on
  `ghostpool-client`.

**SP1 Prover Backend And zkVM Artifact**

- Add a concrete SP1 prover adapter.
- Add an SP1 guest program that proves the same relation as the native checker.
- Reuse the same public-output journal schema as verifier adapters.
- Generate a valid compressed SP1 proof artifact or one deterministic command
  that regenerates it.
- Add manifest-pinned guest/program identity: SP1 vkey or program key hash, SDK
  crate version, SP1 circuit/proof artifact version, statement limits hash,
  encryption binding suite ID, and proof serialization ID.
- Add conformance tests: native checker accepts witness, zkVM guest proves the
  same public inputs, verifier accepts the compressed proof, wrong journal
  rejects, wrong manifest rejects, wrong public input hash rejects, and fake/dev
  modes reject.
- Add runtime policy tests proving compressed SP1 remains non-admission and
  non-ZK until a future admission-grade proof backend exists.
- Add production-admission tests proving fixture/local encryption binding does
  not satisfy the milestone.
- Record witness-disclosure facts in `ProverReport`.

### Crate Ownership

- `ghostpool-client`: witness fetching, envelope construction, and local UX.
- `ghostpool-prover`: generic request/report types only.
- `ghostpool-prover-backends`: SP1 proving host, guest build helpers, and later
  additional backend hosts.
- `ghostpool-verifier-backends`: verifier SDK adapters only.
- `ghostpool-proof-types`: SDK-neutral manifest and journal schemas.
- `ghostpool-chain`: shared public provider traits where appropriate, but not
  validator-side private witness fetching.

### Evidence Gate

This milestone is complete when a local client can construct an anchored
encrypted envelope with the production binding suite, and SP1 has a real
compressed prover artifact plus a positive verifier test over valid proof data.
Runtime policy must keep compressed SP1 non-admission and non-ZK, with
fixture/native verifier paths and insecure test backend admission disabled for
production policy.

Invalid proof rejection is not sufficient evidence.
Fixture/local encryption binding is not sufficient evidence.
PLONK/GNARK wrapping is not Milestone 4 completion evidence. The
production-admission ZK proof backend remains future custom-circuit work.

## 9. Milestone: Integration And Evaluation

### Goal

Decide the integration boundary measured by the paper and produce reproducible
system measurements.

Closure record: [`milestone-5-integration-evaluation.md`](./milestone-5-integration-evaluation.md).
Milestone 5 is closed for the local synthetic stream evaluation scope. Direct
Reth txpool/payload-builder integration, opened-payload builder handoff, and
live Reth confirmed-nullifier extraction remain future work.

### Execution Slices

**Reth And Builder Handoff Integration**

- Choose one future evidence label: `real Reth txpool integration`,
  `payload-builder input`, `sidecar export consumed by a builder`, or another
  explicit adapter.
- Keep that future opened-payload handoff separate from the default local
  synthetic stream, whose builder surface is encrypted inclusion candidates
  only.
- Add workload tests for valid opened payloads, invalid ciphertext opening,
  payload commitment mismatch, stale anchor after proof, base-fee failure after
  admission, replacement before opening, and confirmed nullifier before release
  only under an explicitly named opening-focused scenario.

**Evaluation Harness**

- Use [`paper-experiment-plan.md`](./paper-experiment-plan.md) as the
  paper-facing experiment definition. The bullets below are implementation
  groups; the experiment plan owns claim labels, limitations, and required
  metrics.
- Add benchmark groups for native statement checking, SP1 proof generation and
  verification, RISC Zero proof generation and verification, admission latency
  by rejection class, public pre-proof rejection cost, nullifier insert and
  reorg costs, encrypted candidate selection latency, RPC/load workload, memory
  footprint, bad-ciphertext/bad-opening workload, and hot-account replacement
  workload.
- Every benchmark artifact must record code revision, command line, feature
  flags, backend manifest hash, proof mode, commitment suite ID, nullifier H2C
  suite ID, hardware/OS metadata, workload configuration, and real vs emulated
  integration label.

### Evidence Gate

This milestone is complete when one documented command can generate a minimal
artifact bundle and every output maps to at least one claim in the evidence
contract.

Closure evidence:

```bash
bash scripts/harness_local.sh
```

The local stream artifact at `target/harness/local-stream/` completes the
client-prepare -> proof -> mempool-admission -> encrypted-candidate-selection
-> nonce-only-synthetic-projection -> confirmed-nullifier-filter path with the
`local-synthetic` integration label. The default proof path is
`insecure-native`, so it remains explicit local harness evidence rather than ZK
or production-admission proof evidence.

## 10. Milestone: Compatibility Tax And Research Ablations

### Goal

Measure Ethereum compatibility cost separately from GhostPool-owned design
choices, while keeping research variants isolated from production v1.

### Execution Slices

**Poseidon2 Commitment Suite**

- Add Poseidon2 only as a real `CommitmentSuite`, not as a placeholder enum
  variant.
- Poseidon2 may replace only GhostPool-owned outputs: `payload_commitment`,
  `public_meta_commitment`, `ciphertext_commitment`, `tx_commit`,
  `nullifier_index_from_sec1_gamma`, `leaf_public_inputs_hash`,
  `leaf_public_input_encoding_hash`, and `protocol_hash`.
- Poseidon2 must not replace Ethereum transaction hashes, address derivation,
  MPT trie keys, account proof hashing, secp256k1 H2C, or plaintext DLEQ
  Fiat-Shamir.
- Choose field, parameters, padding, byte-to-field encoding, and suite ID only
  after vectors exist.
- Add deterministic vectors, manifest binding, cross-suite rejection tests,
  native statement support through suite resolution, and zkVM guest support only
  when the guest really computes the same suite.

**Ethereum Compatibility Tax Benchmarks**

- Measure EIP-1559 decoding, secp256k1 signature recovery, Ethereum address
  derivation, Ethereum-required Keccak, MPT account proof verification, account
  trie key hashing, intrinsic gas and fee semantics, RFC 9380 secp256k1 H2C,
  Gamma scalar multiplication, and plaintext DLEQ verification.
- Compare `Ethereum-compatible GhostPool` against a clearly labeled
  `zk-native ablation`.
- Do not justify compatibility-preserving Keccak choices merely because the
  current implementation uses Keccak; isolate what Ethereum forces and what
  GhostPool controls.

**zk-Native Ablation Branch**

- Keep the ablation separate from the production Ethereum-compatible line.
- Use distinct `statement_id`, `commitment_suite_id`, `nullifier_h2c_suite_id`,
  manifest identity, and artifact labels.
- Do not claim admission compatibility with production v1.
- Do not add generic Ethereum hash or curve abstraction to production code just
  for this experiment.
- Possible replacements include Poseidon2 commitments, zk-native account
  membership, zk-native signature or authorization, zk-native nullifier PRF if
  plaintext DLEQ compatibility is not required, and field-native transaction
  encoding instead of RLP.

### Evidence Gate

This milestone is complete when the artifact clearly shows which costs are
caused by Ethereum compatibility and how fast the construction could be in a
zk-native environment. Ablation results must not be used as evidence that
Ethereum-compatible GhostPool already has those costs.

## 11. Milestone: Paper Artifact Hardening

### Goal

Make the repository usable as a reproducible paper artifact.

### Execution Slices

- Add an artifact evaluation guide.
- Add claim-to-evidence audit.
- Add limitation wording for closed admission-domain assumptions, plaintext
  bypass, public fee/gas metadata, witness provider privacy, remote prover
  disclosure, real vs emulated handoff, missing future transactions, missing
  fee privacy, and missing AA/EIP-7702 support.
- Add a command index for formatting, workspace checks, feature-gated backend
  checks, unit tests, integration tests, benchmark generation, and artifact
  bundle generation.
- Add CI checks where practical.
- Ensure README, protocol spec, architecture doc, paper docs, and benchmark
  labels tell the same story.

### Evidence Gate

This milestone is complete when a reviewer can reproduce the headline
experiments and trace each paper claim to a test, benchmark, manifest, artifact,
or explicit limitation.

## 12. Implementation Conventions

### 12.1 Crate Boundaries

| Crate | Owns | Must Not Own |
| --- | --- | --- |
| `ghostpool-primitives` | data, identifiers, canonical encoding | hashes, crypto, proof SDKs, async |
| `ghostpool-commitments` | GhostPool commitment suites | Ethereum hashes, DLEQ, H2C, SDKs |
| `ghostpool-crypto` | H2C, Gamma, DLEQ, secp256k1 utilities | public commitment hashing, pool policy |
| `ghostpool-statement` | deterministic native relation | RPC, async, SDK proving, validator state |
| `ghostpool-proof-types` | manifests, proof envelopes, journals | verifier/prover SDKs, statement code |
| `ghostpool-verifier` | verifier trait and reports | concrete SDK adapters |
| `ghostpool-verifier-backends` | verifier adapters | prover hosts, witness fetching |
| `ghostpool-prover` | prover trait and reports | concrete SDKs if avoidable, validator logic |
| `ghostpool-prover-backends` | concrete proving hosts | validator or mempool dependencies |
| `ghostpool-client` | user-side witness and envelope preparation | validator admission logic, mempool policy |
| `ghostpool-chain` | public chain providers/events and optional Ethereum plaintext evidence adapters | private witness fetching in validator path, mempool policy |
| `ghostpool-opening` | opening state and adapter interface | mempool policy, chain state |
| `ghostpool-mempool` | admission, lifecycle, policy | prover, witness fetching, statement witnesses |
| `ghostpool-validator` | assembly, config, RPC | protocol logic, prover SDKs |
| `ghostpool-client` | witness and envelope construction | validator admission logic |
| `ghostpool-prover-backends` | concrete proving hosts | validator or mempool dependencies |

### 12.2 Feature Policy

- `default`: production-shaped library behavior only.
- `test-utils`: deterministic fixture helpers and mock providers.
- `mock`: validator-local mock wiring only.
- `native-reference`: native checker as a reference verifier, never production
  ZK evidence.
- `sp1`: SP1 verifier support only in verifier crates.
- `risc0`: RISC Zero verifier support only in verifier crates.
- `prover-sp1`: future SP1 prover host support outside validator builds.
- `prover-risc0`: future RISC Zero prover host support outside validator
  builds.
- `poseidon2`: optional real commitment suite implementation, not a placeholder.
- `zk-native-ablation`: research-only and never a default production feature.

### 12.3 Error Handling

- Library crates use typed `thiserror` errors.
- Library crates should expose a crate-specific error type and result alias.
- Errors should preserve structured sources for IO, parsing, manifest, proof,
  and crypto failures.
- Binaries may use `eyre` and `color-eyre` for reporting.
- Do not add `anyhow`.

### 12.4 Review Workflow

Every milestone follows this cycle, with execution slices used to keep each
implementation batch reviewable:

```text
plan
-> implement smallest coherent slice
-> local verification
-> focused agent review
-> patch review and cleanup
-> evidence update
```

Use focused review agents for:

- cryptography and protocol review;
- crate boundary and API review;
- implementation correctness review;
- paper/evidence review;
- benchmark methodology review.

For high-risk milestones or slices, use GPT-5.5 high or xhigh review agents
before merging into the canonical implementation line. The final
paper-artifact hardening pass should use multiple independent review lenses.

## 13. Historical Mapping

The old master plan's future phase labels map to this plan as follows:

| Old label | New milestone or slice |
| --- | --- |
| Phase 6 client/prover | Milestone 4: SP1 Client And Real Proving |
| Phase 7 evaluation | Milestone 5 plus Milestone 6 |
| Phase 8 artifact hardening | Milestone 7: Paper Artifact Hardening |

Old labels should remain in historical documents only. New implementation work
should be discussed by milestone, execution slice, and evidence gate.

## 14. Immediate Next Steps

1. Land this document as the canonical forward plan.
2. Execute Milestone 1 by adding the Evidence Contract and freezing protocol
   artifact formats for confirmed nullifiers, plaintext DLEQ certificates, and
   proof artifacts.
3. Execute Milestone 2 with final insertion freshness, proof-data cleanup, error
   convention cleanup, structured rejection codes, and native-statement negative
   tests.
4. Execute Milestone 3 before claiming plaintext/encrypted coexistence.
5. Execute Milestone 4 only after the privacy boundary and artifact
   requirements are frozen.
6. Defer Milestone 6 until production evidence gates are explicit, unless the
   immediate goal is specifically compatibility-tax evaluation.

## 15. Claim Guardrails

Allowed after current baseline:

- The repository has a production-shaped admission/lifecycle architecture.
- The native relation is a deterministic reference checker.
- SP1/RISC Zero verifier adapters are wired with manifest and journal binding.
- The commitment/crypto/primitives split is in the intended post-5R shape.

Not allowed yet:

- real zkVM proving evidence;
- measured proof-generation performance;
- live Reth txpool or payload-builder integration;
- real plaintext/encrypted coexistence on Ethereum;
- production Poseidon2 support;
- zk-native lower-bound performance;
- full encrypted mempool protocol claims;
- private future transactions;
- fee/gas privacy;
- MEV or builder privacy claims.
