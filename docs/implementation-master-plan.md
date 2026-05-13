# GhostPool Implementation Master Plan

Date: 2026-05-12

Status: superseded for future execution planning by
[`forward-implementation-plan.md`](./forward-implementation-plan.md). This file
is retained as historical implementation planning and closure evidence for the
pre-forward-plan phase sequence. Phase 4A landed the
manifest-bound proof-backend boundary and production-safe admission binding on
top of the closed Phase 3 baseline. Phase 4R removed the legacy proof crate/API
shape and split proof metadata, verifier ports, verifier backends, and prover
ports into their long-term boundaries. Phase 4B has now wired real
SP1/RISC Zero verifier adapters behind feature gates and completed Gate E/final
multi-lens review. Positive checked-in zkVM proof fixtures remain blocked by
prover/tooling availability and must not be used as paper evidence until
repaired. Phase 5 is closed for the sidecar lifecycle boundary: opening state,
authenticated payload handoff, final admission rechecks, and block-indexed
confirmed-nullifier retention are now active. Phase 5R is closed for the
hash/commitment/crypto boundary: primitives hold protocol data only,
`ghostpool-commitments` owns GhostPool public commitment suites, and
`ghostpool-crypto` owns nullifier H2C, DLEQ, and Ethereum address derivation.
Phase 6 should build client/prover workflow on top of these boundaries without
moving private witness logic into validator or mempool crates.

This document is the implementation control plane for the active GhostPool
prototype. The protocol spec defines what must be true; the Rust architecture
defines the target shape; this plan defines how to execute the work in phases,
where to stop for review, and what evidence each phase must leave behind.

Primary references:

- [`protocol-spec.md`](./protocol-spec.md)
- [`rust-architecture.md`](./rust-architecture.md)
- [`protocol-spec-review.md`](./protocol-spec-review.md)
- [`implementation-scope-review.md`](./implementation-scope-review.md)
- [`design/phase-4-proof-backends.md`](./design/phase-4-proof-backends.md)
- [`design/phase-4r-proof-verifier-prover-boundary.md`](./design/phase-4r-proof-verifier-prover-boundary.md)
- [`design/phase-4b-zkvm-verifiers.md`](./design/phase-4b-zkvm-verifiers.md)
- [`design/phase-5-opening.md`](./design/phase-5-opening.md)
- [`design/phase-5r-hash-crypto-boundary.md`](./design/phase-5r-hash-crypto-boundary.md)

## 1. Operating Principles

### 1.1 Clean Active API

The Rust API should read like the base protocol, not like a migration artifact.
Do not add version suffixes to active Rust types.

Use clean names such as:

- `TxEnvelope`
- `EncryptionHeader`
- `PublicMeta`
- `ChainAnchor`
- `LeafPublicInputs`
- `BlockInfo`
- `NullifierIndex`
- `LeafWitness`

Versioning belongs in:

- `protocol_version`;
- domain separator strings such as `ghostpool/tx-commit/v1`;
- statement IDs;
- canonical encoding IDs;
- verifier-key and backend manifests;
- docs, branch names, tags, and release notes.

### 1.2 Boundary First

Implementation order must preserve inward dependency flow: higher-level crates
may depend on lower-level protocol crates, but lower-level crates must not reach
back upward into validator, client, RPC, or runtime code.

```text
validator -> mempool -> verifier -> proof-types -> primitives
validator -> verifier-backends -> verifier/proof-types
validator -> chain -> primitives
validator -> opening -> primitives
client    -> prover/prover-backends/statement/crypto/chain/opening -> primitives
```

Validator and mempool code must not depend on address-dependent witness
fetching. Client/prover code may fetch private witnesses; validator-side code
may only consume public chain anchors and already-generated proofs.

### 1.3 Review Before Cement

Each phase has a design review before large implementation work and an
implementation review before moving to the next phase. Review output should be
short, written, and linked from the phase design document.

The default phase rhythm is:

1. write or update a focused phase design note;
2. review the design against the spec and architecture;
3. implement the smallest coherent unit;
4. run phase-specific tests and workspace tests;
5. review API boundaries, security assumptions, and test coverage;
6. archive unresolved issues into the next phase or the risk register.

### 1.4 Evidence Over Completeness

This is a research artifact for a security paper. Every phase should leave
evidence that can later feed the paper:

- test vectors;
- rejection tests;
- benchmark harnesses;
- backend manifests;
- reproducible commands;
- known limitations;
- explicit trust assumptions.

## 2. Review Gates

### Gate A: Spec and API Review

Purpose: ensure active Rust objects match the protocol spec and do not carry
legacy demo concepts.

Required before Phase 1 implementation lands.

Checklist:

- no version suffixes in active Rust type names;
- no wallet/client SDK concepts in validator, mempool, chain, proof, or
  primitives;
- public fields exactly match the spec;
- `protocol_version` and domain separator versions are explicit;
- canonical encoding has a stable field order;
- old compatibility aliases are removed or isolated in archive/test code.

### Gate B: Privacy Boundary Review

Purpose: ensure validator-side code cannot accidentally fetch private account
witnesses.

Required before Phase 2 lands and again before Phase 6 lands.

Checklist:

- `ghostpool-chain` validator-facing traits expose only public chain data;
- address-dependent EIP-1186 witness fetching is client/prover-side only;
- `ghostpool-validator` does not depend on `ghostpool-client`;
- mempool admission consumes public anchors and proofs only;
- documentation explicitly states what the witness provider learns.

### Gate C: Crypto Review

Purpose: ensure the nullifier, H2C, DLEQ, and commitment choices are frozen
before proof backend work depends on them.

Required before Phase 3 lands.

Checklist:

- H2C suite and DST strings are fixed;
- DLEQ transcript fields and order are fixed;
- point encoding and rejection rules are specified and tested;
- `nullifier_index` derivation has vectors;
- all commitment functions use canonical wire encoding;
- external commitments use the agreed wire hash suite.

### Gate D: Statement Correctness Review

Purpose: ensure the native checker is consensus-aligned enough to be the
reference statement for zk backends.

Required before Phase 4 lands.

Checklist:

- EIP-1559 typed transaction parsing is deterministic;
- signature checks include low-s and range constraints;
- `to` is present and contract creation is rejected;
- MPT account proof verification is anchored to `anchor_state_root`;
- nonce, code hash, balance, intrinsic gas, and fee rules are checked;
- base fee policy is explicit;
- overflow is rejected, not saturated.

### Gate E: Backend Trust Review

Purpose: ensure proof backends do not blur trust assumptions.

Required before accepting SP1/RISC Zero results as paper evidence.

Checklist:

- fixture verifier code is test-only or clearly feature-gated;
- native reference verifier is labeled as reference checking, not ZK;
- SP1 proof mode, verifier key, program hash, and version are manifest-pinned;
- RISC Zero comparator records equivalent manifest data;
- benchmarks report backend mode and trust assumptions.

### Gate F: Integration and Artifact Review

Purpose: ensure the implemented prototype supports the paper experiments.

Required before paper evaluation begins.

Checklist:

- HTTP RPC is intentionally thin;
- submit/stats/health behavior is covered;
- chain event pruning and reorg behavior are covered;
- opening state transitions are covered;
- benchmark workloads match the paper claims;
- all artifact outputs are reproducible from documented commands.

## 3. Phase Map

```text
Phase 0: Repository checkpoint and current-state audit
Phase 1: Protocol primitives and canonical encoding
Phase 2: Chain anchor boundary and admission skeleton
Phase 3: Crypto and native statement checker
Phase 4A: Proof interface and manifest-bound admission
Phase 4R: Proof/verifier/prover crate boundary refactor
Phase 4B: Real SP1/RISC Zero verifier integration
Phase 5: Opening adapter, verified-pool lifecycle, and builder handoff boundary
Phase 5R: Hash, commitment suite, and crypto boundary refactor
Phase 6: Client/prover workflow and prover backend adapters
Phase 7: Evaluation harness and metrics
Phase 8: Paper-artifact hardening
```

The phases are ordered by dependency risk. Primitives and statement correctness
come before backend work. Opening/client work comes after admission is stable.
Evaluation comes after the system can run end to end.

Current status snapshot:

- Phase 1 through Phase 3 implementation surfaces are present in the active
  workspace.
- Phase 3 added `ghostpool-crypto` and `ghostpool-statement`; the native
  checker is the reference statement, not a zero-knowledge proof system.
- The active workspace now includes the Phase 4R split:
  `ghostpool-proof-types`, `ghostpool-verifier`,
  `ghostpool-verifier-backends`, and `ghostpool-prover`.
  `InsecureFixtureVerifier` is fixture-gated, `NativeReferenceVerifier` is an
  opt-in reference checker, SP1 Groth16/PLONK verification is wired through
  `sp1-verifier`, and RISC Zero receipt verification is wired through
  `risc0-zkvm`.
- Production-shaped admission uses verifier manifest-derived protocol binding;
  `default_protocol_hash()` remains fixture/vector-only.
- Validator startup has proof-backend configuration and a feature-gated backend
  factory that fails closed when a selected backend is unavailable.
- Phase 4R closure evidence is recorded; Phase 4B used the split
  proof/verifier/prover boundary without reintroducing prover dependencies into
  validator or mempool crates.
- Phase 4B verifier wiring is code-complete, but positive checked-in
  SP1/RISC Zero fixture artifacts are not present. The fixture evidence gap is
  assigned to prover/tooling follow-up before Phase 7 paper evaluation, not to
  validator admission semantics.
- Real proof generation, guest build artifacts, and prover transport belong to
  Phase 6. Phase 4B attempted minimal prover fixtures for SDK evidence, but
  local toolchain blockers prevented checked-in positive artifacts. Validator
  and mempool crates must stay verifier-only.
- Phase 5 implements a sidecar-level opened-payload handoff API
  (`BuilderReadyPayload`) that revalidates opening state, current head, base
  fee, replacement state, payload commitment, and confirmed-nullifier state
  before release. Direct Reth txpool or payload-builder integration is still
  not implemented; Phase 7 must evaluate any real or emulated handoff before
  paper claims describe GhostPool as integrated with a live Ethereum builder
  path.

## 4. Phase 0: Repository Checkpoint and Audit

### Goal

Make the current boundary cleanup recoverable before the protocol API migration
starts.

### Work Units

- Record current workspace shape and dirty files.
- Ensure archived code remains accessible under `archive/`.
- Decide whether the current cleanup should be committed before Phase 1.
- Write a short current-state audit if new implementation work reveals hidden
  coupling.

### Review

Checkpoint review:

- confirm no active workspace member depends on archived client code;
- confirm active crates are the intended baseline;
- confirm all old root `src/` deletions are intentional;
- confirm the next phase will not accidentally revive demo/client SDK APIs.

### Exit Criteria

- current state is committed or otherwise recoverable;
- `cargo fmt` passes;
- `cargo test --workspace --all-targets` either passes or has documented,
  unrelated blockers.

## 5. Phase 1: Protocol Primitives and Canonical Encoding

### Goal

Replace the old envelope and commitment surface with spec-aligned protocol
objects.

### Design Note

Create:

```text
docs/design/phase-1-primitives.md
```

The design note should freeze:

- active Rust type names;
- field order for canonical encoding;
- domain separator constants;
- commitment input layouts;
- conversion policy from old types, if any;
- test vector format.

### Work Units

- Update `ghostpool-primitives` objects:
  - `TxEnvelope`
  - `EncryptionHeader`
  - `PublicMeta`
  - `ChainAnchor`
  - `NullifierIndex`
  - `LeafPublicInputs`
  - commitment newtypes as needed.
- Add canonical binary encoding helpers.
- Implement:
  - `payload_commitment`;
  - `public_meta_commitment`;
  - `ciphertext_commitment`;
  - `protocol_hash`;
  - `tx_commit`.
- Remove or isolate old Poseidon2-facing public commitment helpers from the
  active API.
- Remove `chain_id == 0` defaults from constructors/builders.
- Add deterministic test vectors.

### Tests

- canonical encoding vectors;
- commitment vectors;
- envelope round-trip through serde only for transport, not commitment input;
- rejection of malformed lengths or missing required fields;
- no builder default that creates wildcard chain IDs.

### Review

Run Gate A and Gate C for the primitives subset.

### Exit Criteria

- all active protocol objects match the spec;
- old public API names do not leak into downstream crates;
- primitives tests pass without async/network dependencies.

## 6. Phase 2: Chain Anchor Boundary and Admission Skeleton

### Goal

Make validator-side chain access public-anchor-only and update admission to the
new envelope fields.

### Design Note

Create:

```text
docs/design/phase-2-chain-admission.md
```

The design note should freeze:

- `ChainAnchorProvider` trait;
- `BlockInfo` fields;
- canonical freshness policy;
- base fee lookup policy;
- admission check order;
- reorg and confirmation semantics.

### Work Units

- Replace validator-facing `StateProvider` usage with `ChainAnchorProvider`.
- Add `base_fee_per_gas` and state-root lookup by block hash.
- Update mock chain provider.
- Update admission to consume:
  - `anchor_block_hash`;
  - `anchor_block_number`;
  - `anchor_state_root`;
  - `anchor_base_fee_per_gas`;
  - `chain_id`;
  - `protocol_version`;
  - commitment fields.
- Reject `chain_id == 0`.
- Preserve nullifier-keyed replacement and confirmed-nullifier rejection.
- Update validator integration helpers to build valid spec-aligned envelopes.

### Tests

- valid fresh envelope admitted;
- stale anchor rejected;
- non-canonical anchor rejected;
- state-root mismatch rejected;
- base-fee mismatch rejected;
- wildcard chain ID rejected;
- invalid ciphertext commitment rejected;
- invalid tx commitment rejected;
- confirmed nullifier rejected;
- replacement accepted only with sufficient fee-cap bump.

### Review

Run Gate B and an admission API review.

### Exit Criteria

- mempool admission compiles against the new primitives;
- validator RPC tests pass with the thin RPC surface;
- no validator/mempool API accepts private account witnesses.

## 7. Phase 3: Crypto and Native Statement Checker

### Goal

Implement the native reference statement that later proof backends must prove.

### Design Note

Create:

```text
docs/design/phase-3-crypto-statement.md
```

The design note should freeze:

- `ghostpool-crypto` public API;
- H2C suite use;
- DLEQ proof format and transcript order;
- `LeafWitness` shape;
- native checker error taxonomy;
- consensus rules intentionally out of scope.

### Work Units

- Add `ghostpool-crypto`.
- Implement secp256k1 H2C slot base derivation.
- Implement `Gamma` derivation and `nullifier_index`.
- Implement DLEQ verification for the plaintext compatibility path.
- Add `ghostpool-statement`.
- Implement native EIP-1559 transaction parsing checks.
- Implement signature validity checks.
- Implement intrinsic gas checks.
- Implement EIP-1186 account proof verification.
- Implement nonce, sender code hash, balance, fee, base fee, and overflow
  checks.
- Emit deterministic statement reports for debugging and tests.

### Tests

- nullifier derivation vectors;
- DLEQ valid/invalid vectors;
- EIP-1559 transaction parsing vectors;
- low-s/range/signature recovery rejection tests;
- account proof valid/invalid vectors;
- intrinsic gas vectors;
- insufficient balance and arithmetic overflow rejection;
- base fee mismatch rejection;
- full native statement valid/invalid cases.

### Review

Run Gate C and Gate D.

### Exit Criteria

- native checker is pure and deterministic;
- no network, async, RPC, or Reth dependency is required for statement tests;
- proof backends can depend on the same public inputs and witness model.

## 8. Phase 3 Closure / Phase 4 Entry Criteria

### Goal

Freeze the current Phase 3 statement and public-input baseline, record evidence
for the implementation state, and assign every known blocker to the phase where
it will be resolved.

This was a non-semantic closure pass. It did not add `ProofBackendManifest`,
`NativeReferenceVerifier`, SP1, RISC Zero, new feature gates, or production
protocol-hash replacement code.

### Frozen Phase 3 Baseline

The following surfaces are the Phase 4 starting point:

- `ghostpool-primitives` canonical public input, commitment, envelope, anchor,
  metadata, nullifier, and protocol-binding types.
- `ghostpool-crypto` slot encoding, secp256k1 H2C, SEC1 point validation,
  `Gamma`, `NullifierIndex`, signing-scalar wrapper, and DLEQ certificate
  checks.
- `ghostpool-statement` `StatementConfig`, `LeafWitness`,
  `NativeStatementChecker`, `NativeChecker`, `StatementReport`, and
  statement-error taxonomy.
- Mempool admission order: size, domain, ciphertext commitment, tx commitment,
  confirmed/pending nullifier and replacement precheck, anchor freshness and
  anchor-field consistency, then proof verification.

Any Phase 4 change to public-input encoding, statement configuration, witness
shape, commitment inputs, or protocol binding must update vectors and the
relevant design note before backend implementation proceeds.

### Closure Evidence

Recorded on 2026-05-09:

| Command | Result | Notes |
| --- | --- | --- |
| `cargo fmt --check` | Pass | No formatting changes required. |
| `cargo check --workspace --all-targets` | Pass | Workspace check completed successfully. |
| `cargo clippy -p ghostpool-crypto -p ghostpool-primitives -p ghostpool-mempool -p ghostpool-statement --all-targets -- -D warnings` | Pass | Focused Phase 3/admission lint set passed. |
| `cargo test --workspace --all-targets` | Environment-blocked full run | All unit and non-RPC integration tests passed; `crates/validator/tests/e2e_rpc.rs` failed in the sandbox while binding localhost sockets with `PermissionDenied`. |
| `cargo test -p ghostpool-validator --test e2e_rpc` | Pass with socket permission | The three validator RPC e2e tests passed when rerun with localhost socket permission. |

Read-only quality review:

- No validator or mempool path depends on `LeafWitness`; `LeafWitness` is
  confined to `ghostpool-statement`, and their Cargo manifests do not include
  `ghostpool-statement`.
- `NativeChecker` remains synchronous and network-free; `NativeStatementChecker`
  exposes a synchronous `check` method and the crate does not query RPC, Reth, or
  validator state.
- Replacement precheck happens before proof verification in
  `AdmissionPipeline::process`; the counting-verifier test
  `insufficient_replacement_bump_rejected_before_proof_verification` verifies
  that an insufficient bump makes zero proof-verifier calls.
- Final replacement remains atomic in `VerifiedPool::insert_or_replace` through
  the `DashMap::entry` path, which repeats the fee-bump check under the entry
  guard before replacing an existing nullifier.
- Known blockers are not accepted as implicit behavior; they are assigned below.

### Phase 4 Entry Criteria

Phase 4 may begin once the implementer accepts this baseline and starts from a
new `docs/design/phase-4-proof-backends.md` design note. That design must cover
the manifest schema, protocol-binding derivation, feature gates, native
reference verifier, SP1 backend, RISC Zero backend, and production admission
configuration.

Before any Phase 4 code lands:

- Phase 3 statement/public input encoding must remain frozen or be changed only
  with updated vectors and design notes.
- `ghostpool-crypto`, `ghostpool-statement`, and the admission replacement
  hardening tests must pass.
- Fixture verifiers and `default_protocol_hash()` must be treated as local
  fixture-only mechanisms.
- Every unresolved risk must be assigned to Phase 4, Phase 5, Phase 6, Phase 7,
  or Phase 8.

### Assigned Blockers

Phase 4 owns proof-backend correctness and admission binding:

- add `ProofBackendManifest` as a mandatory verifier interface;
- derive production `protocol_hash` from statement binding plus backend
  manifest data instead of using `default_protocol_hash()`;
- add `NativeReferenceVerifier` wrapping `ghostpool-statement` as a reference
  checker;
- feature-gate `InsecureFixtureVerifier` behind `test-utils`;
- add SP1 and RISC Zero backend manifests with backend kind, proof mode,
  verifier key or program hash, version, and trust assumptions;
- ensure production admission cannot accept unsecured fixture proofs.

Phase 5 owns verified-pool lifecycle after admission:

- atomic final insertion after proof verification, including a final confirmed
  nullifier and replacement-policy recheck;
- current-head and base-fee revalidation before payload release or builder use;
- opening adapter and authenticated opening result handling;
- late ciphertext-opening failures after successful admission;
- confirmed-nullifier retention by explicit reorg horizon;
- opened-payload output APIs and the first txpool/payload-builder handoff
  boundary.

Phase 6 owns client/prover workflow and private witness handling:

- concrete prover backend adapters and guest/program artifact generation for
  SP1 and RISC Zero, kept out of validator verification builds;
- local versus remote prover privacy model;
- disclosure of exactly what witness material a remote prover sees;
- exact-block private witness queries for prover inputs;
- reduction or removal of raw signing-scalar export APIs from normal client
  flows.

Phase 7 owns evaluation harnesses:

- native, SP1, and RISC Zero benchmark harnesses;
- backend-manifest reporting in every benchmark output;
- end-to-end admission/opening/handoff workloads that map to the paper's
  sidecar and DoS-resistance claims.

Phase 8 owns paper artifacts:

- reproducible artifact bundles;
- claims-to-evidence and claim-audit material for paper evaluation.

## 9. Phase 4: Proof Interface and Backend Integration

### Goal

Replace the fixture proof path with manifest-bound verification over the frozen
Phase 3 statement.

### Design Note

Create:

```text
docs/design/phase-4-proof-backends.md
```

The design note should freeze:

- `LeafVerifier` trait;
- verification report shape;
- mandatory `ProofBackendManifest` schema;
- manifest-derived `protocol_hash` and admission configuration;
- backend proof/witness encoding policy for fixture, native reference, SP1, and
  RISC Zero;
- fixture/native-reference/SP1/RISC Zero feature flags;
- verifier key, guest program hash, proof mode, version, and trust-assumption
  recording.

### Implementation Order

Phase 4 is being implemented in this order:

1. finalize `ProofBackendManifest`, `ProofReport`, backend kind, proof mode, and
   manifest-derived protocol binding in the design note;
2. update `LeafVerifier` so verification reports and manifests are available at
   the proof boundary;
3. wire admission to a configured backend manifest and remove production use of
   `default_protocol_hash()`;
4. gate `InsecureFixtureVerifier` so it is fixture-only and unavailable in default
   production builds;
5. add `NativeReferenceVerifier` as an opt-in reference backend;
6. stop for the mandatory mid-Phase 4 deep review;
7. add initial fail-closed SP1 manifest/journal integration;
8. add initial fail-closed RISC Zero manifest/journal integration;
9. run the final multi-lens Phase 4A review;
10. complete Phase 4R proof/verifier/prover boundary refactor;
11. complete Phase 4B real SDK verifier wiring for SP1 and RISC Zero before
    Phase 5 starts.

Do not mark SP1 or RISC Zero manifests as production-admission-eligible before
the manifest/protocol-binding path, fixture gating, native reference backend,
mid-Phase 4 deep review, Phase 4R split, and real SDK verifier wiring are
complete.

The mid-Phase 4 deep review is intentionally stronger than the normal
implementation review. It must evaluate code quality, crate boundaries,
admission safety, feature-gate correctness, manifest/protocol-hash design,
document drift, and whether the remaining Phase 4 plus Phase 5-8 plan still
points in the right direction. Real SDK verifier work must continue from that
review record and either fix required corrections or explicitly assign them to
later phases.

Mid-Phase 4 review status, recorded 2026-05-11: completed. Required corrections
were applied before SP1/RISC Zero skeleton work continued: canonical anchor hash
defense, bounded native proof decoding, validator backend selection,
node-level manifest/domain checks, public-input schema hashing, and design-doc
drift cleanup. Address-dependent chain state APIs are assigned to the
client/prover boundary work; RPC connection-limit enforcement remains validator
hardening outside the proof-backend critical path.

Final multi-lens Phase 4A review status, recorded 2026-05-11: completed for the
manifest-bound boundary. Required corrections were applied for protocol-hash
stability, common manifest invariant validation, direct mempool
domain/fork/manifest checks, `PoolConfig` validation at admission construction,
local-only insecure test backend policy, proof-report consistency checks,
validator non-mock binary builds, feature-name drift, and protocol-spec boundary
cleanup. The review also found that real SP1/RISC Zero cryptographic verifier
wiring had no owner if Phase 5 started immediately. Follow-up architecture
review assigned the proof/verifier/prover crate split to Phase 4R and real SDK
wiring to Phase 4B. Phase 4R is closed; Phase 4B has now wired verifier-side
SDK calls. Positive proof fixtures remain an evidence/tooling gap before paper
evaluation.

### Work Units

- Keep every verifier behind `ghostpool-verifier::LeafVerifier` and a
  mandatory `ProofBackendManifest`.
- Replace production admission use of `default_protocol_hash()` with a
  manifest-derived protocol binding.
- Keep `default_protocol_hash()` only for explicit fixture/test construction.
- Add `NativeReferenceVerifier` over `ghostpool-statement`; label it as a reference
  checker, not as a zero-knowledge proof system.
- Define the native proof format explicitly. If it carries `LeafWitness` or
  equivalent private witness material in `LeafProof`, the manifest and feature
  gate must mark it as non-private, non-ZK, and unsuitable for
  privacy-preserving production admission.
- Feature-gate `InsecureFixtureVerifier` behind `test-utils` so default
  production builds cannot instantiate it.
- Add SP1 backend behind a feature flag.
- Add RISC Zero comparator backend behind a feature flag.
- Require SP1 and RISC Zero manifests to expose backend kind, proof mode,
  verifier key or program hash, backend version, statement ID, public-input
  encoding hash, setup assumptions, zk status, and remote prover assumptions.
- Wire real SP1 proof verification against the expected GhostPool public-values
  journal before any SP1 manifest can be production-admission-eligible.
- Wire real RISC Zero receipt verification against `guest_image_id` and the
  expected GhostPool journal before any RISC Zero manifest can be
  production-admission-eligible.
- Keep unsupported/dev/fail-closed verifier paths non-admission-eligible.
- Keep the SP1/RISC Zero public-output journal encoding in a neutral shared
  boundary, such as `ghostpool-proof-types`, so verifier adapters, future guest
  programs, and future prover adapters cannot drift.
- Parameterize SP1/RISC Zero manifest construction by deployment admission
  domain and fork rules instead of relying on default-domain constructors.
- Add cheap public fee/gas/base-fee admission checks before proof verification
  where the information is public, so DoS claims do not rely on expensive proof
  rejection.
- Ensure proof errors are distinct from admission policy errors.
- Record positive fixture-generation blockers instead of treating invalid-proof
  SDK smoke tests as evidence of valid SP1/RISC Zero proofs.

### Tests

- fixture verifier test behavior;
- default/production feature set cannot accept unsecured fixture proofs;
- native backend accepts valid native statement;
- native backend rejects every required invalid statement class;
- backend manifest serialization;
- manifest-derived protocol binding replaces fixture hashes in production
  admission tests;
- verifier key/program hash mismatch rejection where applicable.

### Review

Run Gate E at Phase 4 closure.

The mandatory mid-Phase 4 deep review ran after `NativeReferenceVerifier`
landed and before SP1/RISC Zero skeleton work continued. Its checklist remains
the standard for Phase 4B changes:

- code quality and test quality review for `ghostpool-verifier`,
  `ghostpool-verifier-backends`,
  `ghostpool-mempool`, and affected fixtures;
- architecture review for dependency direction, validator privacy boundaries,
  feature gates, and runtime manifest policy;
- security/trust review for fixture, native reference verification, protocol-hash
  binding, and production admission eligibility;
- plan review for the remaining Phase 4 work and the Phase 5-8 sequence;
- document drift review across the master plan, Phase 4 design note, protocol
  spec, and Rust architecture.

### Exit Criteria

- mempool admission can call proof verification through one trait;
- backend trust mode is explicit in manifests and logs;
- production admission cannot accept unsecured fixture proofs;
- production admission cannot rely on `default_protocol_hash()`;
- native verification is documented and reported as a reference backend;
- native verification cannot be mistaken for privacy-preserving encrypted
  admission if it exposes private witnesses to the validator;
- SP1 and RISC Zero cryptographic verifier paths accept only proofs/receipts
  whose backend public output matches the expected GhostPool public-input hash;
- unsupported/dev/fail-closed paths cannot mark manifests as production
  admission eligible;
- SP1 alone is not treated as paper-grade comparative evidence; RISC Zero
  remains a required comparator before paper evaluation.

### Closure Evidence

Recorded on 2026-05-11:

| Command | Result | Notes |
| --- | --- | --- |
| `cargo fmt --check` | Pass | Formatting clean after 4R. |
| `cargo metadata --no-deps --format-version 1` | Pass | Workspace members are primitives, crypto, statement, proof-types, verifier, verifier-backends, prover, chain, mempool, and validator; no old proof facade member remains. |
| `cargo check --workspace --all-targets` | Pass | Default feature workspace check passed. |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | Pass | Cargo all-features union lint pass completed. |
| `cargo check -p ghostpool-validator --no-default-features --bin ghostpool` | Pass | Validator binary compiles without fixture features. |
| `cargo check -p ghostpool-validator --no-default-features --features reth --bin ghostpool` | Pass | Reth production-shaped binary compiles. |
| `cargo check -p ghostpool-validator --no-default-features --features reth,verifier-sp1 --bin ghostpool` | Pass | SP1 production-shaped validator binary compiles without `mock`. |
| `cargo check -p ghostpool-validator --no-default-features --features reth,verifier-risc0 --bin ghostpool` | Pass | RISC Zero production-shaped validator binary compiles without `mock`. |
| `cargo check -p ghostpool-validator --no-default-features --features mock --bin ghostpool` | Pass | Local fixture binary remains explicit. |
| `cargo check -p ghostpool-verifier-backends --features native-reference,sp1,risc0 --all-targets` | Pass | Verifier backend feature union compiles. |
| `cargo test -p ghostpool-proof-types --lib` | Pass | Manifest invariant tests passed, including rejection of admission-eligible zero statement-limits hashes. |
| `cargo test -p ghostpool-verifier-backends --features native-reference,sp1,risc0 --lib` | Pass | Fixture, native reference, nonzero statement-limits binding, SP1 journal, RISC Zero journal, SP1 SDK invalid-proof path, and RISC Zero receipt parsing/fake-rejection tests passed. |
| `cargo test -p ghostpool-validator --no-default-features --features verifier-sp1 --lib` | Pass | Validator backend factory tests passed, including wrong-manifest rejection. |
| `cargo test --workspace --all-targets` | Environment-blocked full run | All non-RPC tests passed; `e2e_rpc` failed only while binding localhost sockets in the sandbox. |
| `cargo test -p ghostpool-validator --test e2e_rpc` | Pass with socket permission | Validator RPC e2e passed with localhost sockets allowed. |
| `cargo test --workspace --all-features --all-targets` | Environment-blocked full run | All non-RPC all-feature tests passed; `e2e_rpc` hit the same socket sandbox denial. |
| `cargo test -p ghostpool-validator --all-features --test e2e_rpc` | Pass with socket permission | All-feature RPC e2e passed with localhost sockets allowed. |
| Static drift checks from the 4R note | Pass with expected migration-record matches | No active old proof facade, old feature names, old backend names, or verifier proof-generation helpers remain in crates/Cargo/README. |

The Phase 4B boundary no longer uses SP1/RISC Zero skeleton verifiers for the
supported production-shaped modes. SP1 Groth16/PLONK calls `sp1-verifier` after
proof-envelope and public-values checks. RISC Zero receipt modes call
`risc0-zkvm` verification after bounded envelope parsing, receipt-kind checks,
fake/dev rejection, and manifest image-ID binding. SP1 core/compressed and RISC
Zero dev/fake remain fail-closed.

Phase 4R is closed after final multi-lens review. Phase 4B verifier SDK wiring
is closed for validator-side admission architecture after Gate E/final
multi-lens review, with positive checked-in fixture evidence still blocked by
local prover/tooling availability.

Final Phase 4B review corrections recorded on 2026-05-11:

- replaced zero statement-limits hashes in admission-eligible SP1/RISC Zero
  manifests with a shared canonical limits hash and added validation against
  zero placeholders;
- pinned `sp1-verifier` exactly to `=6.1.0` so manifest version claims cannot
  drift under a semver-compatible dependency update;
- clarified RISC Zero composite as wired only for non-admission experiments and
  assigned positive SP1/RISC Zero fixture generation to Phase 6 before Phase 7
  or paper evidence.

Final 4R review corrections recorded on 2026-05-11:

- added mode-specific manifest validation for SP1 SNARK verifier-key hashes and
  RISC Zero Groth16 verifier-parameter digests;
- made SP1/RISC Zero constructors reject mismatched verifier
  identities;
- made the prover port generic over witness input so `ghostpool-prover` stays
  independent of native statement witness types;
- clarified README, architecture, and older research/paper notes so proof
  backend status is not overstated.

### Phase 4R Refactor Gate

Design note:

```text
docs/design/phase-4r-proof-verifier-prover-boundary.md
```

Phase 4R ran before Phase 4B. Its job was not to add new proof-system
semantics; it put the proof-system API in the right long-term shape before
SP1/RISC Zero SDK dependencies and prover code raise the migration cost.

Completed 4R work:

- split the former proof-crate responsibilities into
  `ghostpool-proof-types`, `ghostpool-verifier`,
  `ghostpool-verifier-backends`, and the `ghostpool-prover` port;
- keep `LeafProof`, `LeafPublicInputs`, `ProtocolHash`, and `ProtocolBinding`
  in `ghostpool-primitives`;
- delete the old proof facade instead of keeping compatibility
  re-exports;
- rename fixture-shaped API to `InsecureFixtureVerifier` with explicit
  `test-utils` gating;
- move proof-generation helpers off verifier types and behind fixture/prover
  utilities;
- gate or move `default_protocol_hash()` so production code cannot casually
  import it;
- rename `ProtocolBinding.verifier_key_hash` to `proof_binding_hash`
  without changing the protocol hash byte encoding;
- make `ghostpool-mempool` depend on `ghostpool-verifier`, not verifier
  backends, prover crates, `ghostpool-statement`, `ghostpool-crypto`, or SDKs;
- make `ghostpool-validator` depend on verifier backends but not prover or
  prover-backend crates;
- kept initial SP1/RISC Zero adapters fail-closed until Phase 4B replaced
  supported modes with real verifier SDK calls.

Exit criteria:

- `cargo metadata` confirms the target dependency direction;
- production protocol/public-input hashes are unchanged unless a schema or
  domain bump is explicitly documented; insecure fixture binding changes are
  allowed when documented as fixture-only;
- production admission still uses the configured verifier's manifest-derived
  protocol hash;
- no production path imports `default_protocol_hash()`;
- no verifier production API exposes proof generation;
- static drift checks no longer find active standalone old proof-facade imports,
  `StubBackend`, `insecure-stub`, `backend-sp1`, `backend-risc0`, or
  `verifier_key_hash` matches outside closure evidence and the 4R migration
  record.

## 10. Phase 5: Opening Adapter, Verified-Pool Lifecycle, and Builder Handoff

### Goal

Model the post-admission opening boundary without pretending admission can
decrypt ciphertexts. This phase also defines the first safe boundary between
GhostPool's verified/opened pool and a txpool or payload-builder consumer; it
does not claim full Ethereum client integration until that handoff is tested.

### Design Note

```text
docs/design/phase-5-opening.md
```

Implementation status, recorded 2026-05-12: closed for the sidecar
lifecycle boundary. The active workspace now includes `ghostpool-opening`,
lifecycle-aware verified entries, guarded opening application keyed by
`(nullifier, tx_commit)`, atomic post-proof insertion rechecks,
`BuilderReadyPayload` handoff, typed chain events carrying `NullifierIndex`, and
block-indexed confirmed-nullifier retention with reorg rollback and
`max(reorg_horizon_blocks, block_window)` pruning. The builder handoff path is
non-bypassable: every returned payload rechecks canonical anchor freshness,
current base fee, payload commitment, replacement state, and confirmed-nullifier
state.

The design note freezes:

- opening state machine;
- authenticated opening input/output;
- payload commitment recheck;
- opened-payload output API for txpool/payload-builder consumers;
- atomic finalization after proof verification;
- expiry policy for unopened ciphertexts;
- pool behavior across replacement, confirmation, and reorg;
- implementation slices that each run plan, implementation, focused tests, and
  agent review before the next slice depends on them.

### Work Units

- Add `ghostpool-opening`.
- Replace bare verified-pool values with entries that record admission time,
  anchor data, opening state, and lifecycle metadata.
- Add an atomic finalization path after proof verification that rechecks
  confirmed nullifiers, replacement policy, and capacity before insert.
- Implement opening states:
  - `AdmittedPreDecryption`;
  - `OpenedValid`;
  - `OpenedInvalidPayloadCommitment`;
  - `OpenedInvalidCiphertext`;
  - `ExpiredUnopened`.
- Store opening state in verified pool entries.
- Add APIs for applying opening results.
- Preserve replacement semantics for same nullifier.
- Revalidate current head and base fee before payload release or builder use,
  because admission only checked the anchor at submission time.
- Add a builder-safe output API that returns only `OpenedValid` entries whose
  payload commitment, current-head policy, base-fee policy, and confirmed
  nullifier status have been rechecked.
- Keep raw pending envelopes out of builder/txpool handoff APIs unless the API
  name and type make the pre-opening state explicit.
- Record late ciphertext-opening failures distinctly from admission failures.
- Replace unordered confirmed-nullifier pruning with block-indexed retention.
  Effective retention must cover both the explicit reorg horizon and the anchor
  freshness window.
- Define the real-client handoff boundary: sidecar-to-builder, sidecar-to-txpool,
  or prototype-only emulation. If the real Reth txpool/payload-builder path is
  not implemented in Phase 5, the gap must remain explicit for Phase 7 evidence
  and paper claims.

### Tests

- valid opening transitions to `OpenedValid`;
- invalid payload commitment is isolated from admission failure;
- invalid ciphertext is recorded distinctly;
- late ciphertext-opening failure is recorded after successful admission;
- unopened expiry works;
- current-head and base-fee revalidation rejects stale opened entries;
- replacement preserves or resets state according to the design note;
- final insertion rejects a nullifier confirmed after the initial admission
  precheck;
- builder-safe output refuses unopened, invalidly opened, stale, underpriced, or
  confirmed-nullifier entries;
- chain confirmation removes or marks the nullifier as specified;
- reorg unmarks reverted confirmations;
- confirmed nullifiers are retained at least through
  `max(reorg_horizon_blocks, freshness_window_blocks)`.

### Review

Gate F opening subset and state-machine review completed on 2026-05-12. Slice
reviews covered the opening crate, lifecycle entry refactor, atomic final
admission, opening application, builder handoff, and confirmed-nullifier/event
wiring. Final multi-lens review closed race, reorg, documentation, and
paper-claim issues before Phase 6.

### Exit Criteria

- opening behavior is explicit and test-covered;
- admission and opening failures are not conflated;
- current-head/base-fee revalidation policy is explicit;
- confirmed-nullifier retention is tied to a concrete reorg horizon;
- txpool/payload-builder consumers cannot bypass opening and lifecycle checks;
- paper claims can distinguish pre-decryption and post-decryption guarantees.

## 11. Phase 6: Client/Prover Workflow and Prover Backends

### Goal

Reintroduce client/prover functionality as a private-witness producer and
envelope constructor, not as a validator dependency. This phase must also make
SP1/RISC Zero proof generation concrete enough that Phase 7 can measure real
proving costs instead of verifier-only fixtures.

### Design Note

Create:

```text
docs/design/phase-6-client-prover.md
```

The design note should freeze:

- `ghostpool-client` crate responsibility;
- `PrivateWitnessProvider` trait;
- EIP-1898/EIP-1186 exact-block query policy;
- local-node versus remote-provider privacy assumptions;
- remote-prover witness disclosure requirements;
- envelope construction flow;
- proof generation boundary;
- concrete SP1/RISC Zero prover backend adapter responsibilities;
- guest/program artifact generation and reproducibility inputs.

### Work Units

- Reintroduce `ghostpool-client` as an active crate.
- Add client-side private witness fetching.
- Ensure chain providers used for witness generation query the requested anchor
  block exactly, not latest state, and fail closed when exact-block witnesses
  are unavailable.
- Add envelope construction from:
  - signed EIP-1559 transaction;
  - chain anchor;
  - account proof witness;
  - encryption adapter;
  - proof backend/prover.
- Add concrete prover backend adapters for SP1 and RISC Zero, or explicitly
  split them into a follow-up Phase 6 subtask before Phase 7 begins.
- Keep prover SDK, guest build, and remote proving dependencies out of
  validator verifier builds unless a verifier SDK requires a small shared type.
- Add a local-only witness path for privacy-preserving experiments.
- Add explicit warnings or types around remote witness provider leakage.
- Disclose exactly what witness material every remote prover mode sees.
- Reduce or remove raw signing-scalar export APIs from normal client/prover
  flows; any exceptional export path must be explicit and test-only or
  unsafe-labeled.
- Ensure `ghostpool-validator` does not depend on `ghostpool-client`.

### Tests

- client builds a valid envelope consumed by admission;
- exact-block witness query uses the requested anchor;
- latest-state-only witness providers are rejected for anchored proving;
- wrong witness block is rejected by statement verification;
- SP1 and RISC Zero prover adapters can generate proofs consumed by their
  verifier adapters, or the documented Phase 6 subtask blocks Phase 7 entry;
- remote witness provider mode is explicit;
- remote prover disclosure text matches the actual witness transfer path;
- normal client APIs do not require exporting a raw Ethereum signing scalar;
- validator crate dependency graph excludes client.

### Review

Run Gate B again and a client privacy review.

### Exit Criteria

- end-to-end local flow exists from transaction to admitted envelope;
- real prover artifacts exist for every backend used in paper benchmarks;
- privacy boundary is visible in crate graph and docs;
- remote proving is not described as private unless the witness protocol makes
  it true;
- client code does not pollute validator-side API.

## 12. Phase 7: Evaluation Harness and Metrics

### Goal

Produce reproducible experimental evidence for the paper.

### Design Note

Create:

```text
docs/design/phase-7-evaluation.md
```

The design note should freeze:

- benchmark workloads;
- metrics schema;
- artifact directory layout;
- backend manifest requirements;
- hardware/environment metadata;
- replay trace format;
- txpool/payload-builder handoff workload shape.

### Work Units

- Add structured metrics around:
  - admission latency;
  - admission rejection reason;
  - proof verification latency;
  - proof generation latency where prover backends exist;
  - native statement checking latency;
  - pool insert/replacement latency;
  - chain-event pruning latency;
  - opening latency;
  - builder/txpool handoff latency;
  - memory footprint where practical.
- Add Criterion microbenchmarks for pure components.
- Add backend-specific benchmark harnesses for native reference checking, SP1,
  and RISC Zero.
- Add Tokio/HTTP load harness for validator RPC.
- Add replay workload format.
- Add hot-account conflict workload.
- Add valid-proof/bad-ciphertext workload.
- Add opened-payload handoff workload. If the handoff is still emulated rather
  than integrated with a real txpool/payload-builder path, label the artifact
  as emulated and keep the paper claim scoped to that evidence.
- Write reproducible artifact outputs with manifests.
- Include backend-manifest data in every benchmark output, not only in logs.

### Tests

- benchmark harness builds;
- native/SP1/RISC Zero backend benchmark harnesses build for their enabled
  feature sets;
- metrics schema snapshots;
- backend manifest reporting snapshots;
- artifact writer test;
- sample replay workload test;
- handoff workload smoke test;
- load harness smoke test.

### Review

Run Gate F fully.

### Exit Criteria

- one command can generate a minimal reproducible artifact bundle;
- each artifact records code revision, feature flags, backend manifest, and
  environment metadata;
- backend comparisons include at least native, SP1, and RISC Zero before paper
  evaluation claims are written;
- sidecar/handoff claims identify whether the measured path is real client
  integration or explicit emulation;
- workloads map directly to paper claims.

## 13. Phase 8: Paper-Artifact Hardening

### Goal

Make the repository presentable as the implementation artifact behind a
security-paper submission.

### Design Note

Create:

```text
docs/design/phase-8-artifact-hardening.md
```

The design note should freeze:

- artifact evaluation instructions;
- threat-model summary;
- claims/evidence table;
- limitation wording;
- reproducibility checklist.

### Work Units

- Update README to match the implemented protocol.
- Add artifact evaluation guide.
- Add threat model summary.
- Add claims-to-tests matrix.
- Add claim-audit evidence that maps paper statements to tests, benchmarks,
  manifests, or explicit limitations.
- Add paper evaluation scripts.
- Add CI checks where practical.
- Remove dead compatibility code from the active workspace.
- Ensure archived code is clearly labeled as non-active.

### Tests

- full workspace test suite;
- backend feature test matrix where practical;
- artifact script dry run;
- claim-audit table validation where practical;
- doc link check where practical.

### Review

Paper readiness review:

- does each paper claim have implementation evidence?
- are non-goals and leakage stated consistently?
- are all cryptographic assumptions explicit?
- can another researcher reproduce the headline experiments?
- is any test-only backend accidentally used in evaluation claims?

### Exit Criteria

- implementation, docs, and evaluation artifacts tell the same story;
- reproducible paper artifacts and claim-audit evidence are generated by
  documented commands;
- repository can be handed to a reviewer without relying on private context;
- remaining limitations are explicit and defensible.

## 14. Cross-Phase Work Queue

These tasks should be tracked throughout the phases rather than deferred to the
end:

- Keep active APIs free of demo/client SDK concepts.
- Keep validator RPC thin:
  - `POST /api/v1/tx/submit`;
  - `GET /api/v1/pool/stats`;
  - `GET /api/v1/health`.
- Preserve or recreate focused rejection tests:
  - stale/non-canonical anchor;
  - invalid ciphertext commitment;
  - invalid payload/tx commitment;
  - invalid leaf proof;
  - insufficient fee bump;
  - confirmed nullifier readmission;
  - base fee mismatch;
  - state-root mismatch;
  - arithmetic overflow.
- Maintain a risk register in phase design notes.
- Keep archived code out of active crate dependencies.
- Prefer deterministic vectors over ad hoc examples.
- Record every proof backend's trust mode.

## 15. Master Risk Register

These risks are intentionally not resolved by the Phase 3 closure pass. Each is
assigned to an implementation phase so it cannot remain implicit.

| Risk | Owner | Required handling |
| --- | --- | --- |
| Shared nullifier namespace is currently an admission-domain assumption. | Phase 4 plus Phase 5 | Phase 4 must bind the admission domain into manifest-derived protocol binding. Phase 5 must define how plaintext/sidecar/on-chain/nullifier artifacts make consumed nullifiers enforceable across the lifecycle. |
| Production admission can regress to fixture proof binding. | Phase 4 | Keep `default_protocol_hash()` and `InsecureFixtureVerifier` fixture-only; production admission is manifest-bound and must remain unable to accept unsecured fixture proofs. |
| Proof, verifier, prover, and fixture APIs can blur once real SDKs land. | Phase 4R | Split proof metadata, verifier ports, verifier backends, and prover ports before Phase 4B; delete compatibility facades and move proof-generation helpers off verifier types. |
| Native checker is not a zero-knowledge proof system. | Phase 4 and Phase 7 | `NativeReferenceVerifier` must be labeled as a reference backend, and benchmarks must not report it as ZK proof evidence. |
| SP1/RISC Zero skeletons could be mistaken for real proof backends. | Phase 4B | Resolved for supported verifier modes by wiring real SDK verification. Unsupported/dev/fail-closed modes must remain non-admission-eligible and docs must not treat invalid-proof smoke tests as positive proof evidence. |
| Positive SP1/RISC Zero fixtures are absent because local prover tooling is blocked. | Phase 6 before Phase 7 | Repair fixture/prover tooling, check in minimal valid SP1 and RISC Zero proof artifacts, and rerun verifier tests before using zkVM results as paper evidence. |
| SP1/RISC Zero verifier wiring can drift from guest/prover public-output encoding. | Phase 4B and Phase 6 | Keep journal/public-output encoding in a shared neutral boundary and reuse it from verifier adapters, guest programs, and prover adapters. |
| SP1 alone is insufficient for paper credibility. | Phase 4B and Phase 7 | RISC Zero remains a required independent comparator before paper evaluation. |
| Prover backends can be absent while benchmarks imply real proving. | Phase 6 and Phase 7 | Add concrete SP1/RISC Zero prover adapters or explicitly block Phase 7 proof-generation claims until real prover artifacts exist. |
| Remote proving is not automatically private. | Phase 6 | Every remote prover mode must disclose what witness material the prover sees; modes that receive signing scalars are unsafe for real accounts unless replaced by non-custodial/blinded handling. |
| Signing-scalar export is too sharp for normal APIs. | Phase 6 | Client/prover APIs must reduce or isolate raw scalar export and make any exceptional path explicit. |
| Cheap public admission checks can move behind expensive proof verification. | Phase 4B and Phase 5 | Public fee/gas/base-fee checks should run before proof verification where possible, and current-head/base-fee revalidation must run before builder use. |
| Base fee and current-head state can change after admission. | Phase 5 | Revalidate current head and base fee at opening/builder-use time according to the lifecycle design. |
| Late ciphertext opening can fail after a proof-valid admission. | Phase 5 | Opening results must record invalid ciphertext or payload commitment without rewriting admission history. |
| Confirmed-nullifier retention is bounded policy, not a set forever. | Phase 5 | Retention must be block-indexed and tied to an effective horizon that covers both reorg rollback and the anchor freshness window, with tests for rollback and pruning. |
| Sidecar, txpool, and payload-builder integration can be overstated. | Phase 5 and Phase 7 | Phase 5 must define the opened-payload handoff API; Phase 7 artifacts must distinguish real client integration from emulated handoff before paper claims use it. |
| Paper claims can drift from implementation evidence. | Phase 8 | Artifact hardening must include reproducible commands and claim-audit evidence. |

## 16. Suggested Phase Design Template

Each phase design note should use this structure:

```text
# Phase N: Title

## Goal
## Non-Goals
## Current Code Gaps
## Target API
## Data Flow
## Error Model
## Test Plan
## Review Questions
## Migration Steps
## Exit Criteria
## Open Risks
```

The phase design note should be short enough to review before coding. If a
phase requires deeper cryptographic or systems design, put the detailed analysis
in an appendix and keep the implementation decisions in the main body.

## 17. Default Verification Commands

Run at the end of each implementation phase unless the phase design says why a
command is not applicable:

```bash
cargo fmt
cargo test --workspace --all-targets
```

When the dependency set is stable enough, add:

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

For benchmark/evaluation phases, also record the exact commands that generated
artifacts.

## 18. Immediate Next Step

Start Phase 6 from the stable Phase 5 lifecycle boundary. Phase 6 should add
client/prover workflow and prover backend adapters that produce the proofs and
opening inputs consumed by the existing validator/mempool surfaces.

Carry forward two explicit evidence gaps:

- positive checked-in SP1/RISC Zero proof fixtures are blocked by local
  prover/tooling availability. That gap does not reopen validator admission
  architecture, but it blocks paper/evaluation claims that require valid zkVM
  proof artifacts;
- direct Reth txpool/payload-builder integration is not implemented. Phase 5
  exposes a builder-safe sidecar handoff API; Reth DB support is anchor-only
  until a GhostPool nullifier artifact extractor and ordered event source are
  implemented. Phase 7 must evaluate any real or emulated handoff path before
  paper claims treat it as production client integration.
