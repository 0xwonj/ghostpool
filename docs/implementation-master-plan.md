# GhostPool Implementation Master Plan

Date: 2026-05-09

Status: execution plan for the current research prototype.

This document is the implementation control plane for the active GhostPool
prototype. The protocol spec defines what must be true; the Rust architecture
defines the target shape; this plan defines how to execute the work in phases,
where to stop for review, and what evidence each phase must leave behind.

Primary references:

- [`protocol-spec.md`](./protocol-spec.md)
- [`rust-architecture.md`](./rust-architecture.md)
- [`protocol-spec-review.md`](./protocol-spec-review.md)
- [`implementation-scope-review.md`](./implementation-scope-review.md)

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
validator -> mempool -> proof -> statement -> crypto -> primitives
validator -> chain -> primitives
validator -> opening -> primitives
client    -> proof/statement/crypto/chain/opening -> primitives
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

- `StubBackend` is test-only or clearly feature-gated;
- native verifier is labeled as reference checking, not ZK;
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
Phase 4: Proof interface and backend integration
Phase 5: Opening adapter and verified-pool lifecycle
Phase 6: Client/prover workflow
Phase 7: Evaluation harness and metrics
Phase 8: Paper-artifact hardening
```

The phases are ordered by dependency risk. Primitives and statement correctness
come before backend work. Opening/client work comes after admission is stable.
Evaluation comes after the system can run end to end.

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

## 8. Phase 4: Proof Interface and Backend Integration

### Goal

Make proof verification a clean boundary over the frozen statement.

### Design Note

Create:

```text
docs/design/phase-4-proof-backends.md
```

The design note should freeze:

- `LeafVerifier` trait;
- verification report shape;
- backend manifest schema;
- stub/native/SP1/RISC Zero feature flags;
- verifier key and program hash recording.

### Work Units

- Update `ghostpool-proof` to consume `LeafPublicInputs` from primitives.
- Add `ProofBackendManifest`.
- Keep `StubBackend` only for tests and local fixtures.
- Add a native verification backend over `ghostpool-statement`.
- Add SP1 backend behind a feature flag.
- Add RISC Zero comparator backend behind a feature flag.
- Ensure proof errors are distinct from admission policy errors.

### Tests

- stub backend test fixture behavior;
- native backend accepts valid native statement;
- native backend rejects every required invalid statement class;
- backend manifest serialization;
- verifier key/program hash mismatch rejection where applicable.

### Review

Run Gate E.

### Exit Criteria

- mempool admission can call proof verification through one trait;
- backend trust mode is explicit in manifests and logs;
- stub usage cannot be mistaken for paper-grade verification.

## 9. Phase 5: Opening Adapter and Verified-Pool Lifecycle

### Goal

Model the post-admission opening boundary without pretending admission can
decrypt ciphertexts.

### Design Note

Create:

```text
docs/design/phase-5-opening.md
```

The design note should freeze:

- opening state machine;
- authenticated opening input/output;
- payload commitment recheck;
- expiry policy for unopened ciphertexts;
- pool behavior across replacement, confirmation, and reorg.

### Work Units

- Add `ghostpool-opening`.
- Implement opening states:
  - `AdmittedPreDecryption`;
  - `OpenedValid`;
  - `OpenedInvalidPayloadCommitment`;
  - `OpenedInvalidCiphertext`;
  - `ExpiredUnopened`.
- Store opening state in verified pool entries.
- Add APIs for applying opening results.
- Preserve replacement semantics for same nullifier.
- Preserve confirmed-nullifier retention and reorg behavior.

### Tests

- valid opening transitions to `OpenedValid`;
- invalid payload commitment is isolated from admission failure;
- invalid ciphertext is recorded distinctly;
- unopened expiry works;
- replacement preserves or resets state according to the design note;
- chain confirmation removes or marks the nullifier as specified;
- reorg unmarks reverted confirmations.

### Review

Run Gate F opening subset and a state-machine review.

### Exit Criteria

- opening behavior is explicit and test-covered;
- admission and opening failures are not conflated;
- paper claims can distinguish pre-decryption and post-decryption guarantees.

## 10. Phase 6: Client/Prover Workflow

### Goal

Reintroduce client/prover functionality as a private-witness producer and
envelope constructor, not as a validator dependency.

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
- envelope construction flow;
- proof generation boundary.

### Work Units

- Reintroduce `ghostpool-client` as an active crate.
- Add client-side private witness fetching.
- Add envelope construction from:
  - signed EIP-1559 transaction;
  - chain anchor;
  - account proof witness;
  - encryption adapter;
  - proof backend/prover.
- Add a local-only witness path for privacy-preserving experiments.
- Add explicit warnings or types around remote witness provider leakage.
- Ensure `ghostpool-validator` does not depend on `ghostpool-client`.

### Tests

- client builds a valid envelope consumed by admission;
- exact-block witness query uses the requested anchor;
- wrong witness block is rejected by statement verification;
- remote witness provider mode is explicit;
- validator crate dependency graph excludes client.

### Review

Run Gate B again and a client privacy review.

### Exit Criteria

- end-to-end local flow exists from transaction to admitted envelope;
- privacy boundary is visible in crate graph and docs;
- client code does not pollute validator-side API.

## 11. Phase 7: Evaluation Harness and Metrics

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
- replay trace format.

### Work Units

- Add structured metrics around:
  - admission latency;
  - proof verification latency;
  - native statement checking latency;
  - pool insert/replacement latency;
  - chain-event pruning latency;
  - opening latency;
  - memory footprint where practical.
- Add Criterion microbenchmarks for pure components.
- Add Tokio/HTTP load harness for validator RPC.
- Add replay workload format.
- Add hot-account conflict workload.
- Add valid-proof/bad-ciphertext workload.
- Write reproducible artifact outputs with manifests.

### Tests

- benchmark harness builds;
- metrics schema snapshots;
- artifact writer test;
- sample replay workload test;
- load harness smoke test.

### Review

Run Gate F fully.

### Exit Criteria

- one command can generate a minimal reproducible artifact bundle;
- each artifact records code revision, feature flags, backend manifest, and
  environment metadata;
- workloads map directly to paper claims.

## 12. Phase 8: Paper-Artifact Hardening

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
- Add paper evaluation scripts.
- Add CI checks where practical.
- Remove dead compatibility code from the active workspace.
- Ensure archived code is clearly labeled as non-active.

### Tests

- full workspace test suite;
- backend feature test matrix where practical;
- artifact script dry run;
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
- repository can be handed to a reviewer without relying on private context;
- remaining limitations are explicit and defensible.

## 13. Cross-Phase Work Queue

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

## 14. Suggested Phase Design Template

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

## 15. Default Verification Commands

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

## 16. Immediate Next Step

Start with Phase 0 and Phase 1:

1. checkpoint the current boundary cleanup;
2. create `docs/design/phase-1-primitives.md`;
3. run Gate A on the proposed primitive API;
4. implement primitives and canonical encoding;
5. add vectors before migrating downstream crates.

Do not start chain, admission, crypto, or proof backend work until the primitive
objects and commitment encodings are stable enough to serve as the dependency
surface for the rest of the repository.
