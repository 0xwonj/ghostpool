# Phase 4R: Proof, Verifier, and Prover Boundary Refactor

Date: 2026-05-11

Status: implementation note for the completed pre-SP1/RISC Zero refactor. This
work is closed and is the baseline for real SP1 or RISC Zero SDK verifier
integration.

Primary references:

- [`../implementation-master-plan.md`](../implementation-master-plan.md)
- [`../rust-architecture.md`](../rust-architecture.md)
- [`../protocol-spec.md`](../protocol-spec.md)
- [`phase-4-proof-backends.md`](./phase-4-proof-backends.md)

## Goal

Phase 4R turns the former monolithic proof crate into explicit long-term
proof-system boundaries before real backend SDKs are introduced.

The refactor has three purposes:

- remove legacy or compatibility-shaped proof names before they become stable
  API;
- keep validator and mempool code dependent on verifier ports, not concrete
  backend adapters or prover code;
- prepare SP1, RISC Zero, native reference checking, and future custom circuits
  to be pluggable without pulling prover SDKs or witness code into admission.

## Non-Goals

Phase 4R does not implement real SP1 proof verification, RISC Zero receipt
verification, guest programs, local proving, remote proving, opening lifecycle,
client witness fetching, or evaluation harnesses.

Fail-closed SP1 and RISC Zero skeleton behavior remains fail-closed after this
refactor. Admission-eligible SP1/RISC Zero manifests remain Phase 4B work.

## Current Code Facts

Before 4R, the proof crate owned four separate concerns:

- backend-neutral manifest and protocol binding metadata;
- the `LeafVerifier` trait, verification errors, and `ProofReport`;
- concrete or skeleton verifier implementations;
- fixture proof generation helpers on verifier types.

That shape was acceptable for Phase 4A, but it is the wrong foundation for
real SDK integrations. It makes it too easy for verifier code, prover helpers,
fixtures, and backend dependencies to grow together.

One boundary should not move in 4R: `LeafProof` and `LeafPublicInputs` remain in
`ghostpool-primitives`. `TxEnvelope` owns a `LeafProof`, and
`LeafPublicInputs` is built directly from envelope protocol fields. Moving
those types into a proof crate would either create a dependency cycle or force a
larger protocol-type split. The proof-system split should respect that current
base-layer shape.

## Target Crate Graph

```text
ghostpool-primitives
ghostpool-crypto        -> primitives
ghostpool-statement     -> primitives, crypto

ghostpool-proof-types   -> primitives
ghostpool-verifier      -> primitives, proof-types
ghostpool-verifier-backends
                         -> primitives, proof-types, verifier
                         -> optional statement/crypto
                         -> optional SP1/RISC Zero verifier SDKs

ghostpool-prover        -> primitives, proof-types
ghostpool-prover-backends
                         -> prover, proof-types, statement, crypto
                         -> optional SP1/RISC Zero prover SDKs

ghostpool-mempool       -> primitives, chain, verifier
ghostpool-validator     -> primitives, chain, mempool, verifier,
                            verifier-backends
ghostpool-client        -> primitives, crypto, statement, prover,
                            prover-backends, chain/witness provider
```

Forbidden dependencies:

- `mempool -> verifier-backends`;
- `mempool -> prover`;
- `validator -> prover`;
- `verifier -> verifier-backends`;
- `proof-types -> verifier`, `prover`, `statement`, `crypto`, or SDK crates;
- backend SDK types in `LeafVerifier`, `ProofBackendManifest`, `LeafProof`, or
  `LeafPublicInputs`.

## Crate Responsibilities

### `ghostpool-primitives`

Owns protocol wire types and commitment helpers:

- `TxEnvelope`;
- `LeafProof`;
- `LeafPublicInputs`;
- `ProtocolHash`;
- `ProtocolBinding`;
- commitments, anchors, metadata, nullifiers, and canonical encoding.

`ProtocolBinding.verifier_key_hash` should be renamed to
`proof_binding_hash`. The field is no longer specifically a verifier key; in
the manifest-bound design it carries the proof-backend protocol manifest hash.

`default_protocol_hash()` should leave the production-facing primitive API. It
may remain only as a fixture/vector helper behind `test-utils`, or move to a
fixture helper crate.

`leaf_public_input_encoding_hash()` should move to primitives because it hashes
the primitive public-input schema. `ghostpool-proof-types` may re-export it if
that keeps manifest construction ergonomic.

### `ghostpool-proof-types`

Owns backend-neutral proof-system metadata:

- `ProofBackendManifest`;
- proof-system/backend kind and proof mode enums;
- `ProgramIdentity`;
- `VerifierIdentity`;
- `SecurityProfile`;
- `TrustedSetupKind`;
- `RemoteProverProfile`;
- manifest hashing and common invariant validation;
- shared SP1/RISC Zero journal/public-output schema helpers that both prover
  and verifier backends must use.

This crate must have no async runtime, SDK, statement checker, private witness,
mempool, validator, verifier-backend, or prover-backend dependency.

Manifest hash stability is a hard acceptance gate. Moving code between crates
must not change canonical manifest bytes or protocol hashes unless the schema or
domain separator is intentionally bumped.

### `ghostpool-verifier`

Owns the verifier port consumed by mempool and validator:

```rust
#[async_trait::async_trait]
pub trait LeafVerifier: Send + Sync {
    fn manifest(&self) -> &ProofBackendManifest;

    fn protocol_hash(&self) -> ProtocolHash {
        self.manifest().protocol_hash()
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport>;
}
```

Also owns:

- `VerifyError` and `VerifyResult`;
- `ProofReport`;
- `PrivacyProfile`;
- report consistency helpers used by admission tests.

It must not own concrete backend implementations, fixture proof generation, SDK
types, local proving, remote proving, or witness fetching.

### `ghostpool-verifier-backends`

Owns verifier adapters:

- `InsecureFixtureVerifier`, replacing `StubBackend`, behind `test-utils`;
- `NativeReferenceVerifier`, replacing the native reference backend name,
  behind `native-reference`;
- `Sp1Verifier`, fail-closed in 4R and real verifier-backed in 4B;
- `Risc0Verifier`, fail-closed in 4R and real receipt-backed in 4B.

The crate has `default = []`. Recommended features:

```toml
[features]
default = []
test-utils = []
native-reference = ["dep:ghostpool-crypto", "dep:ghostpool-statement"]
sp1 = []
risc0 = []
```

When Phase 4B adds real SDKs, `sp1` and `risc0` should enable verifier-only SDK
dependencies, not prover SDKs, guest build tooling, remote-prover clients, or
benchmark-only dependencies.

Fixture proof construction must not live on verifier types. If tests need a
deterministic fake proof, expose it under an explicit test utility module such
as `ghostpool_verifier_backends::fixtures::make_insecure_leaf_proof`.

Native witness encoding should move out of the verifier type. The shared codec
belongs in `ghostpool-statement` or another witness-codec module used by both
native reference proving and verification.

The current `CustomVerifier` placeholder should be deleted. Keep custom backend
manifest variants, but custom verifier implementations should live in external
adapter crates or a real plugin boundary.

### `ghostpool-prover`

Owns the prover port and prover-side request/report types:

```rust
#[async_trait::async_trait]
pub trait LeafProver<Witness>: Send + Sync
where
    Witness: Send + 'static,
{
    fn manifest(&self) -> &ProofBackendManifest;

    async fn prove(
        &self,
        request: LeafProvingRequest<Witness>,
    ) -> ProverResult<LeafProvingOutput>;
}
```

The core request/output types should express:

- selected backend manifest;
- expected `LeafPublicInputs`;
- native `LeafWitness`, remote witness handle, or backend-specific witness
  request chosen by the concrete prover host;
- produced `LeafProof`;
- prover report, timing, artifact IDs, and witness-disclosure facts.

The crate does not own the concrete witness model. It must not depend on
validator, mempool, verifier backends, statement checkers, crypto crates, or
SDKs. Concrete prover-backend crates may depend on witness-bearing statement and
crypto crates.

### `ghostpool-prover-backends`

This is the future backend adapter crate for proving hosts:

- SP1 proving host;
- RISC Zero proving host;
- remote prover clients;
- guest artifact production and manifest generation;
- fixture/native reference proving helpers if they are needed outside tests.

4R should reserve this boundary in docs. Creating an empty workspace crate is
not required until a real backend implementation or shared proving helper exists.

## Naming Decisions

Use final names during 4R. Do not keep compatibility aliases.

| Current | 4R target |
| --- | --- |
| `ghostpool-proof` | deleted after split |
| `ProofBackendManifest` | keep |
| `BackendKind` | `ProofBackendKind` |
| `StubBackend` | `InsecureFixtureVerifier` |
| `NativeVerifier` | `NativeReferenceVerifier` |
| `backend-sp1` feature | `sp1` on `ghostpool-verifier-backends`; `verifier-sp1` on validator |
| `backend-risc0` feature | `risc0` on `ghostpool-verifier-backends`; `verifier-risc0` on validator |
| `insecure-stub` feature | remove; use one explicit `test-utils`/fixture gate |
| `ProtocolBinding.verifier_key_hash` | `ProtocolBinding.proof_binding_hash` |

Validator configuration should not keep serde aliases for old backend or feature
names. The point of 4R is to remove migration-shaped API before it hardens.

## Runtime Policy

Cargo features make code available. They are not the security boundary.

Admission policy must continue to reject:

- fixture proofs outside explicit local test configuration;
- native reference proofs as production admission evidence;
- RISC Zero fake/dev receipts;
- any manifest whose common invariants fail;
- any proof report whose backend kind, proof mode, manifest hash, protocol hash,
  public-input hash, proof size, or privacy profile does not match the
  configured verifier.

Production-shaped validator builds must not compile prover SDKs by default.
Even `--all-features` builds must rely on runtime manifest policy to reject
fixture/native/dev modes.

## Implementation Order

1. Add regression tests or golden assertions for manifest hashes, protocol
   hashes, journal encodings, admission check order, and validator fail-closed
   backend selection.
2. Create `ghostpool-proof-types` and move manifest metadata without changing
   production binding semantics.
3. Create `ghostpool-verifier` and move `LeafVerifier`, `VerifyError`,
   `VerifyResult`, `ProofReport`, and `PrivacyProfile`.
4. Create `ghostpool-verifier-backends` and move fixture, native reference, SP1,
   and RISC Zero adapters behind final feature names.
5. Create `ghostpool-prover` with minimal prover traits and request/report
   types, but no concrete SP1/RISC Zero proving implementation.
6. Update mempool to depend on `ghostpool-verifier` only.
7. Update validator to depend on `ghostpool-verifier` and optional
   `ghostpool-verifier-backends` features.
8. Move fixture proof builders off verifier types and behind explicit test
   utilities.
9. Gate or move `default_protocol_hash()` so non-test production code cannot
   import it casually.
10. Rename `ProtocolBinding.verifier_key_hash` to `proof_binding_hash` and
    update spec, tests, and manifest binding code without changing hash bytes.
11. Delete the old `ghostpool-proof` package and all compatibility aliases.
12. Run the 4R verification matrix and update closure evidence.

## Verification Matrix

Required commands:

```bash
cargo fmt --check
cargo metadata --no-deps --format-version 1
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-targets
cargo check -p ghostpool-validator --no-default-features --bin ghostpool
cargo check -p ghostpool-validator --no-default-features --features reth --bin ghostpool
cargo check -p ghostpool-validator --no-default-features --features reth,verifier-sp1 --bin ghostpool
cargo check -p ghostpool-validator --no-default-features --features reth,verifier-risc0 --bin ghostpool
cargo check -p ghostpool-validator --no-default-features --features mock --bin ghostpool
```

Static drift checks:

```bash
rg "ghostpool-proof([^[:alnum:]_-]|$)|ghostpool_proof([^[:alnum:]_]|$)" Cargo.toml crates docs --glob '!docs/archive/**'
rg "StubBackend|insecure-stub|backend-sp1|backend-risc0" Cargo.toml crates docs --glob '!docs/archive/**'
rg "default_protocol_hash\\(" crates docs --glob '!docs/archive/**'
rg "verifier_key_hash" crates docs --glob '!docs/archive/**'
rg "make_leaf_proof" crates/verifier crates/verifier-backends crates/mempool crates/validator
```

The expected result is not necessarily zero matches in all docs, but every match
outside archives must be either current closure evidence, a deliberate fixture
test, or part of this 4R migration record.

## Closure Evidence

Recorded on 2026-05-11:

| Command | Result | Notes |
| --- | --- | --- |
| `cargo fmt --check` | Pass | Formatting clean after 4R. |
| `cargo metadata --no-deps --format-version 1` | Pass | Workspace has `ghostpool-proof-types`, `ghostpool-verifier`, `ghostpool-verifier-backends`, and `ghostpool-prover`; the old proof facade is gone. |
| `cargo check --workspace --all-targets` | Pass | Default feature workspace check passed. |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | Pass | All-feature lint gate passed. |
| `cargo check -p ghostpool-validator --no-default-features --bin ghostpool` | Pass | Validator compiles without fixture or verifier-backend features. |
| `cargo check -p ghostpool-validator --no-default-features --features reth --bin ghostpool` | Pass | Reth validator binary compiles without fixture mode. |
| `cargo check -p ghostpool-validator --no-default-features --features reth,verifier-sp1 --bin ghostpool` | Pass | SP1 verifier feature compiles without `mock`. |
| `cargo check -p ghostpool-validator --no-default-features --features reth,verifier-risc0 --bin ghostpool` | Pass | RISC Zero verifier feature compiles without `mock`. |
| `cargo check -p ghostpool-validator --no-default-features --features mock --bin ghostpool` | Pass | Local fixture mode remains explicit. |
| `cargo check -p ghostpool-verifier-backends --features native-reference,sp1,risc0 --all-targets` | Pass | Backend feature union compiles. |
| `cargo test -p ghostpool-proof-types --lib` | Pass | Manifest invariant tests passed, including SP1/RISC Zero mode-specific parameter validation. |
| `cargo test -p ghostpool-verifier-backends --features native-reference,sp1,risc0 --lib` | Pass | Fixture, native reference, SP1 journal, RISC Zero journal, and fail-closed skeleton tests passed. |
| `cargo test -p ghostpool-validator --no-default-features --features verifier-sp1 --lib` | Pass | SP1 backend factory rejects a fixture manifest. |
| `cargo test -p ghostpool-chain --features reth --all-targets` | Pass | Reth feature build/tests passed. |
| `cargo test --workspace --all-targets` | Environment-blocked full run | All non-RPC tests passed; validator `e2e_rpc` failed only while binding localhost sockets in the sandbox. |
| `cargo test -p ghostpool-validator --test e2e_rpc` | Pass with socket permission | RPC e2e passed when localhost sockets were allowed. |
| `cargo test --workspace --all-features --all-targets` | Environment-blocked full run | All non-RPC all-feature tests passed; validator `e2e_rpc` hit the same socket denial. |
| `cargo test -p ghostpool-validator --all-features --test e2e_rpc` | Pass with socket permission | All-feature RPC e2e passed when localhost sockets were allowed. |
| Static drift checks above | Pass with expected migration-record matches | No active old proof facade, old feature names, old backend names, or verifier proof-generation helpers remain in crates/Cargo/README. |

Final multi-lens review resolved the medium findings by adding SP1/RISC Zero
mode-specific manifest parameter checks, compiled verifier-identity checks in
SP1/RISC Zero constructors, a generic witness parameter on the prover port, and
documentation status notes for older future-facing research drafts.

## Acceptance Criteria

- standalone `ghostpool-proof` no longer exists as an active workspace crate or
  re-export facade.
- `ghostpool-mempool` depends on `ghostpool-verifier`, not verifier backends,
  prover crates, `ghostpool-statement`, `ghostpool-crypto`, or SDK crates.
- `ghostpool-validator` depends on verifier backends but not prover or
  prover-backend crates.
- `ghostpool-proof-types` has no async, SDK, statement, crypto, mempool,
  validator, verifier-backend, or prover-backend dependency.
- `ghostpool-prover` has no statement, crypto, SDK, mempool, validator, or
  verifier-backend dependency.
- `ghostpool-prover` exists as the prover port crate, but concrete SP1/RISC
  Zero proving hosts remain outside 4R.
- `LeafProof` and `LeafPublicInputs` remain protocol wire types in
  `ghostpool-primitives`.
- Production admission still recomputes `tx_commit` and proof public inputs from
  the configured verifier manifest-derived protocol hash.
- No production path imports `default_protocol_hash()`.
- No verifier production API exposes proof-generation helpers.
- Fixture/native/dev/fake modes are unavailable or rejected outside explicit
  local test policy.
- SP1/RISC Zero skeletons remain fail-closed until 4B real verifier wiring.
- Existing production protocol and public-input hashes remain byte-identical
  unless a documented schema/domain bump is intentionally made. 4R
  intentionally renamed the insecure fixture proof serialization ID and verifier
  identity, so fixture-only manifest/protocol hashes may change; fixture
  manifests are not production admissible.
