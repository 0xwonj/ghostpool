# Phase 5R: Hash, Commitment Suite, and Crypto Boundary Refactor

Date: 2026-05-12

Status: closed. Phase 5R landed after the Phase 5 opening lifecycle boundary
and before Phase 6 client/prover workflow expands the public API surface.

Primary references:

- [`../implementation-master-plan.md`](../implementation-master-plan.md)
- [`../protocol-spec.md`](../protocol-spec.md)
- [`../rust-architecture.md`](../rust-architecture.md)
- [`phase-3-crypto-statement.md`](./phase-3-crypto-statement.md)
- [`phase-4r-proof-verifier-prover-boundary.md`](./phase-4r-proof-verifier-prover-boundary.md)
- [`phase-5-opening.md`](./phase-5-opening.md)

## Goal

Phase 5R cleans up the hash and crypto architecture before more prover-facing
code depends on it.

The current code still mixes four different concepts:

```text
Ethereum consensus/application hashes
GhostPool-owned public commitments
slot hash-to-curve nullifier derivation
host-side proof/backend manifest fingerprints
```

Those must become explicit boundaries. The refactor should leave the active
Rust API shaped like the protocol, not like the historical order in which the
prototype was built.

The main invariant is:

```text
Every hash has one owner, one semantic category, and one reason for being
Keccak, SHA-256, or suite-selected. No protocol-owned commitment calculation
remains in primitives or crypto.
```

This is not a protocol version bump. All active v1 domain separators and
protocol version values remain v1 after the refactor. There are no external
consumers to preserve, so legacy wrappers, deprecated aliases, compatibility
re-exports, and old module shapes should be deleted instead of carried forward.

## Non-Goals

Phase 5R does not implement:

- Poseidon2, Rescue, Plonky3, or any new zk-friendly hash;
- a protocol v2, v2 domain separators, or migration compatibility;
- a generic configurable Ethereum hash;
- a new proof backend, prover workflow, guest program, or circuit;
- manifest schema expansion beyond the fields needed to bind the active v1
  suite choices;
- changes to Ethereum consensus semantics, account proof verification rules, or
  transaction hashing.

Future Poseidon2 or Plonky3 work should be possible after this phase, but no
unused placeholder implementation should be added now.

## Pre-Refactor Code Gaps

- `ghostpool-primitives` owns hardcoded Keccak commitment functions even though
  primitives should own protocol data and canonical encoding only.
- `LeafPublicInputs::hash()` hardcodes Keccak inside primitives, forcing proof,
  verifier, prover, and mempool code to depend on an implicit hash policy.
- `ProtocolBinding.hash_suite_id` exists as bytes, but there is no real suite
  abstraction behind it.
- `ghostpool-crypto` derives `NullifierIndex` by calling primitive Keccak
  helpers, which couples secret-bearing nullifier math to public commitment
  hashing.
- `AdmissionDomainId` lives in `crypto`, although it is public protocol/domain
  configuration and belongs with primitives.
- Ethereum-required Keccak calls are not always visually distinguished from
  GhostPool-owned hash choices.
- Manifest fingerprints are host-side backend identifiers, but their role is
  easy to confuse with wire commitment hashes.
- Existing architecture docs still describe commitments as primitive helpers;
  those docs must be updated with the new boundaries.

## Target Hash Taxonomy

### Ethereum Hash

Ethereum hashes are not suite-selected.

They are always Ethereum Keccak because Ethereum semantics require it:

- Ethereum transaction signing/hash semantics;
- address derivation from secp256k1 public keys;
- MPT/account trie keys;
- account proof verification inputs.

These helpers must not live in `ghostpool-commitments`. If raw `keccak256`
calls remain unclear, introduce narrowly named semantic helpers near the owning
Ethereum code, such as `ethereum_account_trie_key(address)` or
`ethereum_address_from_secp256k1_pubkey(point)`.

The purpose of such helpers is clarity, not configurability.

### Commitment Suite

`CommitmentSuite` owns GhostPool-controlled public commitments:

- `payload_commitment`;
- `public_meta_commitment`;
- `ciphertext_commitment`;
- `tx_commit`;
- `nullifier_index_from_sec1_gamma`;
- `leaf_public_inputs_hash`;
- `leaf_public_input_encoding_hash`;
- `protocol_hash`.

The active v1 implementation is `Keccak256WireV1`, identified by the existing
suite ID:

```text
keccak256-wire/v1
```

This suite should keep the existing v1 domain separators and byte outputs.
The Rust API should be suite-shaped now, but it should not include unused
Poseidon2 code or fake multi-suite compatibility.

### Nullifier H2C Suite

`NullifierH2cSuite` owns slot-to-curve derivation:

```text
slot -> secp256k1 base point
Gamma = sk * base point
```

The active v1 implementation is the current RFC 9380 secp256k1
`ExpandMsgXmd<Sha256>` suite. It remains separate from `CommitmentSuite`
because it is elliptic-curve nullifier derivation, not public commitment
hashing.

The suite ID should be protocol-bound because the statement verifies the
nullifier relation. A recommended identifier is:

```text
secp256k1-rfc9380-xmd-sha256/v1
```

Keep the existing H2C DST/domain bytes unless there is an intentional spec
change. This phase is a boundary refactor, not a cryptographic transcript bump.

### DLEQ Fiat-Shamir

DLEQ Fiat-Shamir hashing remains in `ghostpool-crypto`.

It is host/plaintext compatibility crypto, not `CommitmentSuite` output. It
uses the explicitly selected `NullifierH2cSuite`, binds that suite ID into the
Fiat-Shamir transcript, and should stay typed, domain-separated, and covered by
tamper tests.

Do not make DLEQ depend on `ghostpool-commitments`.

### Manifest Fingerprint

Manifest hashing is a host-side proof/backend fingerprint. It may continue to
use Keccak for v1.

It does not belong in `CommitmentSuite`, because it fingerprints
proof-type-local manifest structure. Its output is still protocol-bound through
`proof_binding_hash`, which is included in `protocol_hash`.

## Target Crate Graph

Add one new workspace crate:

```text
ghostpool-commitments
```

Target dependency shape:

```text
ghostpool-primitives
  -> protocol data, canonical encoding, suite ID newtypes, protocol binding

ghostpool-commitments
  -> primitives
  -> public commitment suite implementations

ghostpool-crypto
  -> primitives
  -> secp256k1, H2C, Gamma derivation, DLEQ, Ethereum address derivation

ghostpool-statement
  -> primitives, commitments, crypto
  -> native reference relation

ghostpool-proof-types
  -> primitives, commitments
  -> backend manifests and manifest fingerprints

ghostpool-verifier / ghostpool-prover
  -> primitives, commitments, proof-types
  -> report public-input hashes through the selected commitment suite

ghostpool-opening
  -> primitives, commitments
  -> opening context and payload commitment recheck

ghostpool-mempool
  -> primitives, commitments, proof-types, verifier, chain, opening

ghostpool-validator
  -> concrete wiring only
```

Forbidden dependencies:

- `primitives -> commitments`, `crypto`, `statement`, proof crates, mempool, or
  validator;
- `commitments -> crypto`, proof crates, mempool, validator, or backend SDKs;
- `crypto -> commitments`;
- `proof-types -> verifier`, `prover`, `statement`, `crypto`, mempool,
  validator, or SDK crates;
- `mempool -> statement`, prover, prover backends, or verifier backends;
- validator-side code depending on witness fetching or prover crates.

## Crate Responsibilities

### `ghostpool-primitives`

Owns protocol data, canonical encoding, and typed identifiers.

Should own:

- `TxEnvelope`;
- `PublicMeta`;
- `EncryptionHeader`;
- `ChainAnchor`;
- `LeafPublicInputs`;
- digest newtypes such as `PayloadCommitment`, `TxCommit`, `ProtocolHash`, and
  `NullifierIndex`;
- `AdmissionDomainId`;
- `ProtocolBinding`;
- `CommitmentSuiteId`;
- `NullifierH2cSuiteId`;
- canonical encoding helpers.

Must not own:

- hash implementations;
- commitment computation functions;
- `LeafPublicInputs::hash()`;
- nullifier H2C or DLEQ crypto;
- Ethereum account proof logic;
- async, RPC, SDK, validator, mempool, or proof-backend code.

`ProtocolBinding` should bind both the public commitment suite and the
nullifier H2C suite:

```rust
pub struct ProtocolBinding {
    pub statement_id: Bytes,
    pub encoding_id: Bytes,
    pub commitment_suite_id: CommitmentSuiteId,
    pub nullifier_h2c_suite_id: NullifierH2cSuiteId,
    pub proof_binding_hash: B256,
    pub fork_ruleset_id: Bytes,
    pub admission_domain_id: AdmissionDomainId,
}
```

The exact field names may follow existing style, but bytes named only
`hash_suite_id` should not survive if they ambiguously mean only commitments.

### `ghostpool-commitments`

Owns GhostPool-owned public commitment calculations.

Suggested modules:

```text
error.rs
suite.rs
keccak.rs
builder.rs
lib.rs
```

Suggested public API:

```rust
pub type CommitmentResult<T> = Result<T, CommitmentError>;

pub trait CommitmentSuite {
    fn id(&self) -> CommitmentSuiteId;
    fn payload_commitment(&self, chain_id: u64, protocol_version: u8, payload: &[u8])
        -> PayloadCommitment;
    fn public_meta_commitment(&self, meta: &PublicMeta) -> PublicMetaCommitment;
    fn ciphertext_commitment(&self, input: CiphertextCommitmentInput<'_>)
        -> CiphertextCommitment;
    fn tx_commit(&self, input: TxCommitInput<'_>) -> TxCommit;
    fn nullifier_index_from_sec1_gamma(&self, gamma: &[u8; 33]) -> NullifierIndex;
    fn leaf_public_input_encoding_hash(&self) -> B256;
    fn leaf_public_inputs_hash(&self, inputs: &LeafPublicInputs) -> B256;
    fn protocol_hash(&self, binding: &ProtocolBinding) -> ProtocolHash;
}

pub struct Keccak256WireV1;
pub enum ResolvedCommitmentSuite {
    Keccak256WireV1(Keccak256WireV1),
}
```

Use small input structs instead of very long argument lists where that improves
readability and avoids argument-order mistakes. Keep these structs borrowed and
allocation-free.

This crate should expose default v1 constants and constructors, but not
deprecated wrappers matching the old `primitives::compute_*` names.

### `ghostpool-crypto`

Owns cryptographic algorithms that are not public commitment calculations.

Should own:

- `SigningScalar`;
- `SlotId`;
- `SlotBase`;
- `SlotNullifierGamma`;
- `CompressedSec1Point`;
- `NullifierH2cSuite` and the v1 RFC 9380 secp256k1 XMD:SHA-256
  implementation;
- `encode_slot`;
- `hash_slot_to_base` or suite-shaped replacement;
- `derive_gamma`;
- DLEQ proofs and verification;
- Ethereum address derivation from secp256k1 public keys.

Must not own:

- `AdmissionDomainId`;
- `NullifierIndex` computation;
- public commitment hashes;
- manifest hashes;
- statement validity rules.

`derive_nullifier_index` should be deleted. Callers should derive `Gamma` in
`crypto`, obtain compressed SEC1 bytes from `SlotNullifierGamma`, and compute
the public nullifier index through `CommitmentSuite`.

### `ghostpool-proof-types`

Owns backend-neutral proof metadata and manifest fingerprints.

This crate should:

- use `CommitmentSuiteId` and `NullifierH2cSuiteId` from primitives;
- validate that manifest-declared suite IDs match supported active v1 IDs;
- compute or expose `protocol_hash` through `ghostpool-commitments`;
- keep manifest fingerprint hashing local, typed, and host-side;
- keep SDK and verifier/prover dependencies out.

### `ghostpool-statement`

Owns the native reference relation.

The statement checker must:

- resolve the configured commitment suite from `ProtocolBinding`;
- resolve the configured nullifier H2C suite from `ProtocolBinding`;
- verify `protocol_hash`, payload/public-meta/ciphertext/tx commitments, and
  public input hash through `ghostpool-commitments`;
- verify slot-to-base and `Gamma` derivation through `ghostpool-crypto`;
- verify Ethereum account proof keys with Ethereum Keccak, not suite-selected
  hashing.

### `ghostpool-opening`

Opening must recompute payload commitment through the selected
`CommitmentSuite`, not through primitives.

`OpeningContext` should carry or receive the commitment suite ID because
opening can be used outside mempool admission. The envelope itself does not need
a suite field as long as protocol/manifest context selects the suite.

### `ghostpool-mempool` and `ghostpool-validator`

Mempool should obtain the active suite choices from the configured verifier
manifest/protocol binding. Validator remains assembly code and should not
perform commitment or cryptographic calculations except through the lower-level
crates.

RPC/test helpers should use the same suite APIs as production code. Do not add
test-only fallback hash helpers in primitives.

## Error Handling Conventions

All library crates use typed `thiserror` errors and local `Result` aliases.

Recommended additions:

```rust
pub enum CommitmentError {
    UnsupportedCommitmentSuite { suite_id: Bytes },
    ProtocolBindingMismatch { expected: B256, actual: B256 },
}

pub enum CryptoError {
    UnsupportedNullifierH2cSuite { suite_id: Bytes },
    HashToCurveFailed,
    IdentityPoint,
    InvalidScalar,
    InvalidSec1Encoding,
    DleqVerificationFailed,
    AddressMismatch,
}
```

Keep error sources where there is a lower-level source error. Do not convert
library errors into strings except for intentionally simple validation/policy
messages that already follow local crate convention.

`eyre` and `color-eyre` remain binary/CLI boundary tools only. Do not add
`anyhow`.

Unsupported suite IDs are typed errors at API boundaries. Do not silently fall
back to the default suite.

## Feature Policy

`ghostpool-commitments` should have:

```toml
[features]
default = []
test-utils = []
```

It should not enable zkVM SDKs, prover SDKs, async runtimes, RPC, Reth, or
validator features.

`ghostpool-crypto` should keep its current lean cryptographic dependency shape.
If suite helpers require optional test vectors, gate only the vectors or helper
generators behind `test-utils`.

Backend features must remain in backend crates. Adding a hash suite abstraction
must not pull backend SDKs into primitives, commitments, crypto, proof-types,
verifier, mempool, or validator core paths.

## Implementation Slices

### Slice 0: Design Freeze and Inventory

- Confirm every current `keccak256`, SHA-256 H2C, DLEQ transcript, and
  `compute_*` call site is classified into the taxonomy above.
- Record current golden outputs for all moved v1 commitment functions.
- Decide exact public type names before implementation starts.
- Update this document if the inventory reveals another hash category.

### Slice 1: Introduce Suite IDs in Primitives

- Move `AdmissionDomainId` from `crypto` to `primitives`.
- Add typed `CommitmentSuiteId` and `NullifierH2cSuiteId`.
- Update `ProtocolBinding` to bind both suite IDs.
- Remove ambiguous raw `hash_suite_id` naming from active APIs.
- Keep protocol version and all v1 domain strings unchanged.

### Slice 2: Add `ghostpool-commitments`

- Add the workspace crate and workspace dependency.
- Move all GhostPool-owned commitment/hash functions out of primitives.
- Implement `Keccak256WireV1` as the only active commitment suite.
- Replace long argument lists with typed input structs where useful.
- Add golden-vector tests proving outputs did not change.

### Slice 3: Refactor Crypto and Nullifier H2C

- Add `NullifierH2cSuite` boundary in `crypto`.
- Keep current RFC 9380 secp256k1 XMD:SHA-256 behavior as v1.
- Delete `derive_nullifier_index`.
- Update DLEQ and slot tests to import `AdmissionDomainId` from primitives.
- Ensure crypto does not depend on commitments.

### Slice 4: Update Statement and Proof Metadata

- Update native statement checks to resolve and use both suite abstractions.
- Update proof manifests to declare and validate both suite IDs.
- Keep manifest fingerprints host-side and Keccak v1.
- Update protocol hash calculation to include both suite IDs.
- Update all report public-input hashes to use `CommitmentSuite`.

### Slice 5: Update Opening, Mempool, Validator, and Tests

- Update opening payload rechecks to use `CommitmentSuite`.
- Update mempool admission and verified-pool rechecks to use the verifier
  manifest/protocol binding suite.
- Update validator RPC/test envelope builders to use the same suite APIs.
- Remove all imports of old primitive commitment functions.
- Delete compatibility wrappers and stale tests.

### Slice 6: Documentation and Architecture Cleanup

- Update `rust-architecture.md` and any affected phase docs so primitives no
  longer own commitment helpers.
- Update `protocol-spec.md` if suite IDs or protocol binding fields are
  currently underspecified.
- Update examples and comments to explain Ethereum Keccak versus
  suite-selected GhostPool commitments.

### Slice 7: Final Multi-Lens Review

Run several independent reviews after implementation:

- boundary review: crate graph and forbidden dependencies;
- cryptography review: suite IDs, domain separators, H2C/DLEQ transcript
  preservation, no accidental hash changes;
- zk-cost review: all zk-relevant hash operations are explicit and isolated;
- API review: no legacy wrappers, no ambiguous names, no stringly suite errors;
- test review: vectors cover moved functions and unsupported-suite failures;
- docs review: architecture/spec/design docs match the code.

## Workflow

Use the phase rhythm below for each implementation slice:

```text
plan -> implement -> review(agent) -> integrate findings -> continue
```

Recommended agent policy:

- planning/research agents may use GPT-5.5 high;
- final boundary, crypto, and multi-lens review agents should use GPT-5.5
  high or xhigh;
- research agents may be inserted before a slice if a call site or dependency
  boundary is unclear;
- implementation agents should receive disjoint write scopes;
- review agents should not share the same narrow lens.

Each slice should leave a short note in the implementation log or PR summary:

- files/crates changed;
- suite/hash category touched;
- tests run;
- unresolved risks.

Do not merge a slice that passes tests but leaves old primitive hash wrappers,
crypto-to-commitments dependency edges, or ambiguous suite naming.

## Tests and Acceptance Criteria

Required tests:

- commitment golden vectors for every moved v1 function;
- `leaf_public_inputs_hash` vector unchanged from current behavior;
- `protocol_hash` vector updated only by the intentional binding field shape;
- nullifier H2C vectors unchanged;
- DLEQ transcript tamper tests still pass;
- unsupported commitment suite ID rejects with typed error;
- unsupported nullifier H2C suite ID rejects with typed error;
- statement valid/invalid tests pass through suite APIs;
- manifest validation rejects mismatched suite IDs and public-input encoding
  hashes;
- opening payload commitment mismatch test uses the selected suite;
- mempool admission rejects commitment mismatches through the selected suite.

Required commands:

```text
cargo fmt --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
git diff --check
```

If full workspace tests are environment-blocked, record the blocker and run the
largest non-blocked crate subset. Do not treat blocked RPC/socket tests as
evidence for commitment or crypto correctness.

Exit criteria:

- no `primitives::compute_*` commitment functions remain;
- no `LeafPublicInputs::hash()` remains in primitives;
- no `crypto::derive_nullifier_index` remains;
- no compatibility re-exports preserve old imports;
- all GhostPool-owned public commitments flow through `ghostpool-commitments`;
- all slot H2C and DLEQ logic remains in `ghostpool-crypto`;
- all Ethereum Keccak use is visibly Ethereum-semantic;
- protocol v1 labels remain v1;
- docs and tests match the new crate boundaries.

## Closure Evidence

Implementation completed the planned slices with these final-state changes:

- added `ghostpool-commitments` as the owner of `CommitmentSuite`,
  `Keccak256WireV1`, public commitment hashing, protocol hashing, leaf public
  input hashing, and suite resolution errors;
- removed commitment/hash implementations from `ghostpool-primitives`;
- moved `AdmissionDomainId`, `CommitmentSuiteId`, and `NullifierH2cSuiteId`
  into primitives as protocol data;
- kept nullifier H2C, DLEQ Fiat-Shamir, and Ethereum address derivation in
  `ghostpool-crypto`;
- made DLEQ generation and verification take an explicit `NullifierH2cSuite`
  and bind its suite ID into the Fiat-Shamir transcript;
- removed production default-suite helper APIs so call sites must either resolve
  a declared suite ID or intentionally name the concrete v1 suite in fixtures;
- changed manifest/report paths to resolve public-input and protocol hashes
  through the manifest-declared commitment suite with typed errors instead of
  public panic paths;
- kept Ethereum Keccak use semantic and outside `ghostpool-commitments`;
- kept all active v1 domain labels as v1.

Final review findings were integrated:

- removed public default-suite leaf public-input hash wrappers from production
  call sites;
- added exact commitment vectors for payload, public metadata, ciphertext,
  transaction, nullifier index, protocol hash, public-input encoding hash, and
  public-input value hash;
- added exact RFC 9380 H2C/Gamma vector coverage;
- documented opening transcript hashes as host-side diagnostics, not public
  commitments;
- updated active protocol and phase docs from old `hash_suite_id` /
  `wire_hash_suite_id` wording to `commitment_suite_id` plus
  `nullifier_h2c_suite_id`.

Verification completed:

```text
cargo fmt --check
cargo check --workspace --all-targets
cargo check --workspace --all-targets --all-features
cargo test --workspace --all-targets
cargo test -p ghostpool-validator --test e2e_rpc
cargo test --workspace --all-targets --all-features
cargo test -p ghostpool-validator --test e2e_rpc --all-features
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy --workspace --all-targets --all-features -- -D warnings
git diff --check
```

The two full workspace test commands only failed inside the default sandbox
because `crates/validator/tests/e2e_rpc.rs` binds localhost sockets. The same
RPC e2e test target passed when rerun with socket permission, both with default
features and with all features.

## Assumptions

- Breaking Rust APIs is acceptable because there are no external consumers to
  preserve.
- Existing v1 Keccak commitment outputs are canonical unless a test explicitly
  documents a binding-field shape change.
- The active implementation supports only one commitment suite and one
  nullifier H2C suite after this phase.
- Future Poseidon2 or Plonky3 support should add real suite implementations,
  not revive generic hash helpers in primitives.
- Ethereum compatibility hashes are not optimization targets for GhostPool
  suite abstraction.
