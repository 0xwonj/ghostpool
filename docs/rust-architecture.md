# GhostPool Rust Architecture

Date: 2026-05-08

This document translates [`protocol-spec.md`](./protocol-spec.md)
into the target Rust architecture. It is a design document for implementation,
not a complete task list.

Only crates listed under "Workspace crates" are current workspace members.
Client and concrete prover-backend sections describe extension boundaries and
are not validator or mempool dependencies.

## 1. Architecture Goals

The implementation should optimize for:

- **protocol clarity:** wire objects match the spec and have test vectors;
- **privacy boundaries:** validator-side code cannot accidentally fetch private
  account witnesses;
- **determinism:** statement checking is pure and reproducible;
- **backend isolation:** SP1/RISC Zero/native/fixture proof backends are
  swappable behind verifier and prover ports;
- **testability:** most correctness tests run without async, network, or Reth;
- **evaluation quality:** all admission and proof paths expose structured
  metrics and backend manifests;
- **migration safety:** current crates remain useful while the protocol surface is
  introduced.

## 2. Crate Graph

Workspace crates:

```text
ghostpool-primitives
ghostpool-commitments
ghostpool-crypto
ghostpool-statement
ghostpool-proof-types
ghostpool-verifier
ghostpool-verifier-backends
ghostpool-prover
ghostpool-opening
ghostpool-chain
ghostpool-mempool
ghostpool-validator
```

Dependency direction:

```text
ghostpool-primitives
  <- ghostpool-commitments
  <- ghostpool-crypto
  <- ghostpool-statement
  <- ghostpool-proof-types
  <- ghostpool-verifier
  <- ghostpool-verifier-backends
  <- ghostpool-prover
  <- ghostpool-chain
  <- ghostpool-mempool
  <- ghostpool-validator
```

More precisely:

```text
ghostpool-primitives
  no internal GhostPool deps

ghostpool-commitments
  -> primitives

ghostpool-crypto
  -> primitives

ghostpool-statement
  -> primitives
  -> commitments
  -> crypto

ghostpool-proof-types
  -> primitives
  -> commitments

ghostpool-verifier
  -> primitives
  -> commitments
  -> proof-types

ghostpool-verifier-backends
  -> primitives
  -> commitments
  -> proof-types
  -> verifier
  -> statement       optional native-reference backend
  -> crypto          optional native-reference backend

ghostpool-prover
  -> primitives
  -> commitments
  -> proof-types

ghostpool-opening
  -> primitives
  -> commitments

ghostpool-chain
  -> primitives
  -> commitments     optional ethereum-plaintext adapter
  -> crypto          optional ethereum-plaintext adapter

ghostpool-mempool
  -> primitives
  -> commitments
  -> proof-types
  -> verifier
  -> chain
  -> opening

ghostpool-validator
  -> primitives
  -> commitments
  -> proof-types
  -> verifier
  -> verifier-backends feature-gated
  -> chain
  -> mempool
```

`validator` remains the assembly crate. It should not own protocol logic.
Client and concrete prover-backend packages are separate extension boundaries,
not current validator or mempool dependencies.

## 3. Crate Responsibilities

### 3.1 `ghostpool-primitives`

Pure protocol data, suite identifiers, protocol binding, and canonical
encoding.

Owns:

- `TxEnvelope`
- `PublicMeta`
- `EncryptionHeader`
- `ChainAnchor`
- `LeafPublicInputs`
- `ProtocolHash`
- `PayloadCommitment`
- `CiphertextCommitment`
- `PublicMetaCommitment`
- `TxCommit`
- `NullifierIndex`
- `AdmissionDomainId`
- `CommitmentSuiteId`
- `NullifierH2cSuiteId`
- `EncryptionBindingSuiteId`
- `ProtocolBinding`
- canonical wire encoding

`ProtocolBinding` includes the statement ID, encoding ID, commitment suite ID,
nullifier H2C suite ID, encryption binding suite ID, proof binding hash,
fork ruleset ID, and admission domain ID.

Must not own:

- commitment/hash implementations;
- implicit leaf-public-input hashing helpers;
- nullifier hash-to-curve or DLEQ logic;
- async code;
- Reth/RPC access;
- zkVM SDK dependencies;
- private witness fetching;
- proof backend verification code.

Design rules:

- Newtypes for protocol digests and indexes.
- Eagerly implement `Copy`, `Clone`, `Eq`, `PartialEq`, `Hash`, `Debug`,
  `Serialize`, and `Deserialize` where safe.
- Use typed constructors for validated objects.
- Avoid `Default` for security-sensitive objects unless the default is
  meaningful.
- Commitment suites use canonical spec encoding, not Serde.

Suggested modules:

```text
binding.rs
commitment.rs
encoding.rs
envelope.rs
meta.rs
nullifier.rs
proof.rs
```

### 3.2 `ghostpool-commitments`

GhostPool-owned public commitment suite implementations.

Owns:

- `CommitmentSuite`;
- active `Keccak256WireV1` implementation;
- payload, public metadata, ciphertext, transaction, public-input, nullifier
  index, and protocol hash calculations;
- commitment-suite resolution errors.

Does not own:

- Ethereum transaction/account/address hash semantics;
- secp256k1 hash-to-curve;
- DLEQ Fiat-Shamir transcripts;
- proof manifest fingerprints;
- backend SDKs, async, RPC, mempool, validator, or prover code.

The active suite ID remains:

```text
keccak256-wire/v1
```

Adding a future Poseidon2 or Plonky3-oriented suite should add a real
`CommitmentSuite` implementation here, not revive generic hash helpers in
`ghostpool-primitives`.

### 3.3 `ghostpool-crypto`

Cryptographic algorithms that are not wire-only primitives.

Owns:

- secp256k1 hash-to-curve wrapper;
- `NullifierH2cSuite` and active RFC 9380 secp256k1 XMD:SHA-256 v1 suite;
- slot key derivation:

  ```text
  Gamma = sk * H2C(admission_domain_id, chain_id, protocol_version, address, nonce)
  ```

- `DleqProof`;
- DLEQ proof generation and verification over an explicitly supplied
  `NullifierH2cSuite`;
- DLEQ Fiat-Shamir transcript hashing, including the selected
  `NullifierH2cSuiteId`;
- SEC1 compressed point validation;
- Ethereum address derivation from secp256k1 public keys;
- test vectors for H2C/Gamma derivation and DLEQ.

Does not own:

- pool storage;
- leaf statement validity;
- Ethereum account proof verification;
- Ethereum transaction/certificate adapter policy;
- public `NullifierIndex` commitment hashing;
- proof backend SDKs.

Important API split:

```rust
pub struct SlotId {
    pub admission_domain_id: AdmissionDomainId,
    pub chain_id: u64,
    pub protocol_version: u8,
    pub address: Address,
    pub nonce: u64,
}

pub struct SlotNullifierGamma(/* compressed SEC1 or affine point */);

pub trait NullifierH2cSuite {
    fn id(&self) -> NullifierH2cSuiteId;
    fn hash_slot_to_base(&self, slot: &SlotId) -> Result<SlotBase>;
}
```

The API should make it hard to pass `NullifierIndex` where `Gamma` is required.
`NullifierIndex = CommitmentSuite::nullifier_index_from_sec1_gamma(Gamma)` is
owned by `ghostpool-commitments`, not this crate.

### 3.4 `ghostpool-chain::ethereum::plaintext`

Feature-gated Ethereum plaintext DLEQ compatibility adapter.

Owns:

- signed EIP-1559 transaction decoding for the plaintext compatibility path;
- binding a public DLEQ certificate to transaction type, signing hash, recovered
  sender address, and nonce;
- checking local chain ID, protocol version, admission domain, commitment suite,
  and nullifier H2C suite;
- invoking `ghostpool-crypto` DLEQ verification;
- invoking `ghostpool-commitments` to derive `NullifierIndex` from compressed
  SEC1 `Gamma`;
- producing `ConfirmedNullifierArtifact::PlaintextDleq`.

Does not own:

- DLEQ math or H2C implementation;
- commitment-suite hash implementations;
- mempool confirmed-nullifier storage;
- validator RPC or node lifecycle;
- private witness fetching.

This is intentionally a module under `ghostpool-chain`, not a standalone crate.
It belongs to the Ethereum evidence extraction boundary and is enabled only by
the `ethereum-plaintext` feature.

### 3.5 `ghostpool-statement`

Pure native checker for the leaf relation. This crate is the reference
implementation of the proof statement.

Owns:

- `LeafWitness`
- `NativeStatementChecker`
- EIP-1559 parsing and signature checks;
- intrinsic gas computation;
- EIP-1186 account-proof verification;
- MPT proof verification interface/wrapper;
- code-hash, nonce, balance, and checked arithmetic checks;
- public metadata binding;
- protocol/config binding;
- nullifier relation check through `ghostpool-crypto`;
- encrypted-envelope binding with unsupported production suites fail-closed;
- deterministic JSON/binary test vectors.

Core trait:

```rust
pub trait NativeStatementChecker {
    fn check(
        &self,
        witness: &LeafWitness,
        inputs: &LeafPublicInputs,
    ) -> Result<(), StatementError>;
}
```

This crate should be mostly synchronous and deterministic. No network, no async,
no global state.

`LeafWitness` includes the exact EIP-2718 signed transaction bytes, the public
metadata opening, account proof witness, nullifier witness, and
`EncryptionBindingWitness`. The account proof nodes should use
`Vec<alloy_primitives::Bytes>` to match `alloy-trie::verify_proof`.

`StatementConfig` carries `admission_domain_id`, `chain_id`,
`protocol_version`, `protocol_binding`, the explicit fixture-binding test gate,
and parser/proof size limits. The checker derives the expected protocol hash
from `protocol_binding`, rejects admission-domain or suite binding mismatches,
and rejects mismatches between `StatementConfig` and `LeafPublicInputs` before
parsing private witness material.

Statement errors should be granular:

```rust
pub enum StatementError {
    InvalidTxEncoding,
    InvalidSignature,
    InvalidAccountProof,
    NonceMismatch,
    NonceOutOfRange,
    SenderHasCode,
    IntrinsicGasTooLow,
    FeeOrderInvalid,
    ArithmeticOverflow,
    InsufficientBalance,
    PublicMetaMismatch,
    NullifierMismatch,
    PayloadCommitmentMismatch,
    UnsupportedEncryptionBindingSuite,
    InvalidEncryptionWitness,
    EncryptionBindingMismatch,
    CiphertextCommitmentMismatch,
    TxCommitMismatch,
}
```

### 3.6 Proof, Verifier, and Prover Boundary

Proof-system code is split by dependency role instead of by backend name.

`ghostpool-primitives` keeps the protocol wire types: `TxEnvelope`,
`LeafProof`, `LeafPublicInputs`, `ProtocolHash`, and `ProtocolBinding`.

`ghostpool-proof-types` owns backend-neutral metadata:

- `ProofBackendManifest`;
- backend/proof-system kind and `ProofMode`;
- `ProgramIdentity` and `VerifierIdentity`;
- `SecurityProfile`, `TrustedSetupKind`, and `RemoteProverProfile`;
- manifest hashing and common invariant checks;
- shared backend public-output schema helpers.

`ghostpool-verifier` owns verifier ports and reports:

- `LeafVerifier`;
- `VerifyError` and `VerifyResult`;
- `ProofReport`;
- `PrivacyProfile`.

Recommended trait:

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
    ) -> Result<ProofReport, ProofError>;
}
```

`ProofReport` should include backend timing/metadata useful for metrics:

```rust
pub struct ProofReport {
    pub backend_kind: ProofBackendKind,
    pub proof_mode: ProofMode,
    pub manifest_hash: B256,
    pub protocol_hash: ProtocolHash,
    pub public_input_hash: B256,
    pub proof_size_bytes: usize,
    pub verifier_version: String,
    pub verification_time: Duration,
    pub privacy_profile: PrivacyProfile,
    pub warnings: Vec<String>,
}
```

`ghostpool-verifier-backends` owns concrete verifier adapters:

- `InsecureFixtureVerifier` behind explicit test utilities;
- `NativeReferenceVerifier` wrapping `ghostpool-statement`;
- `Sp1Verifier`;
- `Risc0Verifier`.

Fixture proof generation must not be a method on verifier types. Test fixtures
belong behind test utility modules, and real proving belongs behind prover
ports.

`ghostpool-prover` owns prover ports and request/report types. The port is
generic over witness input so concrete proving hosts can choose a native
`LeafWitness`, remote witness handle, or backend-specific request type.
Validator and mempool code must not depend on prover crates.

No fixture verifier should be enabled by default in release builds. Runtime
manifest policy must reject fixture, native-reference, dev, or fake proof modes
unless an explicit local/test policy opts in.

### 3.7 `ghostpool-chain`

Validator-side public chain anchor provider.

Owns:

- canonical block lookup;
- state-root lookup;
- base-fee lookup;
- current head;
- reorg/new-block event subscriptions;
- ordered confirmed-nullifier artifact transport.

Does not own validator-side address-dependent state queries for encrypted
admission.

Replace or deprecate validator-facing `StateProvider::account_state(address, ..)`
for active admission. Address-dependent account proof fetching belongs in
`ghostpool-client`.

Recommended trait:

```rust
pub trait ChainAnchorProvider: Send + Sync + 'static {
    fn current_head(&self) -> ChainHead;
    fn block_info(&self, hash: B256) -> Result<Option<BlockInfo>>;
    fn block_hash(&self, number: u64) -> Result<Option<B256>>;
    fn finalized_height(&self) -> Result<Option<u64>>;
}
```

`BlockInfo`:

```rust
pub struct BlockInfo {
    pub number: u64,
    pub hash: B256,
    pub state_root: B256,
    pub parent_hash: B256,
    pub timestamp: u64,
    pub base_fee_per_gas: U256,
}
```

Implementations:

- `MockChainAnchorProvider` for tests;
- `RethRpcAnchorProvider` for first real integration;
- optional `RethDbAnchorProvider` for evaluation baseline.

### 3.8 `ghostpool-opening`

Authenticated ciphertext opening abstraction and late-failure state.

Owns:

- `OpeningAdapter`;
- `OpeningContext`;
- `DecryptionTranscript`;
- `OpenedPayload`;
- `OpeningState`;
- `OpeningError`;
- `OpeningFailureKind`;
- central `open_and_authenticate`;
- abstract/test adapter;
- future `hpke`, `shutter`, `mde`, or batched-threshold adapters.

Core enum:

```rust
pub enum OpeningState {
    AdmittedPreDecryption,
    OpenedValid,
    OpenedInvalidPayloadCommitment,
    OpenedInvalidCiphertext,
    ExpiredUnopened,
}
```

Core trait:

```rust
#[async_trait::async_trait]
pub trait OpeningAdapter: Send + Sync {
    async fn decrypt(
        &self,
        context: &OpeningContext,
        transcript: &DecryptionTranscript,
    ) -> Result<Bytes, OpeningError>;
}
```

`mempool` stores opening state. `opening` owns the scheme-neutral opening
vocabulary and central payload-commitment recheck; concrete adapters only
authenticate/decrypt scheme-specific transcripts.

### 3.9 `ghostpool-mempool`

Admission pipeline, pool storage, replacement, revalidation, and confirmed
nullifier retention.

Owns:

- `AdmissionPipeline`;
- `VerifiedPool`;
- `VerifiedEntry`;
- `ReplacementPolicy`;
- `NullifierStore`;
- confirmed nullifier retention;
- confirmed-nullifier artifact domain and suite validation;
- reorg revalidation;
- metrics labels for admission outcomes.

Does not own:

- private witness fetching;
- transaction proving;
- ciphertext decryption;
- Reth RPC clients directly.

Admission order:

```text
1. Decode/size/protocol envelope checks.
2. Domain checks.
3. Public metadata checks.
4. Commitment checks.
5. Nullifier confirmed/pending/replacement checks.
6. Anchor and base-fee checks.
7. Leaf proof verification.
8. Insert/replace with OpeningState::AdmittedPreDecryption.
```

Replacement policy should be explicit:

```rust
pub enum ReplacementPolicy {
    PercentageBump { min_bump_pct: u64 },
}
```

Policy must use checked arithmetic for both fee cap and priority fee.

### 3.10 `ghostpool-client`

Reintroduced as a client/prover crate, not as a validator dependency.

Owns:

- private witness fetching;
- EIP-1898/EIP-1186 account proof requests;
- envelope construction;
- local proving orchestration;
- nullifier derivation;
- optional plaintext DLEQ certificate construction;
- test-vector generation.

Important boundary:

`ghostpool-validator` must not depend on `ghostpool-client`.

Recommended traits:

```rust
#[async_trait::async_trait]
pub trait PrivateWitnessProvider: Send + Sync {
    async fn account_proof(
        &self,
        address: Address,
        anchor: ChainAnchor,
    ) -> Result<AccountProofWitness>;
}

#[async_trait::async_trait]
pub trait LeafProver<Witness>: Send + Sync
where
    Witness: Send + 'static,
{
    async fn prove(
        &self,
        request: LeafProvingRequest<Witness>,
    ) -> Result<LeafProof>;
}
```

### 3.11 `ghostpool-validator`

Thin application crate.

Owns:

- config;
- CLI;
- RPC server;
- node lifecycle;
- task supervision;
- wiring concrete chain/proof/opening/mempool implementations;
- application-level `eyre` error handling.

Does not own:

- statement logic;
- witness generation;
- cryptographic algorithms;
- core pool policy implementation.

## 4. Data Flow

### 4.1 Encrypted Submission

```text
Client/prover:
  1. Select anchor from public chain data.
  2. Fetch EIP-1186 account proof privately.
  3. Build hidden EIP-1559 payload.
  4. Derive Gamma and nullifier_index.
  5. Build EncryptionContext and ciphertext.
  6. Compute commitments and public inputs.
  7. Generate leaf proof.
  8. Submit TxEnvelope.

Validator:
  1. Check envelope, commitments, nullifier, anchor, base fee.
  2. Verify leaf proof.
  3. Insert into pool as AdmittedPreDecryption.
```

### 4.2 Opening

```text
Opening adapter:
  1. Receives decryption transcript.
  2. Authenticates transcript and ciphertext against EncryptionContext.
  3. Decrypts payload.
  4. Returns payload bytes to GhostPool's central commitment checker.
  5. Updates opening state.
```

### 4.3 Chain Events

```text
New block:
  - update current head;
  - record confirmed nullifiers by canonical block identity;
  - make future handoff revalidation observe the new head/base fee;
  - leave stale opened entries unavailable to builder-safe handoff.

Reorg:
  - roll back confirmed nullifiers from reverted block identities;
  - record confirmed nullifiers from newly canonical blocks;
  - update anchor window;
  - leave affected pending entries unavailable until handoff revalidation passes.
```

## 5. Error Handling

Use `thiserror` for library crates and `eyre` only in binaries/config loading.

Recommended error families:

```text
EncodingError
CommitmentError
CryptoError
StatementError
ProofError
ChainError
OpenError
AdmissionError
ClientError
```

Admission errors should map to:

```rust
pub struct AdmissionFailure {
    pub reason: AdmissionRejectReason,
    pub retriable: bool,
    pub should_drop: bool,
}
```

This allows RPC, metrics, and benchmark output to share the same result labels.

## 6. Feature Flags

Suggested features:

```text
ghostpool-primitives:
  serde
  test-utils
  proptest

ghostpool-crypto:
  dleq
  test-vectors

ghostpool-statement:
  test-vectors
  proptest

ghostpool-proof-types:
  test-utils

ghostpool-verifier:
  test-utils

ghostpool-verifier-backends:
  test-utils
  native-reference
  sp1
  risc0

ghostpool-prover:
  test-utils

ghostpool-chain:
  ethereum-plaintext
  reth
  test-utils

ghostpool-validator:
  mock
  verifier-sp1
  verifier-risc0
  reth
```

No fake proof backend should be enabled by default in release-oriented feature
sets.

## 7. Testing Strategy

### 7.1 Primitive Tests

- Golden vectors for canonical encoding.
- Golden vectors for every commitment.
- Serialization roundtrips that are explicitly separate from commitment
  encodings.
- Field validation for envelope constructors.

### 7.2 Crypto Tests

- H2C test vectors.
- Nullifier index determinism.
- DLEQ proof roundtrip.
- Invalid point and identity point rejection.
- Wrong slot/key rejection.

### 7.3 Statement Tests

Pure synchronous tests:

- valid EIP-1559 transfer;
- bad RLP;
- bad signature;
- high-s signature;
- wrong chain ID;
- invalid MPT proof;
- nonce mismatch;
- sender has code;
- below intrinsic gas;
- invalid fee ordering;
- arithmetic overflow;
- insufficient balance;
- commitment mismatch.

### 7.4 Mempool Tests

- valid fresh envelope admitted;
- stale anchor rejected;
- state-root mismatch rejected;
- base-fee mismatch rejected;
- confirmed nullifier rejected;
- replacement accepted/rejected;
- chain reorg unmarks reverted confirmations;
- opening state preserved across replacement/expiry.

### 7.5 Integration and Evaluation Tests

- RPC submit/stats/health.
- Valid-proof/bad-ciphertext workload.
- Replayed block trace workload.
- Hot-account conflict workload.
- SP1 and RISC Zero backend manifests pinned.

## 8. Architecture Risks

### Privacy Regression

Any validator-side address-dependent witness API can undermine the core privacy
claim. Keep witness APIs out of validator and mempool crates.

### Encoding Churn

Changing commitment encodings after proof backend work will invalidate vectors,
benchmarks, and papers figures. Freeze encoding first.

### zkVM Cost

MPT verification, Keccak, ECDSA recovery, and secp256k1 H2C may dominate SP1 and
RISC Zero proving. Benchmark these components separately.

### Consensus Mismatch

Partial transaction validity checks weaken the paper claim. Do not defer
intrinsic gas, low-s signatures, code-hash checks, nonce bounds, or checked
arithmetic.

### Nullifier Namespace Assumption

Plaintext bypasses cannot be fixed by local pool logic. The prototype must state
a closed admission domain or implement artifact retention.

### Fixture Leakage

Fixture proof backends must be impossible to confuse with reported proof
results. Feature gates and backend manifests are mandatory.

### Reorg Correctness

Confirmed nullifier retention and pending-entry revalidation need explicit
storage semantics. Event callbacks alone are not enough.

## 9. References

- Rust API Guidelines:
  <https://rust-lang.github.io/api-guidelines/checklist.html>
- Rust API Guidelines, interoperability and common traits:
  <https://rust-lang.github.io/api-guidelines/interoperability.html>
- Rust API Guidelines, naming:
  <https://rust-lang.github.io/api-guidelines/naming.html>
- RFC 9380, hashing to elliptic curves:
  <https://www.rfc-editor.org/rfc/rfc9380.html>
- RFC 9497, DLEQ/VOPRF machinery:
  <https://www.rfc-editor.org/rfc/rfc9497.html>
- EIP-1186, account proofs:
  <https://eips.ethereum.org/EIPS/eip-1186>
- EIP-1898, exact block state queries:
  <https://eips.ethereum.org/EIPS/eip-1898>
- SP1 proof types:
  <https://docs.succinct.xyz/docs/sp1/generating-proofs/proof-types>
- RISC Zero receipt model:
  <https://docs.rs/risc0-zkvm/latest/risc0_zkvm/struct.Receipt.html>
