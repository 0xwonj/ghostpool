# GhostPool Rust Architecture

Date: 2026-05-08

This document translates [`protocol-spec.md`](./protocol-spec.md)
into the target Rust architecture. It is a design document for implementation,
not a complete task list.

## 1. Architecture Goals

The implementation should optimize for:

- **protocol clarity:** wire objects match the spec and have test vectors;
- **privacy boundaries:** validator-side code cannot accidentally fetch private
  account witnesses;
- **determinism:** statement checking is pure and reproducible;
- **backend isolation:** SP1/RISC Zero/native/stub proof backends are swappable;
- **testability:** most correctness tests run without async, network, or Reth;
- **evaluation quality:** all admission and proof paths expose structured
  metrics and backend manifests;
- **migration safety:** current crates remain useful while the protocol surface is
  introduced.

## 2. Target Crate Graph

Recommended active crates:

```text
ghostpool-primitives
ghostpool-crypto
ghostpool-statement
ghostpool-proof
ghostpool-chain
ghostpool-opening
ghostpool-mempool
ghostpool-client
ghostpool-validator
```

Dependency direction:

```text
primitives
  <- crypto
  <- statement
  <- proof
  <- chain
  <- opening
  <- mempool
  <- client
  <- validator
```

More precisely:

```text
ghostpool-primitives
  no internal GhostPool deps

ghostpool-crypto
  -> primitives

ghostpool-statement
  -> primitives
  -> crypto

ghostpool-proof
  -> primitives
  -> statement       optional native backend

ghostpool-chain
  -> primitives

ghostpool-opening
  -> primitives

ghostpool-mempool
  -> primitives
  -> proof
  -> chain

ghostpool-client
  -> primitives
  -> crypto
  -> statement
  -> proof           prover APIs, feature-gated

ghostpool-validator
  -> primitives
  -> proof
  -> chain
  -> opening
  -> mempool
```

`validator` remains the assembly crate. It should not own protocol logic.

## 3. Crate Responsibilities

### 3.1 `ghostpool-primitives`

Pure protocol data and wire-level helpers.

Owns:

- `TxEnvelope`
- `PublicMeta`
- `EncryptionHeader`
- `EncryptionContext`
- `ChainAnchor`
- `LeafPublicInputs`
- `ProtocolHash`
- `PayloadCommitment`
- `CiphertextCommitment`
- `PublicMetaCommitment`
- `TxCommit`
- `NullifierIndex`
- optional `SlotNullifierGamma`
- canonical wire encoding
- domain-separated wire commitment functions

Must not own:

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
- Commitments use canonical spec encoding, not Serde.

Suggested modules:

```text
encoding.rs
commitment.rs
envelope.rs
meta.rs
anchor.rs
nullifier.rs
opening.rs
protocol.rs
proof.rs
```

### 3.2 `ghostpool-crypto`

Cryptographic algorithms that are not wire-only primitives.

Owns:

- secp256k1 hash-to-curve wrapper;
- slot key derivation:

  ```text
  Gamma = sk * H2C(chain_id, protocol_version, address, nonce)
  ```

- `DleqProof`;
- DLEQ proof generation and verification;
- SEC1 compressed point validation;
- test vectors for nullifier derivation and DLEQ.

Does not own:

- pool storage;
- leaf statement validity;
- Ethereum account proof verification;
- proof backend SDKs.

Important API split:

```rust
pub struct SlotId {
    pub chain_id: u64,
    pub protocol_version: u8,
    pub address: Address,
    pub nonce: u64,
}

pub struct SlotNullifierGamma(/* compressed SEC1 or affine point */);

pub struct NullifierIndex(B256);

pub trait SlotNullifier {
    fn derive_gamma(secret: &SigningScalar, slot: &SlotId) -> Result<SlotNullifierGamma>;
    fn index(gamma: &SlotNullifierGamma) -> NullifierIndex;
}
```

The API should make it hard to pass `NullifierIndex` where `Gamma` is required.

### 3.3 `ghostpool-statement`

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
- nullifier relation check through `ghostpool-crypto`;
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
    TxCommitMismatch,
}
```

### 3.4 `ghostpool-proof`

Proof backend boundary and verifier implementations.

Owns:

- `LeafVerifier`;
- `ProofBackendManifest`;
- `ProofReport`;
- `StubVerifier` for tests only;
- `NativeVerifier` wrapping `ghostpool-statement`;
- feature-gated `Sp1Verifier`;
- feature-gated `Risc0Verifier`.

Recommended trait:

```rust
#[async_trait::async_trait]
pub trait LeafVerifier: Send + Sync {
    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> Result<ProofReport, ProofError>;

    fn manifest(&self) -> ProofBackendManifest;
}
```

`ProofReport` should include backend timing/metadata useful for metrics:

```rust
pub struct ProofReport {
    pub backend: ProofBackendId,
    pub proof_mode: Option<ProofMode>,
    pub verification_time: Duration,
    pub public_input_hash: B256,
}
```

`StubVerifier` must not be enabled by default in release builds. Use explicit
features such as `stub` or `test-utils`.

### 3.5 `ghostpool-chain`

Validator-side public chain anchor provider.

Owns:

- canonical block lookup;
- state-root lookup;
- base-fee lookup;
- current head;
- reorg/new-block event subscriptions.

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

### 3.6 `ghostpool-opening`

Authenticated ciphertext opening abstraction and late-failure state.

Owns:

- `OpeningAdapter`;
- `OpeningState`;
- `OpeningRecord`;
- `OpenError`;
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
    async fn open(
        &self,
        ctx: &EncryptionContext,
        payload_commitment: PayloadCommitment,
        ciphertext: &[u8],
        transcript: &DecryptionTranscript,
    ) -> Result<OpenedPayload, OpenError>;
}
```

`mempool` stores opening state, but `opening` owns state transitions and
verification semantics.

### 3.7 `ghostpool-mempool`

Admission pipeline, pool storage, replacement, revalidation, and confirmed
nullifier retention.

Owns:

- `AdmissionPipeline`;
- `VerifiedPool`;
- `VerifiedEntry`;
- `ReplacementPolicy`;
- `NullifierStore`;
- confirmed nullifier retention;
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
    AbsoluteBump { min_bump: U256 },
}
```

Policy must use checked arithmetic for both fee cap and priority fee.

### 3.8 `ghostpool-client`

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
pub trait LeafProver: Send + Sync {
    async fn prove(
        &self,
        witness: LeafWitness,
        inputs: LeafPublicInputs,
    ) -> Result<LeafProof>;
}
```

### 3.9 `ghostpool-validator`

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
  4. Recomputes payload commitment.
  5. Updates opening state.
```

### 4.3 Chain Events

```text
New block:
  - update current head;
  - mark confirmed nullifiers;
  - revalidate base-fee/freshness policy;
  - expire stale entries.

Reorg:
  - unmark reverted confirmed nullifiers;
  - mark newly confirmed nullifiers;
  - update anchor window;
  - revalidate or expire pending entries.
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
  poseidon2-legacy

ghostpool-crypto:
  dleq
  test-vectors

ghostpool-statement:
  test-vectors
  proptest

ghostpool-proof:
  stub
  native
  sp1
  risc0
  bench
  test-utils

ghostpool-chain:
  mock
  rpc
  reth-db
  test-utils

ghostpool-opening:
  abstract
  hpke
  shutter
  mde
  test-utils

ghostpool-validator:
  mock
  rpc-chain
  reth-db-chain
  stub-proof
  native-proof
  sp1-proof
  risc0-proof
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

## 8. Migration Plan

### Phase 1: Spec-Aligned Primitives

1. Add spec-aligned protocol types beside current types.
2. Add canonical encoding module.
3. Add commitment functions and vectors.
4. Move `LeafPublicInputs` into `ghostpool-primitives`.
5. Add `EncryptionHeader`, `ChainAnchor`, and `NullifierIndex`.

### Phase 2: Chain and Admission Skeleton

1. Add `BlockInfo.base_fee_per_gas`.
2. Add `ChainAnchorProvider`.
3. Update mock chain provider.
4. Update admission checks to the spec-defined public fields.
5. Reject wildcard `chain_id == 0`.

### Phase 3: Crypto and Statement

1. Add `ghostpool-crypto`.
2. Add H2C/nullifier/DLEQ.
3. Add `ghostpool-statement`.
4. Add native checker and test vectors.

### Phase 4: Proof Backends

1. Update `LeafVerifier` to `LeafPublicInputs`.
2. Add `ProofBackendManifest`.
3. Add native verifier.
4. Add SP1 verifier/prover path.
5. Add RISC Zero comparator.

### Phase 5: Opening and Client

1. Add `ghostpool-opening`.
2. Add opening state to verified pool entries.
3. Reintroduce `ghostpool-client` for witness/prover-side workflows.
4. Add EIP-1898/EIP-1186 client-side witness fetching.

### Phase 6: Evaluation Harness

1. Add metrics.
2. Add Criterion microbenchmarks.
3. Add Tokio load harness.
4. Add artifact output directories and backend manifests.

## 9. Architecture Risks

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

### Stub Leakage

Stub proof backends must be impossible to confuse with reported proof results.
Feature gates and backend manifests are mandatory.

### Reorg Correctness

Confirmed nullifier retention and pending-entry revalidation need explicit
storage semantics. Event callbacks alone are not enough.

## 10. References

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
