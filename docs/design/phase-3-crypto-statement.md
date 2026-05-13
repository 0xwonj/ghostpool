# Phase 3: Crypto and Native Statement Checker

Date: 2026-05-09

Status: implemented and verified in the native Rust reference path.

Primary references:

- [`../implementation-master-plan.md`](../implementation-master-plan.md)
- [`../protocol-spec.md`](../protocol-spec.md)
- [`../rust-architecture.md`](../rust-architecture.md)
- [`phase-3-implementation-spike.md`](./phase-3-implementation-spike.md)
- [RFC 9380: Hashing to Elliptic Curves](https://www.rfc-editor.org/rfc/rfc9380.html)
- [RFC 9381: Verifiable Random Functions](https://www.rfc-editor.org/rfc/rfc9381.html)
- [RFC 9497: OPRFs and DLEQ Proofs](https://www.rfc-editor.org/rfc/rfc9497.html)
- [EIP-1559: Fee Market Transaction](https://eips.ethereum.org/EIPS/eip-1559)
- [EIP-2718: Typed Transaction Envelope](https://eips.ethereum.org/EIPS/eip-2718)
- [EIP-2930: Access Lists](https://eips.ethereum.org/EIPS/eip-2930)
- [EIP-2: Low-s Transaction Signatures](https://eips.ethereum.org/EIPS/eip-2)
- [EIP-1186: `eth_getProof`](https://eips.ethereum.org/EIPS/eip-1186)
- [EIP-2681: Nonce Limit](https://eips.ethereum.org/EIPS/eip-2681)
- [EIP-3607: Reject Senders With Deployed Code](https://eips.ethereum.org/EIPS/eip-3607)
- [EIP-7702: Set Code for EOAs](https://eips.ethereum.org/EIPS/eip-7702)
- [`k256` secp256k1 crate](https://docs.rs/k256/latest/k256/)
- [`alloy-consensus` `TxEip1559`](https://docs.rs/alloy-consensus/latest/alloy_consensus/transaction/struct.TxEip1559.html)
- [`alloy-primitives` `Signature`](https://docs.rs/alloy-primitives/latest/alloy_primitives/struct.Signature.html)
- [`alloy-trie` proof verification](https://docs.rs/alloy-trie/latest/alloy_trie/proof/fn.verify_proof.html)

## Goal

Implement the native reference statement that later proof backends must prove.

Phase 3 should leave the repository with two new active crates:

```text
ghostpool-crypto
ghostpool-statement
```

`ghostpool-crypto` owns reusable cryptographic mechanisms: slot encoding,
secp256k1 hash-to-curve, `Gamma`, `NullifierIndex` derivation, SEC1 point
validation, and DLEQ certificates.

`ghostpool-statement` owns the pure native checker for the encrypted leaf
statement: typed transaction parsing, signature checks, EIP-1186 account proof
verification, head-of-line account checks, fee/gas/solvency checks, nullifier
binding, and commitment binding.

The checker must be synchronous, deterministic, and network-free. It is the
reference relation for proof backends, not an RPC client.

## Non-Goals

Phase 3 does not implement:

- SP1 or RISC Zero proof generation;
- threshold encryption or opening semantics;
- client/prover RPC witness fetching;
- account abstraction, EIP-7702 delegated-account execution, or EIP-4337;
- contract creation;
- full Ethereum mempool queued-transaction semantics;
- custom optimized ZK circuits.

Those belong to later phases after this relation is frozen.

## Current Code Gaps

- The proof/verifier boundary must expose backend manifests and statement
  reports without moving private witness material into admission.
- Fixture verifiers must be feature-gated as test utilities.
- Admission uses `default_protocol_hash()` as a local fixture. Production proof
  modes need a manifest-pinned protocol hash.
- No active crate derives the real slot nullifier relation.
- No active crate parses a signed EIP-1559 transaction or verifies an EIP-1186
  account proof.
- Mempool replacement policy is enforced after proof verification; invalid
  same-nullifier replacements can still force expensive proof work.

## Design Summary

The ideal Phase 3 shape is:

```text
primitives
  <- crypto
  <- statement
  <- proof
  <- mempool
  <- validator
```

`mempool` and `validator` must not depend on `statement` directly during normal
encrypted admission. They only consume `LeafVerifier`.

`proof` may optionally depend on `statement` behind a `native` feature. This
keeps the native checker available as a proof backend without letting validator
code receive private witnesses.

Every backend proves this invariant:

```text
canonical LeafPublicInputs + statement configuration + LeafWitness
    -> deterministic StatementReport::accept
```

Backends may change how the relation is proven. They must not change what the
relation means.

## Spec Deltas to Apply Before Coding

This design intentionally tightens the active protocol spec in a few places.
Before implementing Phase 3, update `protocol-spec.md` and
`rust-architecture.md` so these choices are not hidden in code:

- Add `AdmissionDomainId` as a configured, public admission-domain constant.
  Bind it into slot derivation, DLEQ transcripts, statement configuration, and
  `protocol_hash`.
- Keep `AdmissionDomainId` out of `TxEnvelope` unless a later multi-domain
  routing experiment needs it. A sender must not choose it per transaction.
- Bind plaintext DLEQ certificates to `tx_signing_hash` for Phase 3.
- Keep `Gamma` private on encrypted submissions; publish only `nullifier_index`.
- Treat `default_protocol_hash()` as a test fixture until backend manifests
  replace it.

## Crate Design

### `ghostpool-crypto`

Responsibilities:

- typed slot identity;
- canonical slot encoding;
- RFC 9380 secp256k1 hash-to-curve;
- canonical SEC1 point encoding and validation;
- `Gamma = sk * B_slot`;
- `NullifierIndex = Keccak256(domain || EncodeBytes(SEC1_compressed(Gamma)))`;
- DLEQ proof generation and verification for plaintext compatibility;
- golden vectors and negative tests for every transcript field.

Suggested public API:

```rust
pub struct AdmissionDomainId(B256);

pub struct SlotId {
    pub admission_domain_id: AdmissionDomainId,
    pub chain_id: u64,
    pub protocol_version: u8,
    pub address: Address,
    pub nonce: u64,
}

pub struct SlotBase(/* validated secp256k1 point */);
pub struct SlotNullifierGamma(/* validated secp256k1 point */);
pub struct CompressedSec1Point([u8; 33]);
pub struct SigningScalar(/* nonzero scalar modulo secp256k1 order */);

pub struct DleqProof {
    pub challenge: [u8; 32],
    pub response: [u8; 32],
}

pub fn encode_slot(slot: &SlotId) -> Vec<u8>;
pub trait NullifierH2cSuite {
    fn id(&self) -> NullifierH2cSuiteId;
    fn hash_slot_to_base(&self, slot: &SlotId) -> Result<SlotBase, CryptoError>;
}
pub fn derive_gamma(sk: &SigningScalar, base: &SlotBase) -> SlotNullifierGamma;
pub fn verify_dleq(
    suite: &impl NullifierH2cSuite,
    cert: &PlaintextNullifierCertificate,
) -> Result<(), CryptoError>;
```

`AdmissionDomainId` is intentionally included in the slot. `chain_id` and
`protocol_version` are not enough to prevent unrelated GhostPool deployments on
the same chain from accidentally sharing nullifier space. The domain ID should
be configured by the admission domain and bound by `protocol_hash`, not added as
a per-envelope free-form field.

### `ghostpool-statement`

Responsibilities:

- `LeafWitness`;
- `StatementConfig`;
- `NativeStatementChecker`;
- transaction parsing and canonical encoding checks;
- ECDSA recovery and signature validity checks;
- EIP-1186/MPT account proof verification;
- nonce, code hash, balance, gas, fee, and base-fee checks;
- public metadata binding;
- payload and transaction commitment binding;
- nullifier relation check through `ghostpool-crypto`;
- deterministic reports for fixtures, debugging, and backend benchmarks.

Suggested public API:

```rust
pub struct StatementConfig {
    pub admission_domain_id: AdmissionDomainId,
    pub chain_id: u64,
    pub protocol_version: u8,
    pub protocol_binding: ProtocolBinding,
    pub limits: StatementLimits,
}

pub struct LeafWitness {
    pub signed_eip1559_tx: Bytes,
    pub public_meta: PublicMeta,
    pub account_proof: AccountProofWitness,
    pub nullifier_witness: NullifierWitness,
    pub payload_opening: PayloadOpening,
}

pub struct AccountProofWitness {
    pub account_rlp: Option<Vec<u8>>,
    pub proof_nodes: Vec<alloy_primitives::Bytes>,
}

pub trait NativeStatementChecker: Send + Sync {
    fn check(
        &self,
        witness: &LeafWitness,
        inputs: &LeafPublicInputs,
    ) -> Result<StatementReport, StatementError>;
}
```

The checker must not fetch account proofs. A client/prover may fetch witnesses
before proving, but validator-side code must only receive public inputs and
serialized proofs.

### Proof/Verifier Boundary

Phase 3 should not fully refactor proof backends, but the Phase 3 APIs should
prepare for the Phase 4 boundary:

```rust
#[async_trait]
pub trait LeafVerifier: Send + Sync {
    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport>;

    fn manifest(&self) -> ProofBackendManifest;
}
```

Fixture verifiers should become feature-gated as `test-utils`. The native
checker can later be wrapped by `NativeReferenceVerifier` behind an explicit
reference-checking feature.

## Nullifier Construction

### Decision

Keep the current ECVRF-compatible shape:

```text
slot =
  EncodeBytes("ghostpool/nullifier/v1") ||
  admission_domain_id ||
  u64_be(chain_id) ||
  u8(protocol_version) ||
  EncodeBytes(address) ||
  u64_be(nonce)

B_slot = HashToCurve_secp256k1_XMD_SHA256_SSWU_RO(slot)
Gamma  = sk * B_slot

nullifier_index =
  CommitmentSuite::nullifier_index_from_sec1_gamma(SEC1_compressed(Gamma))
```

This is the best fit for GhostPool because it:

- uses the Ethereum account signing scalar directly;
- gives deterministic same-slot equality;
- avoids a registration layer or non-Ethereum account key;
- supports cheap plaintext compatibility with a DLEQ certificate;
- matches the ECVRF/key-image structure without publishing a full VRF proof for
  encrypted submissions.

### Alternatives Reviewed

| Alternative | Decision | Reason |
| --- | --- | --- |
| Full ECVRF proof | Keep as reviewer fallback only | RFC 9381 has no secp256k1 suite, and public VRF proofs are not a secrecy mechanism for encrypted submissions. |
| Schnorr proof | Equivalent to DLEQ here | It proves the same secret across `G` and `B_slot`; Ethereum still uses ECDSA accounts. |
| BLS or pairing VRF | Reject for Phase 3 | Requires new account keys or registration, subgroup checks, pairings, and wallet changes. |
| Pedersen/nullifier commitments | Reject for Phase 3 | Fits note systems better than Ethereum account slots without a separate deriving key. |
| Poseidon-native PRF | Reject for cross-path nullifier | Better in circuits, but plaintext validators cannot verify it without another proof. |
| VOPRF | Reuse DLEQ machinery only | GhostPool does not need a two-party OPRF protocol for slot nullifiers. |
| Key-image/ring-signature construction | Reuse key-image intuition only | The ring layer is unnecessary because the encrypted path already has a ZK statement. |

### H2C Suite

Use RFC 9380:

```text
SLOT_DOMAIN = "ghostpool/nullifier/v1"
INDEX_DOMAIN = "ghostpool/nullifier-index/v1"
NULLIFIER_H2C_SUITE_ID = "secp256k1-rfc9380-xmd-sha256/v1"
H2C_SUITE = "secp256k1_XMD:SHA-256_SSWU_RO_"
H2C_DST   = "GHOSTPOOL-V1-NULLIFIER-H2C-SECP256K1_XMD:SHA-256_SSWU_RO_"
DLEQ_DST  = "GHOSTPOOL-V1-DLEQ-SECP256K1-SHA256"
```

The `_RO_` suite is required because the slot base is modeled as a random oracle
group element. RFC 9380 specifies XMD:SHA-256, simplified SWU, the secp256k1
3-isogeny map, and effective cofactor 1 for this suite.

### Plaintext DLEQ Certificate

Plaintext compatibility transactions in the GhostPool admission domain must
carry:

```text
SEC1_compressed(Gamma)
DleqProof
```

The verifier recovers `pk` and `address` from the typed transaction signature,
recomputes `B_slot`, recomputes `nullifier_index`, and verifies:

```text
pk    = sk * G
Gamma = sk * B_slot
```

Transcript fields:

```text
EncodeBytes(DLEQ_DST)
EncodeBytes(nullifier_h2c_suite_id)
admission_domain_id
u64_be(chain_id)
u8(protocol_version)
u8(tx_type)
tx_signing_hash
EncodeBytes(address)
u64_be(nonce)
EncodeBytes(SEC1_compressed(G))
EncodeBytes(SEC1_compressed(pk))
EncodeBytes(SEC1_compressed(B_slot))
EncodeBytes(SEC1_compressed(Gamma))
EncodeBytes(SEC1_compressed(A = k * G))
EncodeBytes(SEC1_compressed(B = k * B_slot))
```

All variable-length fields are length-prefixed using canonical encoding. All
points use canonical compressed SEC1 encoding. For Phase 3, include
`tx_signing_hash` in the DLEQ transcript so certificates are bound to the exact
transaction, not just the slot.

`nullifier_h2c_suite_id` is the active protocol-bound `NullifierH2cSuiteId`, not
the hidden implementation's RFC 9380 suite label. DLEQ generation and
verification must receive the nullifier H2C suite explicitly.

Verification also requires `Addr(pk) == slot.address`.

Follow RFC 9497-style Fiat-Shamir DLEQ discipline:

- domain-separated challenge hash;
- scalar challenge reduced modulo secp256k1 order;
- response checked in the scalar field;
- no alternate point encodings;
- constant-time scalar operations where secret material is used;
- deterministic test vectors for challenge and response.

### Encrypted Path

For encrypted submissions, publish only `nullifier_index` in the envelope. Keep
`Gamma` private inside the ZK relation unless a later experiment needs public
plain/encrypted interoperability debugging.

The encrypted proof proves:

```text
pk = sk * G
address = Addr(pk)
B_slot = H2C(slot)
Gamma = sk * B_slot
nullifier_index =
  CommitmentSuite::nullifier_index_from_sec1_gamma(SEC1_compressed(Gamma))
```

with the same `sk`, `address`, and `nonce` used by transaction authorization and
account proof checks.

## Statement Relation

The native checker verifies exactly one hidden EIP-1559 transaction against one
account proof and one public anchor.

### Protocol Binding Checks

Before parsing witness material, the checker must assert:

```text
inputs.chain_id == config.chain_id
inputs.protocol_version == config.protocol_version
inputs.protocol_hash == CommitmentSuite::protocol_hash(config.protocol_binding)
config.protocol_binding.admission_domain_id == config.admission_domain_id
```

The nullifier slot uses the same `config.admission_domain_id`; it is not supplied
by the envelope or witness. Any mismatch is `ProtocolBindingMismatch` except a
chain ID mismatch, which may return the narrower `ChainIdMismatch`.

### Public Inputs

Use the existing `LeafPublicInputs` from `ghostpool-primitives`:

```text
LeafPublicInputs {
  nullifier_index,
  payload_commitment,
  ciphertext_commitment,
  public_meta_commitment,
  tx_commit,
  anchor,
  chain_id,
  protocol_hash,
  protocol_version,
}
```

`protocol_hash` must bind:

- statement ID;
- canonical public-input encoding ID;
- commitment suite ID;
- nullifier H2C suite ID;
- fork ruleset ID;
- admission domain ID;
- verifier key hash or native/fixture manifest hash.

`default_protocol_hash()` remains acceptable only for local test fixtures until
Phase 4 introduces backend manifests.

### Private Witness

The witness contains:

```text
signed_eip1559_tx
account_proof_nodes
account_proof_claim
nullifier_witness
payload_opening
```

`signed_eip1559_tx` is the exact EIP-2718 byte string beginning with `0x02`.

`public_meta` is the public envelope metadata supplied to admission. It is
included in the native witness structure because `LeafPublicInputs` only binds
`public_meta_commitment`; the checker needs the opened metadata value to compare
against the decoded transaction and to recompute the commitment. The value is
public, not secret.

`account_proof_nodes` are RLP-encoded MPT nodes. The checker reconstructs the
account from the proof against `anchor.state_root`; it does not trust RPC
metadata unless it matches the proof.

`account_proof_claim` is `Some(account_rlp)` for an inclusion proof and `None`
for a default-account absence proof. This is required by
`alloy-trie::verify_proof`, which verifies a claimed value against a root and
proof but does not return the value on its own. For inclusion, the checker
decodes `account_rlp` as `TrieAccount` only after proof verification succeeds.
For absence, the checker uses `TrieAccount::default()`.

`nullifier_witness` contains the signing scalar or an equivalent private witness
needed by the native reference checker and proof circuit. Production proving
must not export real signing scalars to a remote prover.

### Transaction Checks

The proof must assert:

```text
tx.type == 0x02
tx.chain_id == inputs.chain_id == config.chain_id
tx.to is present
tx encoding is canonical EIP-1559 RLP
signature preimage is 0x02 || rlp(unsigned_payload)
signature_y_parity in {0, 1}
1 <= r < secp256k1n
1 <= s < secp256k1n
s <= secp256k1n / 2
signature recovers pk
address = Keccak256(uncompressed_pk[1..])[12..]
```

Reject:

- legacy, EIP-2930, blob, set-code, or any non-type-2 transaction;
- trailing bytes;
- non-canonical RLP;
- contract creation;
- EIP-7702 delegated-account semantics.

### Account Proof Checks

The checker verifies the account proof against `inputs.anchor.state_root`:

```text
state_key = Keccak256(address)
MPTVerify(anchor_state_root, state_key, proof_nodes) = account_rlp
account_rlp = RLP([nonce, balance, storageRoot, codeHash])
```

Ethereum MPT semantics must include:

- canonical RLP;
- branch, extension, and leaf nodes;
- hex-prefix nibble paths;
- inline node references;
- hashed node references;
- valid absence proofs for default empty accounts.

The reconstructed account is the only trusted source for `nonce`, `balance`,
`storageRoot`, and `codeHash`.

### Head-of-Line and Sender Checks

The proof must assert:

```text
account.nonce == tx.nonce
tx.nonce < 2^64 - 1
account.codeHash == EMPTY_CODE_HASH
```

`EMPTY_CODE_HASH` is the Keccak-256 hash of empty bytecode. This follows the
EOA-only rule from EIP-3607 and intentionally excludes delegated-account support
for this checker.

### Gas, Fee, and Solvency Checks

The proof must assert:

```text
intrinsic_gas =
  21000
  + 16 * nonzero_calldata_bytes
  + 4 * zero_calldata_bytes
  + 2400 * access_list_address_count
  + 1900 * access_list_storage_key_count

tx.gas_limit >= intrinsic_gas
tx.max_fee_per_gas >= tx.max_priority_fee_per_gas
tx.max_fee_per_gas >= inputs.anchor.base_fee_per_gas
checked_cost = tx.value + tx.gas_limit * tx.max_fee_per_gas
checked_cost does not overflow U256
account.balance >= checked_cost
```

Access-list entries are counted as encoded. Do not deduplicate entries for
intrinsic gas.

The statement also binds public metadata:

```text
public_meta.gas_limit == tx.gas_limit
public_meta.max_fee_per_gas == tx.max_fee_per_gas
public_meta.max_priority_fee_per_gas == tx.max_priority_fee_per_gas
```

### Commitment Checks

The statement must recompute:

```text
payload_commitment
public_meta_commitment
tx_commit
nullifier_index
```

and compare each against `LeafPublicInputs`.

The hidden payload committed by `payload_commitment` must be exactly the signed
EIP-1559 payload checked by the statement. If the repository continues to use
`payload_commitment = H(chain_id, protocol_version, payload_bytes)`, then
`payload_bytes` for Phase 3 is the exact typed transaction bytes.

`ciphertext_commitment` is public and admission-checked. The native statement
does not prove ciphertext decrypts to payload; authenticated opening belongs to
the opening adapter.

## Statement Limits

Add explicit limits before parsing untrusted witness data:

```rust
pub struct StatementLimits {
    pub max_signed_tx_bytes: usize,
    pub max_calldata_bytes: usize,
    pub max_access_list_addresses: usize,
    pub max_access_list_storage_keys: usize,
    pub max_account_proof_nodes: usize,
    pub max_account_proof_node_bytes: usize,
    pub max_account_proof_total_bytes: usize,
}
```

These limits protect native tests, proof witnesses, and any future local prover
service. They are not consensus rules; they are GhostPool admission/proving
policy.

## Error Taxonomy

Use narrow errors. Do not collapse statement failures into a single invalid
proof category.

```rust
pub enum CryptoError {
    InvalidSec1Encoding,
    InvalidCurvePoint,
    IdentityPoint,
    InvalidScalar,
    HashToCurveFailed,
    InvalidDleqEncoding,
    DleqVerificationFailed,
    AddressMismatch,
}

pub enum StatementError {
    LimitExceeded,
    NonEip1559Transaction,
    NonCanonicalTransactionEncoding,
    TrailingTransactionBytes,
    ContractCreationUnsupported,
    ChainIdMismatch,
    ProtocolBindingMismatch,
    InvalidYParity,
    InvalidSignatureScalar,
    HighSSignature,
    SignatureRecoveryFailed,
    SenderAddressMismatch,
    AccountProofInvalid,
    AccountProofWrongRoot,
    AccountRlpInvalid,
    NonceMismatch,
    NonceLimitExceeded,
    SenderHasCode,
    IntrinsicGasTooLow,
    FeeCapBelowTipCap,
    FeeCapBelowBaseFee,
    CostOverflow,
    InsufficientBalance,
    PublicMetadataMismatch,
    PayloadCommitmentMismatch,
    PublicMetaCommitmentMismatch,
    TxCommitMismatch,
    NullifierMismatch,
}
```

RPC responses should expose stable rejection codes and concise debug messages.
They should not expose private witness material.

## Library Choices

The implementation spike verified these APIs offline:

```toml
alloy-consensus = { version = "2.0.4", features = ["k256"] }
alloy-eips = "2.0.4"
alloy-primitives = { version = "1.5.7", features = ["k256", "rlp"] }
alloy-rlp = "0.3.15"
alloy-trie = "0.9.5"
elliptic-curve = { version = "0.13.8", features = ["hash2curve"] }
k256 = { version = "0.13.4", features = ["arithmetic", "ecdsa", "hash2curve"] }
sha2 = "0.10"
zeroize = "1"
subtle = "2"
rand_core = "0.6"
```

Use:

- `k256` for secp256k1 group operations, scalar multiplication, SEC1 point
  parsing, and RFC 9380 hash-to-curve via `Secp256k1::hash_from_bytes`;
- `sha2` and `elliptic-curve::hash2curve` for H2C/DLEQ transcripts;
- `alloy-primitives` for `Address`, `B256`, `U256`, `Signature`, Keccak, and
  `Bytes`;
- `alloy-consensus` and `alloy-eips` for EIP-1559 typed transaction structures,
  EIP-2718 encoding, signing hash semantics, and sender recovery;
- `alloy-rlp` for canonical RLP decode/encode;
- `alloy-trie` for `verify_proof`, `Nibbles`, and `TrieAccount`;
- `zeroize`, `subtle`, and `rand_core` for secret-scalar hygiene and DLEQ nonce
  handling.

`ghostpool-crypto` should still hide raw `k256` types behind protocol wrappers.
`ghostpool-statement` should store account proof nodes as
`Vec<alloy_primitives::Bytes>`, not `Vec<bytes::Bytes>`.

## Proof Backend Implications

Phase 3 should shape APIs so Phase 4 can add proof backends without changing the
statement.

Recommended backend order:

1. Native checker as the reference backend.
2. SP1 as the first real ZK backend.
3. RISC Zero as an independent comparator before paper claims.
4. Jolt, Halo2, arkworks, Noir, or custom circuits only after profiling shows a
   concrete need.

Do not leak backend-specific field encodings into `ghostpool-primitives`.
Backends adapt canonical public-input bytes into their own journal, field, or
guest input representation.

Each real backend must publish a manifest:

```rust
pub struct ProofBackendManifest {
    pub backend: ProofSystemKind,
    pub backend_version: String,
    pub proof_mode: ProofMode,
    pub statement_id: Bytes,
    pub public_input_encoding_hash: B256,
    pub proof_binding_hash: Option<B256>,
    pub guest_image_hash: Option<B256>,
    pub setup_assumptions: String,
    pub zk_status: String,
    pub remote_prover_assumptions: String,
}
```

Follow-up items carried forward from the Phase 3 code review:

- Phase 4 replaces local `default_protocol_hash()` fixture usage with backend
  manifests.
- Phase 4 feature-gates stub verification so production builds cannot
  accidentally rely on the deterministic test backend.
- Phase 5 adds head-change and base-fee revalidation after admission lifecycle
  semantics are settled.
- Phase 6 reduces or feature-gates raw signing-scalar export APIs once the
  client/remote proving boundary is explicit.

## Test Plan

### Crypto Vectors

- RFC 9380 secp256k1 H2C conformance vectors.
- GhostPool slot encoding vectors.
- `B_slot`, `Gamma`, compressed SEC1, and `nullifier_index` vectors.
- DLEQ valid vector with challenge/response transcript data.
- DLEQ invalid vectors for wrong chain, version, domain ID, transaction hash,
  address, nonce, `pk`, `B_slot`, `Gamma`, DST, and field order.
- SEC1 rejection vectors: wrong length, uncompressed, hybrid, off-curve,
  identity/infinity, non-canonical field elements.

### Transaction Vectors

- valid EIP-1559 transfer with empty access list;
- valid EIP-1559 call with calldata and access list;
- non-type-2 transaction rejected;
- trailing bytes rejected;
- non-canonical RLP rejected;
- wrong chain ID rejected;
- `to = Create` rejected;
- invalid `y_parity`, `r = 0`, `s = 0`, `r >= n`, `s >= n`, high-s, and
  unrecoverable signature rejected;
- duplicate access-list entries counted toward intrinsic gas.

### Account-Proof Vectors

- valid account proof against anchor state root;
- wrong root rejected;
- wrong address key rejected;
- corrupted node rejected;
- malformed branch, extension, and leaf path rejected;
- non-canonical RLP rejected;
- absence/default-account proof handled explicitly.

### Statement Integration

- full valid native statement;
- public metadata mismatch;
- payload commitment mismatch;
- transaction commitment mismatch;
- nullifier mismatch;
- nonce mismatch;
- nonce limit exceeded;
- sender has code;
- intrinsic gas one below required;
- fee cap below tip cap;
- fee cap below anchor base fee;
- cost overflow;
- insufficient balance.

### Admission and DoS

- same-nullifier replacement without sufficient fee-cap and tip-cap bump rejected
  before proof verification;
- oversized transaction, calldata, proof nodes, and total witness bytes rejected
  before heavy parsing;
- validator/mempool APIs accept no `LeafWitness`;
- statement tests require no network, async, RPC, or Reth database.

## Review Questions

Gate C:

- Are H2C suite, DSTs, slot fields, and admission-domain binding frozen?
- Are DLEQ transcript fields and ordering frozen?
- Are SEC1 point and scalar rejection rules explicit?
- Are `nullifier_index` vectors required before implementation lands?
- Is `Gamma` private on the encrypted path?

Gate D:

- Does the native checker use canonical typed transaction bytes?
- Are low-s, scalar range, and recovery checks explicit?
- Does account proof verification reconstruct fields from the trie proof?
- Are nonce, code hash, balance, intrinsic gas, fee, and base-fee rules complete
  for the scoped EIP-1559 checker?
- Does every arithmetic operation reject overflow?
- Does the checker stay synchronous and network-free?

## Implementation Plan

Phase 3 implementation should land as one coherent protocol boundary change,
not as scattered helpers:

1. Apply review feedback to the canonical specs first: public metadata openings,
   protocol binding checks, admission-domain binding, account-proof witness shape,
   and DLEQ transcript fields.
2. Add `ghostpool-crypto` as the only active crate that owns secp256k1
   slot-nullifier primitives, RFC 9380 H2C, SEC1 point wrappers, scalar wrappers,
   and plaintext DLEQ certificates.
3. Add `ghostpool-statement` as a synchronous native checker over exact EIP-2718
   EIP-1559 bytes, EIP-1186 account proofs, fee/gas rules, commitment openings,
   and nullifier derivation.
4. Keep proof backend integration out of this phase except for future
   integration notes. The native checker becomes a reference statement engine;
   verifier backend integration belongs to the next phase.
5. Add rejection-focused unit tests in the new crates before wiring them into
   validator flows: invalid SEC1/scalar/DLEQ, metadata mismatch, protocol binding
   mismatch, nonce mismatch, and payload mismatch.
6. Run `cargo fmt`, `cargo check --workspace --all-targets`, and
   `cargo test --workspace --all-targets`. Any protocol-hash vector changes from
   the new admission-domain field must be updated intentionally.

Detailed sequence:

1. Add `ghostpool-crypto` to the workspace with empty modules and error types.
2. Implement slot encoding, SEC1 wrappers, and negative point parsing tests.
3. Implement RFC 9380 H2C and vectors.
4. Implement `Gamma`, `NullifierIndex` derivation, and vectors.
5. Implement DLEQ proof verification and generation for tests.
6. Add `ghostpool-statement` with `StatementConfig`, `LeafWitness`,
   `StatementReport`, and granular errors.
7. Implement exact EIP-1559 typed transaction decode/re-encode/signature checks.
8. Implement account proof verification and account field reconstruction.
9. Implement nonce, code-hash, gas, fee, balance, and overflow checks.
10. Implement public metadata, payload, tx commitment, and nullifier binding.
11. Add fixture loading and one-test-per-rejection-class.
12. Update the verifier boundary in Phase 4 to return reports/manifests and
    wrap the native checker behind a feature-gated reference verifier.

## Open Risks

- H2C over secp256k1 may dominate zkVM proving cost. Benchmark it separately.
- A custom secp256k1 ECVRF-like suite may need extra reviewer explanation even
  though it follows RFC 9380 and RFC 9497 machinery.
- Remote proving is unsafe for real accounts if the signing scalar leaves the
  user's machine. Measurements using remote proving must say so explicitly or
  use non-custodial witness handling.
- EIP-7702 changes the long-term meaning of EOA code. This checker deliberately
  excludes delegated accounts; the fork ruleset and protocol hash must say that.
- MPT verification is consensus-sensitive. Use upstream-compatible trie code and
  keep independent live-client fixtures.
- Every plaintext slot-consuming path in the admission domain must publish or
  prove the same canonical nullifier. This is a system assumption, not just a
  crypto implementation detail.
