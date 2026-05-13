# Phase 1: Protocol Primitives and Canonical Encoding

Date: 2026-05-09

Status: implemented and verified.

Primary references:

- [`../implementation-master-plan.md`](../implementation-master-plan.md)
- [`../protocol-spec.md`](../protocol-spec.md)
- [`../rust-architecture.md`](../rust-architecture.md)

## Goal

Replace the old primitive API with the clean active protocol surface used by
the spec:

- explicit public envelope fields;
- canonical wire encoding for all commitment inputs;
- Keccak-256 wire commitments;
- protocol-versioned domain separators;
- no demo/client compatibility concepts;
- no version suffixes in active Rust type names.

Phase 1 should make downstream crates compile against the new protocol objects,
even if proof verification and native statement checking are still backed by
stub logic.

## Non-Goals

Phase 1 does not implement:

- secp256k1 H2C nullifier derivation;
- DLEQ verification;
- EIP-1559 transaction parsing;
- EIP-1186 account proof verification;
- SP1/RISC Zero proof backends;
- client-side private witness fetching;
- opening adapter state transitions.

Those belong to later phases. Phase 1 only defines the objects and commitment
encodings they will consume.

## Current Code Gaps

The current `ghostpool-primitives` crate is a useful skeleton, but it predates
the active spec:

- `TxEnvelope` lacks `EncryptionHeader`, `payload_commitment`,
  `anchor_block_number`, `anchor_state_root`, `anchor_base_fee_per_gas`, and
  top-level `protocol_version`.
- `PublicMeta` still contains `version`; protocol version should be top-level
  envelope data and part of domain separation, not public fee metadata.
- `TxEnvelopeBuilder::build()` defaults missing `chain_id` to `0`; wildcard
  chain IDs must be impossible to construct accidentally.
- `Nullifier` is an opaque type, but the active API should distinguish the pool
  key `NullifierIndex` from the later cryptographic point `Gamma`.
- `compute_*` helpers use Poseidon2 for active wire commitments; the spec uses
  Keccak-256 for wire commitments.
- `compute_tx_commit` binds only old fields and omits payload, anchor state
  root, base fee, protocol hash, and protocol version.
- `PublicMeta::max_cost()` and replacement bump logic use saturating arithmetic;
  Phase 1 should expose checked helpers so later admission code can reject
  overflow instead of silently saturating.
- `LeafPublicInputs` must live in `ghostpool-primitives`; verifier and prover
  crates consume it through the primitive API.

## Target API

### Type Names

Active Rust types:

```rust
pub struct TxEnvelope;
pub struct TxEnvelopeBuilder;
pub struct EncryptionHeader;
pub struct PublicMeta;
pub struct ChainAnchor;
pub struct LeafPublicInputs;
pub struct NullifierIndex;
pub struct TxCommit;
pub struct ProtocolHash;
pub struct PayloadCommitment;
pub struct CiphertextCommitment;
pub struct PublicMetaCommitment;
```

Optional internal/future-facing types:

```rust
pub struct SlotNullifierGamma;
pub struct EncryptionContext;
pub struct EncodingId;
pub struct StatementId;
pub struct HashSuiteId;
pub struct ForkRulesetId;
```

Do not add version suffixes. Versioning stays in values and domain separators.

### `TxEnvelope`

Target fields:

```rust
pub struct TxEnvelope {
    ciphertext: Bytes,
    encryption_header: EncryptionHeader,
    payload_commitment: PayloadCommitment,
    ciphertext_commitment: CiphertextCommitment,
    nullifier: NullifierIndex,
    leaf_proof: LeafProof,
    public_meta: PublicMeta,
    tx_commit: TxCommit,
    anchor: ChainAnchor,
    chain_id: u64,
    protocol_version: u8,
}
```

`anchor` is a structured wrapper over the anchor fields:

```rust
pub struct ChainAnchor {
    pub block_hash: B256,
    pub block_number: u64,
    pub state_root: B256,
    pub base_fee_per_gas: U256,
}
```

The serialized transport shape may flatten anchor fields later if RPC ergonomics
benefit from that. Commitment input must always use canonical encoding, not the
serde transport shape.

### `EncryptionHeader`

```rust
pub struct EncryptionHeader {
    pub scheme_id: u16,
    pub key_provider_id: B256,
    pub key_id_or_epoch: Bytes,
    pub public_encryption_transcript: Bytes,
}
```

`ciphertext` excludes `public_encryption_transcript`.

### `PublicMeta`

```rust
pub struct PublicMeta {
    pub gas_limit: u64,
    pub max_fee_per_gas: U256,
    pub max_priority_fee_per_gas: U256,
}
```

Required helpers:

```rust
impl PublicMeta {
    pub fn checked_max_cost(&self) -> Option<U256>;
    pub fn replacement_fee_cap(&self) -> U256;
    pub fn has_replacement_bump(&self, previous: &Self, min_bump: U256) -> bool;
}
```

`has_replacement_bump` should use checked addition and return `false` on
overflow. Later admission code may expose a more specific policy error.

### `NullifierIndex`

```rust
pub struct NullifierIndex(B256);
```

This is the public pool key:

```text
nullifier_index = Keccak256(
  "ghostpool/nullifier-index/v1" || SEC1(Gamma)
)
```

Phase 1 only defines the type. Derivation from `Gamma` belongs to Phase 3.

### `LeafPublicInputs`

```rust
pub struct LeafPublicInputs {
    pub nullifier: NullifierIndex,
    pub payload_commitment: PayloadCommitment,
    pub ciphertext_commitment: CiphertextCommitment,
    pub public_meta_commitment: PublicMetaCommitment,
    pub tx_commit: TxCommit,
    pub anchor: ChainAnchor,
    pub chain_id: u64,
    pub protocol_hash: ProtocolHash,
    pub protocol_version: u8,
}
```

This type lives in `ghostpool-primitives`. Verifier and prover crates consume
it without owning protocol wire types.

## Canonical Encoding

Add a small canonical encoding module, for example:

```text
crates/primitives/src/encoding.rs
```

Required rules:

- fixed-width unsigned integers use big-endian encoding;
- `U256` uses exactly 32-byte big-endian encoding;
- `B256` uses raw 32 bytes;
- `Bytes` and byte slices use `u32_be_len || bytes`;
- structs encode fields in the field order specified here and in the protocol
  spec;
- commitment functions must not consume JSON, serde output, or debug strings.

Suggested internal API:

```rust
pub trait CanonicalEncode {
    fn encode(&self, out: &mut Vec<u8>);

    fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode(&mut out);
        out
    }
}

pub fn encode_u8(out: &mut Vec<u8>, value: u8);
pub fn encode_u16(out: &mut Vec<u8>, value: u16);
pub fn encode_u64(out: &mut Vec<u8>, value: u64);
pub fn encode_u256(out: &mut Vec<u8>, value: U256);
pub fn encode_b256(out: &mut Vec<u8>, value: B256);
pub fn encode_bytes(out: &mut Vec<u8>, value: &[u8]);
```

Phase 1 only needs encoding. Decoding can be added later if a consumer needs it.

## Domain Separators and Commitments

Use Keccak-256 for active wire commitments:

```text
H_wire = Keccak256
```

Add constants:

```rust
pub const PROTOCOL_VERSION: u8 = 1;
pub const DOMAIN_PAYLOAD: &[u8] = b"ghostpool/payload/v1";
pub const DOMAIN_PUBLIC_META: &[u8] = b"ghostpool/public-meta/v1";
pub const DOMAIN_PROTOCOL_HASH: &[u8] = b"ghostpool/protocol-hash/v1";
pub const DOMAIN_ENCRYPTION_BINDING: &[u8] = b"ghostpool/encryption-binding/v1";
pub const DOMAIN_CIPHERTEXT: &[u8] = b"ghostpool/ciphertext/v1";
pub const DOMAIN_TX_COMMIT: &[u8] = b"ghostpool/tx-commit/v1";
pub const DOMAIN_NULLIFIER_INDEX: &[u8] = b"ghostpool/nullifier-index/v1";
```

### Payload Commitment

```rust
pub fn compute_payload_commitment(
    chain_id: u64,
    protocol_version: u8,
    payload: &[u8],
) -> PayloadCommitment;
```

Input:

```text
DOMAIN_PAYLOAD || Encode(chain_id) || Encode(protocol_version) ||
Encode(payload)
```

The payload itself is expected to be the canonical EIP-1559 payload bytes later
defined by `ghostpool-statement`.

### Public Metadata Commitment

```rust
pub fn compute_public_meta_commitment(meta: &PublicMeta) -> PublicMetaCommitment;
```

Input:

```text
DOMAIN_PUBLIC_META || Encode(public_meta)
```

### Protocol Hash

```rust
pub struct ProtocolBinding {
    pub statement_id: Bytes,
    pub encoding_id: Bytes,
    pub hash_suite_id: Bytes,
    pub proof_binding_hash: B256,
    pub fork_ruleset_id: Bytes,
}

pub fn compute_protocol_hash(binding: &ProtocolBinding) -> ProtocolHash;
```

Input:

```text
DOMAIN_PROTOCOL_HASH ||
Encode(statement_id) ||
Encode(encoding_id) ||
Encode(hash_suite_id) ||
Encode(proof_binding_hash) ||
Encode(fork_ruleset_id)
```

### Ciphertext Commitment

```rust
pub fn compute_ciphertext_commitment(
    chain_id: u64,
    protocol_version: u8,
    encryption_header: &EncryptionHeader,
    anchor: &ChainAnchor,
    public_meta_commitment: PublicMetaCommitment,
    nullifier: NullifierIndex,
    payload_commitment: PayloadCommitment,
    ciphertext: &[u8],
) -> CiphertextCommitment;
```

Input:

```text
DOMAIN_CIPHERTEXT ||
EncryptionContext ||
Encode(encryption_header.public_encryption_transcript) ||
Encode(ciphertext)
```

where:

```text
EncryptionContext =
  Encode(DOMAIN_ENCRYPTION_BINDING) ||
  Encode(chain_id) ||
  Encode(protocol_version) ||
  Encode(encryption_header.scheme_id) ||
  Encode(encryption_header.key_provider_id) ||
  Encode(encryption_header.key_id_or_epoch) ||
  Encode(anchor.block_hash) ||
  Encode(anchor.state_root) ||
  Encode(public_meta_commitment) ||
  Encode(nullifier) ||
  Encode(payload_commitment)
```

The domain string inside `EncryptionContext` is length-prefixed bytes to avoid
ambiguous concatenation with following fields.

### Transaction Commitment

```rust
pub fn compute_tx_commit(
    chain_id: u64,
    protocol_version: u8,
    protocol_hash: ProtocolHash,
    payload_commitment: PayloadCommitment,
    ciphertext_commitment: CiphertextCommitment,
    nullifier: NullifierIndex,
    public_meta_commitment: PublicMetaCommitment,
    anchor: &ChainAnchor,
) -> TxCommit;
```

Input:

```text
DOMAIN_TX_COMMIT ||
Encode(chain_id) ||
Encode(protocol_version) ||
Encode(protocol_hash) ||
Encode(payload_commitment) ||
Encode(ciphertext_commitment) ||
Encode(nullifier) ||
Encode(public_meta_commitment) ||
Encode(anchor.block_hash) ||
Encode(anchor.block_number) ||
Encode(anchor.state_root) ||
Encode(anchor.base_fee_per_gas)
```

## Poseidon2 Policy

Phase 1 removes Poseidon2 from active wire commitment helpers. The old
implementation remains available through archived code; the active public
commitment API uses Keccak-256 and canonical encoding.

## Error Model

Add primitive-level errors only for construction and deterministic local checks:

```rust
pub enum BuildError {
    MissingField(&'static str),
    InvalidChainId,
    InvalidProtocolVersion,
}
```

Do not add admission-policy errors to primitives. Admission errors belong in
`ghostpool-mempool`.

Builder rules:

- `chain_id` is required and must be nonzero;
- `protocol_version` is required and must equal supported versions for now;
- every envelope field is required;
- builder does not compute commitments implicitly unless the method name makes
  that explicit.

## Test Plan

### Unit Tests

- `PublicMeta` encoding excludes protocol version.
- `PublicMeta::checked_max_cost()` returns `None` on overflow.
- replacement bump returns `false` on checked-add overflow.
- `TxEnvelopeBuilder` rejects missing `chain_id`.
- `TxEnvelopeBuilder` rejects `chain_id == 0`.
- `TxEnvelopeBuilder` rejects missing `protocol_version`.
- `TxEnvelope::size()` includes all new public fields.
- `LeafPublicInputs` hash/encoding is deterministic.

### Commitment Vectors

Add fixed expected outputs for:

- non-empty payload commitment;
- public metadata commitment;
- protocol hash;
- ciphertext commitment with non-empty transcript and ciphertext;
- transaction commitment;
- nullifier index from fixed SEC1 bytes if the helper is included in Phase 1.

The expected outputs should be hard-coded constants in tests, not recomputed
with the same helper and compared to itself.

### Regression Tests

- changing any envelope field changes `tx_commit`;
- changing encryption transcript changes `ciphertext_commitment`;
- changing ciphertext changes `ciphertext_commitment`;
- changing anchor state root changes `tx_commit`;
- changing base fee changes `tx_commit`;
- changing protocol version changes payload and tx commitments.

## Review Questions

Gate A:

- Do all active Rust type names read like final protocol API names?
- Are there any remaining wallet/client SDK concepts in primitives?
- Does `PublicMeta` contain only public fee/gas metadata?
- Can a wildcard chain ID still be constructed by default?
- Does `LeafPublicInputs` live in primitives?

Gate C subset:

- Are all active wire commitments Keccak-256 based?
- Is every commitment input canonical and field-order-stable?
- Are domain separator versions explicit?
- Are Poseidon2 helpers removed from active public wire commitment APIs?
- Are commitment vectors deterministic and hard-coded?

## Migration Steps

1. Add newtype wrappers for commitments and `NullifierIndex`.
2. Add `encoding.rs` and canonical encode implementations.
3. Replace `PublicMeta.version` with top-level `TxEnvelope.protocol_version`.
4. Add `EncryptionHeader` and `ChainAnchor`.
5. Add `LeafPublicInputs` to primitives.
6. Replace Poseidon2 public commitment helpers with Keccak-256 helpers.
7. Update `TxEnvelope` and `TxEnvelopeBuilder`.
8. Update primitive tests and vectors.
9. Update verifier/prover imports to use primitive `LeafPublicInputs`.
10. Update mempool/validator test helpers enough to compile.

## Exit Criteria

- `ghostpool-primitives` exposes the target active API.
- No version suffixes are introduced.
- `PublicMeta.version` is removed.
- `chain_id == 0` is rejected at construction/admission helper boundaries.
- Active wire commitment helpers use Keccak-256.
- Canonical encoding is test-vector-covered.
- `LeafPublicInputs` is owned by primitives.
- `cargo fmt --check` passes.
- `cargo test --workspace --all-targets` passes.

## Implementation Review

Date: 2026-05-09

Outcome: Phase 1 implemented.

Implemented:

- added canonical encoding helpers;
- added commitment newtypes;
- added `EncryptionHeader`;
- added `ChainAnchor`;
- renamed the public pool key type to `NullifierIndex`;
- moved `LeafPublicInputs` into `ghostpool-primitives`;
- removed `PublicMeta.version`;
- added top-level `TxEnvelope.protocol_version`;
- made `chain_id` mandatory and rejected `chain_id == 0`;
- replaced active wire commitment helpers with Keccak-256 canonical
  commitments;
- removed Poseidon2 from the active workspace dependencies and primitive API;
- updated proof, mempool, validator, and integration tests to the new primitive
  API.

Verification:

```bash
cargo fmt --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
```

Notes:

- `cargo test --workspace --all-targets` must be run outside the filesystem
  sandbox because validator RPC e2e tests bind localhost sockets.
- `InsecureFixtureVerifier` remains a deterministic test backend only.
- Admission still uses the existing `ChainProvider` freshness boundary; the
  full `ChainAnchorProvider` split is Phase 2.
- Statement correctness, H2C, DLEQ, and EIP-1186 checks remain Phase 3 work.

## Open Risks

- `ChainAnchor` as a nested struct is cleaner for Rust, but RPC transport may
  prefer flattened fields. Do not let serde ergonomics define commitment input.
- `ProtocolBinding` may need more precise IDs once Phase 3 and Phase 4 freeze
  statement and backend manifests. Phase 1 should make the field shape stable
  without pretending final IDs are known.
