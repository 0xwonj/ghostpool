# GhostPool Protocol Spec

Date: 2026-05-08

Status: draft for implementation. This document supersedes the older research
notes as the active implementation target. It intentionally describes the narrow protocol
needed for a paper-grade prototype, not the full long-term GhostPool design.

## 1. Scope

GhostPool is a private admission protocol for encrypted Ethereum
transactions.

The core claim is:

> GhostPool hides sender and nonce from admission validators under client-side
> witness generation and ZK soundness, while preserving enough transaction-pool
> admission checks to reject invalid proof statements, duplicate nullifiers,
> stale anchors, and under-resourced head-of-line transactions against a fresh
> anchor. Ciphertext/payload mismatch is detected by the authenticated opening
> adapter after decryption.

The claim is deliberately narrow. GhostPool intentionally leaks:

- public fee and gas metadata;
- ciphertext size;
- payload commitment and later payload equality;
- anchor block hash and state root;
- submission timing;
- same-slot equality through the public nullifier;
- sender/nonce if the same slot later enters through a plaintext compatibility
  path or is revealed by decryption/inclusion.

## 2. Non-Goals

GhostPool does not claim:

- private future transactions;
- full queued transaction-pool semantics;
- fee/gas privacy;
- network-origin privacy;
- threshold-encryption liveness;
- pending transaction privacy after key release;
- builder privacy;
- MEV prevention;
- account abstraction or EIP-7702 support;
- contract-creation transactions in the first checker;
- complete encrypted mempool protocol design.

## 3. System Model

### 3.1 Participants

- **Client / prover:** owns the hidden transaction and account key, retrieves
  private witnesses, constructs the encrypted payload, derives the nullifier, and
  generates the leaf proof.
- **Admission validator / sidecar:** receives encrypted envelopes, checks public
  commitments, chain freshness, pool policy, and leaf proofs. It must not learn
  the hidden sender or nonce.
- **Chain anchor provider:** gives validators public canonical chain data:
  headers, state roots, base fee, current height, and reorg events.
- **Private witness provider:** gives clients/provers address-dependent witnesses
  such as EIP-1186 account proofs. This role is not part of validator admission.
  It is trusted for address privacy unless it is a local node or an
  anonymity-preserving witness service. GhostPool does not hide sender or
  nonce from the witness provider used by the prover.
- **Encrypted mempool adapter:** supplies an authenticated ciphertext opening
  relation compatible with GhostPool's payload commitment.

### 3.2 Provider Split

The provider split is mandatory for the privacy claim.

```text
ChainAnchorProvider      validator side, public canonical chain data
PrivateWitnessProvider   client/prover side, address-dependent witnesses
```

For encrypted submissions, the validator must not call:

```text
eth_getProof(hidden_address, ...)
```

because doing so reveals the sender to the sidecar or RPC provider. The
client/prover is responsible for fetching and verifying address-dependent
witnesses before producing the leaf proof.

Validator-side chain queries are limited to public anchor checks:

```text
block_info(anchor_block_hash)
state_root(anchor_block_hash)
base_fee(anchor_block_hash or current head)
canonicality/freshness/reorg state
```

### 3.3 Admission Domain Assumption

GhostPool's shared nullifier security holds inside an admission domain where
every slot-consuming plaintext and encrypted path publishes or proves the
canonical slot nullifier.

If a normal Ethereum plaintext transaction bypasses GhostPool and consumes
`(address, nonce)` without a GhostPool nullifier artifact, validators cannot
derive the matching encrypted nullifier. Such a bypass can leave an older
encrypted proof admitted until freshness expiry.

The prototype may use a closed admission domain. A deployment must specify
how included plaintext nullifier artifacts remain available across the reorg
horizon. Acceptable mechanisms include:

- sidecar block logs;
- builder commitments to included nullifier artifacts;
- on-chain extension fields;
- or another bounded consensus mechanism over consumed nullifiers.

## 4. Objects and Notation

- `chain_id`: EIP-155 chain ID.
- `protocol_version`: GhostPool protocol version.
- `anchor_block_hash`: canonical block hash used for freshness.
- `anchor_block_number`: canonical block number for the anchor.
- `anchor_state_root`: state root from the anchor block header.
- `anchor_base_fee_per_gas`: base fee from the anchor block header.
- `W`: freshness window in blocks.
- `payload`: canonical hidden transaction payload.
- `payload_commitment`: commitment to `payload`.
- `ciphertext`: encrypted payload bytes.
- `encryption_header`: public encryption scheme metadata and transcript bytes
  required to verify `ciphertext_commitment`.
- `ciphertext_commitment`: admission-time commitment to ciphertext bytes,
  encryption transcript, and GhostPool encryption context.
- `public_meta`: public fee/gas metadata used by admission and builder policy.
- `public_meta_commitment`: commitment to `public_meta`.
- `Gamma`: canonical slot-nullifier group element.
- `nullifier_index`: local pool key derived from `Gamma`.
- `tx_commit`: envelope-level commitment binding public inputs.

## 5. Envelope Format

The encrypted envelope is:

```text
TxEnvelope {
  ciphertext: bytes,
  encryption_header: EncryptionHeader,
  payload_commitment: B256,
  ciphertext_commitment: B256,
  nullifier: NullifierIndex,
  leaf_proof: bytes,
  public_meta: PublicMeta,
  tx_commit: B256,
  anchor_block_hash: B256,
  anchor_block_number: u64,
  anchor_state_root: B256,
  anchor_base_fee_per_gas: U256,
  chain_id: u64,
  protocol_version: u8,
}
```

`nullifier` in the active pool is the index:

```text
nullifier_index = Keccak256(
  "ghostpool/nullifier-index/v1" || SEC1(Gamma)
)
```

The canonical cryptographic nullifier is `Gamma`. Implementations may choose to
store `SEC1(Gamma)` alongside the index for debugging, plaintext certificates,
or future compatibility.

### 5.1 Public Metadata

For this prototype:

```text
PublicMeta {
  gas_limit: u64,
  max_fee_per_gas: U256,
  max_priority_fee_per_gas: U256,
}
```

These fields are intentionally public. They are not privacy claims.

### 5.2 Encryption Header

```text
EncryptionHeader {
  scheme_id: u16,
  key_provider_id: B256,
  key_id_or_epoch: bytes,
  public_encryption_transcript: bytes,
}
```

`ciphertext` excludes `public_encryption_transcript`. Validators recompute
`ciphertext_commitment` from `ciphertext`, `encryption_header`, and the public
GhostPool encryption context.

## 6. Canonical Wire Encoding

Commitment inputs use a canonical binary encoding. JSON, Serde output, and
implementation-specific debug formats must never be commitment inputs.

Rules:

- fixed-width unsigned integers use big-endian encoding;
- `U256` uses 32-byte big-endian encoding;
- `B256` uses its 32 raw bytes;
- byte arrays use `u32_be_len || bytes`;
- structs are encoded in the exact field order specified in this document;
- optional fields are encoded as `0x00` for none or `0x01 || value` for some;
- lists are encoded as `u32_be_count || item_0 || ... || item_n`;
- enum-like identifiers use their specified fixed-width integer encoding.

Every commitment function must have deterministic test vectors covering at least
one non-empty value for every variable-length field.

## 7. Commitments

All commitments use domain-separated encodings. The exact binary encoding must
be canonical and test-vector-covered before implementation.

Unless explicitly stated otherwise:

```text
H_wire = Keccak256
```

Wire commitments use `H_wire`. Proof backends may use internal hashes only if
they constrain their output to the same public wire digest.

### 7.1 Payload Commitment

```text
payload_commitment =
  H_wire("ghostpool/payload/v1" || chain_id || protocol_version || payload)
```

The payload is:

```text
0x02 || rlp([
  chain_id,
  nonce,
  max_priority_fee_per_gas,
  max_fee_per_gas,
  gas_limit,
  to,
  value,
  data,
  access_list,
  y_parity,
  r,
  s
])
```

For this prototype, `to` must be present.

### 7.2 Public Metadata Commitment

```text
public_meta_commitment =
  H_wire("ghostpool/public-meta/v1" || Encode(public_meta))
```

### 7.3 Protocol Hash

```text
protocol_hash = H_wire(
  "ghostpool/protocol-hash/v1" ||
  statement_id ||
  encoding_id ||
  hash_suite_id ||
  verifier_key_hash ||
  fork_ruleset_id
)
```

`protocol_hash` binds the proof statement, commitment encoding, hash suite,
proof verifier key, and Ethereum fork ruleset used by the checker.

### 7.4 Ciphertext Commitment

Let:

```text
EncryptionContext = Encode(
  "ghostpool/encryption-binding/v1",
  chain_id,
  protocol_version,
  encryption_header.scheme_id,
  encryption_header.key_provider_id,
  encryption_header.key_id_or_epoch,
  anchor_block_hash,
  anchor_state_root,
  public_meta_commitment,
  nullifier_index,
  payload_commitment
)
```

Then:

```text
ciphertext_commitment =
  H_wire(
    "ghostpool/ciphertext/v1" ||
    EncryptionContext ||
    encryption_header.public_encryption_transcript ||
    ciphertext
  )
```

### 7.5 Transaction Commitment

```text
tx_commit = H_wire(
  "ghostpool/tx-commit/v1" ||
  chain_id ||
  protocol_version ||
  protocol_hash ||
  payload_commitment ||
  ciphertext_commitment ||
  nullifier_index ||
  public_meta_commitment ||
  anchor_block_hash ||
  anchor_block_number ||
  anchor_state_root ||
  anchor_base_fee_per_gas
)
```

The leaf proof must bind to `tx_commit` and the public inputs used to derive it.

## 8. Nullifier Scheme

GhostPool uses an ECVRF-compatible account-slot key.

```text
slot = Encode(
  "ghostpool/nullifier/v1",
  chain_id,
  protocol_version,
  address,
  nonce
)

B_slot = HashToCurve_secp256k1_XMD_SHA256_SSWU_RO(slot)
Gamma = sk * B_slot
nullifier_index = Keccak256(
  "ghostpool/nullifier-index/v1" || SEC1(Gamma)
)
```

`sk` is the Ethereum account signing scalar and `address = Addr(sk * G)`.

### 8.1 Encrypted Path

The encrypted leaf proof proves:

```text
pk = sk * G
address = Addr(pk)
B_slot = H2C(slot)
Gamma = sk * B_slot
nullifier_index = H_wire("ghostpool/nullifier-index/v1" || SEC1(Gamma))
```

using the same hidden `sk`, `address`, and `nonce` used by the transaction
authorization and account proof relation.

### 8.2 Plaintext Compatibility Path

A plaintext transaction in the GhostPool admission domain must carry:

```text
SEC1(Gamma)
DLEQProof
```

The validator recovers `pk` and `address` from the ordinary transaction
signature, computes `B_slot`, and verifies a DLEQ / Chaum-Pedersen proof:

```text
pk    = sk * G
Gamma = sk * B_slot
```

The DLEQ transcript must include:

```text
DST = "ghostpool/dleq/v1"
chain_id
protocol_version
tx_type
address
nonce
G
pk
B_slot
Gamma
```

All points must use canonical compressed SEC1 encoding. Verifiers must reject
invalid points and identity points. Challenge derivation, nonce derivation,
scalar reduction, and verification MUST follow RFC 9497-style Fiat-Shamir DLEQ
machinery with GhostPool domain separation.

Required suite identifiers:

```text
H2C_SUITE = "secp256k1_XMD:SHA-256_SSWU_RO_"
H2C_DST   = "GHOSTPOOL-V1-NULLIFIER-H2C-SECP256K1_XMD:SHA-256_SSWU_RO_"
DLEQ_DST  = "GHOSTPOOL-V1-DLEQ-SECP256K1-SHA256"
```

### 8.3 Nullifier Security Properties

GhostPool relies on:

- **slot correctness:** honest derivation for the same `(address, nonce)` yields
  the same `Gamma` and `nullifier_index`;
- **slot unforgeability:** adversaries cannot produce a valid nullifier proof for
  an account slot without the signing scalar;
- **slot hiding:** given `G`, `pk = skG`, `B_slot`, and `Gamma`, observers cannot
  efficiently distinguish whether `Gamma = skB_slot` for a guessed slot;
- **shared namespace:** all slot-consuming paths in the admission domain publish
  or prove the same slot key.

Assumptions:

- ECDLP hardness in secp256k1;
- DDH-style hardness in secp256k1 for slot hiding;
- random-oracle behavior of the RFC 9380 hash-to-curve map;
- Fiat-Shamir DLEQ soundness;
- address collision resistance for account-slot uniqueness;
- ZK proof soundness on the encrypted path.

## 9. Leaf Proof Relation

The leaf proof proves private head-of-line admission for one hidden
EIP-1559 transaction against one EIP-1186 account proof.

### 9.1 Public Inputs

```text
LeafPublicInputs {
  nullifier_index,
  payload_commitment,
  ciphertext_commitment,
  public_meta_commitment,
  tx_commit,
  anchor_block_hash,
  anchor_block_number,
  anchor_state_root,
  anchor_base_fee_per_gas,
  chain_id,
  protocol_hash,
  protocol_version,
}
```

### 9.2 Private Witnesses

The private witness contains:

```text
hidden_eip1559_transaction
signature_secret_or_equivalent_signature_witness
account_proof_witness
canonical_payload_opening
nullifier_witness
```

The validator never receives these witnesses.

Production proving must be local or use a construction that never exports the
Ethereum signing scalar. Reported remote-prover measurements must use
non-custodial/blinded witnesses or be labeled unsafe for real accounts.

### 9.3 Transaction and Signature Checks

The proof must assert:

```text
tx.type == 0x02
tx.chain_id == public chain_id
tx.to is present
tx encoding is canonical EIP-1559 RLP
signature preimage is the EIP-1559 signing payload
signature y_parity is valid
r and s are nonzero and in range
s is low-s
signature recovers pk
address = Addr(pk)
```

### 9.4 Account Proof Checks

The proof must verify an EIP-1186 account proof against `anchor_state_root`.

The account proof relation is:

```text
state_trie_key = Keccak256(address)
MPTVerify(accountProof, state_trie_key, anchor_state_root) = account_rlp
account_rlp = RLP([nonce, balance, storageRoot, codeHash])
```

The verifier must implement canonical Ethereum MPT semantics:

- canonical RLP;
- hex-prefix nibble paths;
- branch nodes;
- extension nodes;
- leaf nodes;
- inline node references;
- hashed node references;
- absence proofs;
- default empty account handling.

The decoded account fields used by the proof must equal the fields obtained from
the trie proof. RPC-returned account fields are not trusted unless reconstructed
from the proof.

### 9.5 Head-of-Line and Sender Validity Checks

The proof must assert:

```text
account.nonce == tx.nonce
tx.nonce < 2^64 - 1
account.codeHash == EMPTY_CODE_HASH
```

`EMPTY_CODE_HASH` is the Keccak-256 hash of empty bytecode. this prototype does not support
EIP-7702 or delegated account execution.

### 9.6 Gas, Fee, and Solvency Checks

The proof must assert:

```text
tx.gas_limit >= intrinsic_gas(tx.data, tx.access_list, tx.to)
tx.max_fee_per_gas >= tx.max_priority_fee_per_gas
checked_cost = tx.value + tx.gas_limit * tx.max_fee_per_gas
checked_cost does not overflow U256
account.balance >= checked_cost
```

Intrinsic gas for this prototype:

```text
21000
+ 16 * nonzero_calldata_bytes
+ 4 * zero_calldata_bytes
+ 1900 * access_list_storage_key_count
+ 2400 * access_list_address_count
```

The first checker excludes contract-creation transactions, so the first checker does not need
to implement creation-specific intrinsic gas rules or initcode metering. A later
extension may remove this restriction by adopting the active fork's full
intrinsic-gas schedule.

The proof also binds public metadata:

```text
public_meta.gas_limit == tx.gas_limit
public_meta.max_fee_per_gas == tx.max_fee_per_gas
public_meta.max_priority_fee_per_gas == tx.max_priority_fee_per_gas
```

### 9.7 Base-Fee Policy

The proof must assert:

```text
header(anchor_block_hash).base_fee_per_gas == anchor_base_fee_per_gas
tx.max_fee_per_gas >= anchor_base_fee_per_gas
```

The validator must independently check the same header field from canonical
chain data. Pending transactions must still be rechecked as the chain head
changes.

The validator must enforce:

```text
tx.max_fee_per_gas >= admission_base_fee_per_gas
```

where `admission_base_fee_per_gas` is derived from canonical chain data at
admission time. Pending entries must be revalidated or expired when chain
updates make their public fee metadata insufficient under local policy.

### 9.8 Nullifier and Commitment Checks

The proof must assert:

```text
Gamma = sk * H2C(chain_id, protocol_version, address, tx.nonce)
nullifier_index = H_wire("ghostpool/nullifier-index/v1" || SEC1(Gamma))
payload opens payload_commitment
public_meta opens public_meta_commitment
tx_commit is correctly computed
```

The hidden payload committed by `payload_commitment` must be the same EIP-1559
transaction checked above.

## 10. Encrypted Opening Adapter

GhostPool does not mandate one threshold-encryption or encrypted-mempool
scheme. It specifies an authenticated opening interface.

### 10.1 Admission-Time Binding

At admission time, validators can check:

```text
ciphertext_commitment ==
  H_wire("ghostpool/ciphertext/v1" || EncryptionContext || transcript || ciphertext)
```

This binds ciphertext bytes, the public encryption transcript, and the public
GhostPool context. It does not prove that the ciphertext decrypts to the payload
committed inside the leaf proof.

### 10.2 Decryption-Time Opening

An adapter is GhostPool-compatible only if:

```text
Open(EncryptionContext, payload_commitment, ciphertext, decryption_transcript)
  returns payload only if:
    1. transcript/key/share verification succeeds for EncryptionContext;
    2. ciphertext authentication succeeds for EncryptionContext and payload_commitment;
    3. CommitPayload(EncryptionContext, payload) == payload_commitment.
```

The preferred KEM/DEM profile is:

```text
dem_key = KDF(KEM_shared_secret, EncryptionContext)
ciphertext = AEAD.Seal(
  key = dem_key,
  aad = EncryptionContext,
  plaintext = CanonicalPayloadEnvelope {
    payload,
    payload_commitment,
  }
)
```

AEAD associated data alone is insufficient. The decrypted payload must be checked
against `payload_commitment`.

### 10.3 Opening State Machine

Because admission validators generally cannot decrypt before admission, 
must model late failures:

```text
admitted_pre_decryption
opened_valid
opened_invalid_payload_commitment
opened_invalid_ciphertext
expired_unopened
```

The implementation and evaluation must include a workload where a sender
submits a valid proof for one payload but a ciphertext that opens to another
payload or fails authentication.

### 10.4 Adapter Claims

If the prototype does not implement a concrete Shutter, MDE, or batched-threshold
adapter, the paper must say:

```text
GhostPool evaluates GhostPool admission against an abstract authenticated-opening
interface. It does not claim threshold-encryption liveness, pending transaction
privacy, early-decryption resistance, or MEV mitigation.
```

## 11. Validator Admission Algorithm

Given `TxEnvelope E`, the validator runs:

```text
1. Decode and size checks.
2. Domain checks:
   - chain_id matches local domain;
   - protocol_version is supported.
3. Public metadata checks:
   - version matches protocol_version;
   - max_fee_per_gas >= max_priority_fee_per_gas;
   - gas_limit and fee fields satisfy local bounds.
4. Commitment checks:
   - public_meta_commitment;
   - ciphertext_commitment;
   - tx_commit.
5. Nullifier checks:
   - nullifier_index is not confirmed/spent;
   - replacement policy if pending entry already exists.
6. Anchor checks:
   - anchor_block_hash is canonical;
   - anchor_block_number matches chain view;
   - anchor is within freshness window W;
   - state_root(anchor_block_hash) == anchor_state_root;
   - header(anchor_block_hash).base_fee_per_gas == anchor_base_fee_per_gas;
   - base-fee admission policy is satisfied.
7. Leaf proof verification.
8. Insert or replace in the nullifier-keyed verified pool.
```

Checks should remain ordered from cheap deterministic rejection to expensive
proof verification.

## 12. Replacement Policy

Replacement is defined by nullifier equality, not visible sender/nonce.

A new envelope may replace a pending envelope with the same `nullifier_index`
only if local policy accepts the public fee metadata bump:

```text
checked(new.max_fee_per_gas >= old.max_fee_per_gas + min_replacement_bump)
checked(new.max_priority_fee_per_gas >= old.max_priority_fee_per_gas + min_replacement_bump)
```

The active policy uses public fee-cap and priority-fee bump as the active policy. Future
policies may consider local builder scoring or encrypted auction rules, but
those are not part of this spec.

## 13. Freshness, Confirmation, and Reorgs

### 13.1 Freshness

An anchor is fresh if:

```text
anchor_block_hash is canonical
anchor_block_number in [current_height - W, current_height]
state_root(anchor_block_hash) == anchor_state_root
header(anchor_block_hash).base_fee_per_gas == anchor_base_fee_per_gas
```

### 13.2 Confirmation

When a block confirms a slot-consuming transaction in the GhostPool admission
domain, the sidecar must mark its `nullifier_index` as confirmed and remove any
pending entry with that nullifier.

Confirmed nullifiers must be retained at least over the reorg horizon.

### 13.3 Reorgs

On reorg:

```text
1. Remove nullifiers confirmed only by reverted blocks.
2. Add nullifiers confirmed by new canonical blocks.
3. Update current height and canonical anchor window.
4. Revalidate or expire pending entries affected by freshness, state-root, or
   base-fee policy changes.
```

## 14. Claims, Leakage, and Evidence

| Property | Adversary | Trusted Component | Leakage | Evidence |
| --- | --- | --- | --- | --- |
| Sender/nonce hidden during encrypted admission | Admission validator and gossip observer | Client-side witness generation, ZK soundness | fee/gas, ciphertext length, payload commitment, timing, anchor, same-slot equality | proof relation, envelope inspection |
| Invalid against committed fresh anchor rejected | Malicious submitter | Leaf proof backend, anchor provider | public metadata | native checker tests, proof tests |
| Duplicate slot conflicts detected | Malicious submitter | shared nullifier namespace assumption | same-slot equality | pool tests, DLEQ/nullifier tests |
| Stale roots bounded | Malicious submitter | canonical chain provider | anchor block/root | freshness tests, reorg tests |
| Bad ciphertext opening detected | Malicious submitter | encrypted-opening adapter | late failure state | valid-proof/bad-ciphertext workload |
| DoS work bounded by admission order | spam submitter | local rate limits and proof verifier | rejection reasons | benchmark workloads |

## 15. Proof Backend Requirements

The first real backend should be:

```text
native statement checker
-> deterministic test vectors
-> SP1 implementation
-> RISC Zero comparison before paper evaluation
```

### 15.1 Backend Trust Table

Every proof backend evaluation must record:

```text
backend
backend version
proof mode
setup assumptions
proof privacy / ZK status
remote prover assumptions
verifier key
guest image hash
public input encoding hash
dev/fake proof modes disabled
hardware
local vs remote proving
```

### 15.2 SP1

SP1 is the first implementation backend because it provides fast iteration over
Rust code and a practical Ethereum verifier path.

The evaluation must distinguish:

- SP1 PLONK for trust-minimized claims;
- SP1 Groth16 for Ethereum-cost optimized measurements, with setup assumptions
  disclosed.

### 15.3 RISC Zero

RISC Zero is a required comparator before paper submission. The same native
statement and witness set should be ported to RISC Zero to avoid making
SP1-specific performance look like GhostPool-intrinsic performance.

Dev or fake receipt modes must be disabled in all reported measurements.

### 15.4 Later Backends

OpenVM and Plonky3 are plausible long-term optimization paths after the
statement is stable. Halo2 and arkworks are deferred unless a specific bottleneck
justifies custom circuit work.

## 16. Evaluation Requirements

### 16.1 Workloads

The evaluation must include:

- valid fresh envelopes;
- stale anchors;
- invalid commitments;
- invalid proofs;
- duplicate nullifiers;
- replacement attempts with and without sufficient bump;
- confirmed-nullifier readmission;
- under-base-fee submissions;
- below-intrinsic-gas submissions;
- sender-code-hash invalid submissions;
- valid-proof/bad-ciphertext submissions;
- reorg-window scenarios;
- hot-account conflict scenarios;
- replayed mainnet block traces where feasible;
- sampled public mempool traces if available.

### 16.2 Metrics

Minimum metrics:

```text
ghostpool_admission_total{result,reason}
ghostpool_admission_latency_seconds
ghostpool_proof_verify_latency_seconds
ghostpool_pool_size
ghostpool_pool_bytes
ghostpool_nullifier_conflicts_total
ghostpool_replacements_total{result}
ghostpool_stale_anchor_total
ghostpool_reth_rpc_latency_seconds{method}
ghostpool_reth_rpc_errors_total{method}
decrypt_open_fail_total
valid_proof_bad_ciphertext_total
prover_wall_time_seconds
prover_cpu_seconds
prover_peak_rss_bytes
envelope_bytes{component}
admission_work_per_rejected_byte
```

### 16.3 Artifacts

Each run should produce:

```text
bench-results/<date>/config.toml
bench-results/<date>/machine.json
bench-results/<date>/backend-manifest.json
bench-results/<date>/workload.jsonl
bench-results/<date>/summary.csv
bench-results/<date>/plots/
```

## 17. Implementation Milestones

### Milestone 1: Spec-Aligned Primitives

- Add `anchor_state_root`, `anchor_block_number`, and
  `anchor_base_fee_per_gas`.
- Split `payload_commitment` from `ciphertext_commitment`.
- Add `EncryptionHeader`.
- Define `EncryptionContext`.
- Define canonical nullifier `Gamma` and `nullifier_index`.
- Update `LeafPublicInputs`.

### Milestone 2: Native Statement Checker

- Implement EIP-1559 parsing and signature constraints.
- Implement intrinsic gas.
- Implement EIP-1186 MPT account proof verification.
- Implement nonce, code-hash, solvency, and checked arithmetic rules.
- Implement secp256k1 H2C nullifier derivation and DLEQ verification.
- Generate deterministic vectors from a client/prover-side witness path.

### Milestone 3: Chain Anchor Provider

- Add validator-side canonical block lookup.
- Add state-root lookup by block hash.
- Add base-fee lookup by block hash/head.
- Add EIP-1898-style exact block query support for client/prover witness tools
  where possible.

### Milestone 4: Proof Backends

- Add SP1 backend behind `LeafVerifier`.
- Pin proof mode and verifying key.
- Add RISC Zero comparator backend before paper evaluation.

### Milestone 5: Admission and Evaluation Harness

- Update validator admission to the spec-defined public fields.
- Add post-decryption opening states.
- Add Criterion microbenchmarks.
- Add Tokio HTTP load harness.
- Add metrics and reproducible artifact output.

## 18. Implementation Note

The current Rust workspace predates this spec. In particular, the active
`TxEnvelope`, `LeafPublicInputs`, and admission pipeline lack several 
fields, and current admission allows `chain_id == 0` as a compatibility
wildcard. Spec-compliant implementation must reject wildcard chain IDs and
migrate the public API to the protocol objects above.

## 19. Sources

- RFC 9380, hashing to elliptic curves:
  <https://www.rfc-editor.org/rfc/rfc9380.html>
- RFC 9497, VOPRF and DLEQ machinery:
  <https://www.rfc-editor.org/rfc/rfc9497.html>
- RFC 9381, VRF security model:
  <https://www.rfc-editor.org/rfc/rfc9381.html>
- RFC 5116, AEAD:
  <https://www.rfc-editor.org/rfc/rfc5116>
- RFC 9180, HPKE:
  <https://www.rfc-editor.org/rfc/rfc9180>
- EIP-155, chain ID replay protection:
  <https://eips.ethereum.org/EIPS/eip-155>
- EIP-1559, EIP-1559 transaction validity:
  <https://eips.ethereum.org/EIPS/eip-1559>
- EIP-1186, `eth_getProof`:
  <https://eips.ethereum.org/EIPS/eip-1186>
- EIP-1898, block-hash RPC state queries:
  <https://eips.ethereum.org/EIPS/eip-1898>
- EIP-2, low-s signature rule:
  <https://eips.ethereum.org/EIPS/eip-2>
- EIP-3607, sender code rejection:
  <https://eips.ethereum.org/EIPS/eip-3607>
- EIP-2681, account nonce limit:
  <https://eips.ethereum.org/EIPS/eip-2681>
- EIP-2930, access-list transaction intrinsic gas basis:
  <https://eips.ethereum.org/EIPS/eip-2930>
- EIP-7702, delegated EOA semantics:
  <https://eips.ethereum.org/EIPS/eip-7702>
- ERC-7524 / PLUME:
  <https://eips.ethereum.org/EIPS/eip-7524>
- Reth `StateProofProvider`:
  <https://reth.rs/docs/reth/providers/trait.StateProofProvider.html>
- SP1 proof types:
  <https://docs.succinct.xyz/docs/sp1/generating-proofs/proof-types>
- SP1 security model:
  <https://docs.succinct.xyz/docs/sp1/security/security-model>
- RISC Zero receipt docs:
  <https://docs.rs/risc0-zkvm/latest/risc0_zkvm/struct.Receipt.html>
