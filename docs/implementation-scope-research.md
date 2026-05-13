# GhostPool Implementation Scope Research

Date: 2026-05-08

Status: superseded research snapshot. The active implementation roadmap is
`docs/implementation-master-plan.md`; the active proof/verifier/prover boundary
is `docs/design/phase-4r-proof-verifier-prover-boundary.md`.

This document records the research decisions needed before turning the current
GhostPool skeleton into a paper-grade implementation. It is intentionally scoped
to the next implementable milestone, not the full long-term protocol.

The target paper claim is:

> GhostPool provides a private admission layer for encrypted mempools: it hides
> sender and nonce during admission while preserving authorization, nonce,
> solvency, same-slot conflict detection, freshness, and DoS-aware rejection.

## Executive Recommendation

The next implementation should be:

```text
Reth-backed sidecar
-> EIP-1186 account-proof witness path
-> native Rust leaf-statement checker
-> first real proof backend through SP1 zkVM
-> benchmark and workload harness
```

Keep `InsecureFixtureVerifier` only as a fast systems baseline. Do not revive
the archived Plonky3 implementation as the first active proof backend. The proof
statement is still moving, and a zkVM path gives a faster route to an end-to-end
real proof over Ethereum account state.

The most important spec correction before implementation is:

```text
Current active code: anchor_block_hash
Paper-grade proof:  anchor_block_hash + anchor_state_root
```

The sidecar should verify that `anchor_block_hash` is canonical and recent, then
resolve its `anchor_state_root`. The leaf proof should bind to the state root.

## Implementation Scope

### In Scope

- Private head-of-line admission for EIP-1559 transactions.
- Public EIP-1559 fee/gas metadata.
- Encrypted payload commitment binding.
- Canonical fresh-anchor policy.
- Nullifier-keyed pending pool.
- Replacement by same nullifier with fee-cap bump.
- Confirmed-nullifier pruning and reorg handling.
- Reth-backed state root and account proof retrieval.
- Native statement checker with deterministic test vectors.
- SP1 zkVM proof backend behind the existing `LeafVerifier` boundary.
- Benchmark harness for admission latency, verification throughput, invalid
  workload behavior, bandwidth overhead, and nullifier pruning.

### Out of Scope

- Private future transactions.
- Dependency proofs or continuation tokens.
- Recursive aggregation.
- Full fee/gas privacy.
- Network-origin privacy.
- Complete encrypted mempool protocol design.
- Builder privacy or MEV elimination claims.
- Account abstraction and EIP-7702 support.
- Direct Reth MDBX historical-state reconstruction as the first integration.

## Protocol Object Decisions

### Envelope Fields

The active envelope should evolve toward:

```text
TxEnvelope {
  ciphertext,
  payload_commitment,
  ciphertext_commitment,
  nullifier,
  leaf_proof,
  public_meta,
  tx_commit,
  anchor_block_hash,
  anchor_state_root,
  chain_id,
  protocol_version,
}
```

`anchor_block_hash` is used by the validator to check canonicality and freshness.
`anchor_state_root` is used by the proof relation to verify the account proof.
Both should be bound into `tx_commit` or a successor envelope commitment.

### Leaf Public Inputs

The proof public inputs should include:

```text
nullifier
payload_commitment
ciphertext_commitment
public_meta_commitment
tx_commit
anchor_block_hash
anchor_state_root
chain_id
protocol_hash
protocol_version
```

The proof itself does not need to prove that the block hash maps to the state
root in the first implementation. The sidecar can enforce that with its chain
provider:

```text
canonical(anchor_block_hash, W) == true
state_root(anchor_block_hash) == anchor_state_root
```

Proving the full block header hash inside the circuit can be deferred.

## Leaf Proof Relation

For one hidden EIP-1559 transaction and one EIP-1186 account proof, the leaf
statement should assert:

1. The hidden transaction is canonically encoded as an EIP-1559 type `0x02`
   transaction.
2. The transaction signature verifies over the EIP-1559 signing payload.
3. The recovered public key derives the hidden Ethereum address.
4. The EIP-1186 account proof verifies that the account state is included under
   `anchor_state_root`.
5. The account state has `account.nonce == tx.nonce`.
6. The account balance satisfies:

   ```text
   balance >= tx.value + gas_limit * max_fee_per_gas
   ```

7. `max_fee_per_gas >= max_priority_fee_per_gas`.
8. Public metadata equals the hidden transaction's corresponding gas and fee
   fields.
9. The public nullifier is derived from the same hidden key, address, and nonce.
10. The hidden payload opens `payload_commitment`.
11. `payload_commitment`, `ciphertext_commitment`, `public_meta_commitment`,
    `tx_commit`, `chain_id`, `protocol_hash`, version, and anchors are mutually
    bound.

Intrinsic gas validation can be added after the first proof backend works. It is
useful, but not the first implementation blocker.

## Nullifier Construction

Use the planned secp256k1 construction for the next implementation:

```text
slot = Encode(
  "ghostpool/nullifier/v1",
  chain_id,
  address,
  nonce
)

B_slot = HashToCurve_secp256k1_XMD_SHA256_SSWU_RO(slot)
N = sk * B_slot
```

For plaintext transactions, require a compact DLEQ / Chaum-Pedersen certificate:

```text
pk = sk * G
N  = sk * B_slot
```

The verifier recovers `pk` from the ordinary Ethereum transaction signature,
derives `address`, computes `B_slot`, and verifies that the same scalar links
`G -> pk` and `B_slot -> N`.

For encrypted transactions, prove the same relation inside the leaf proof.

### Why This Construction

It gives the exact slot semantics GhostPool needs:

- deterministic equality for the same `(account, nonce)` slot;
- non-enumerability from public `(chain_id, address, nonce)` alone;
- a lightweight plaintext path;
- no extra public nullifier proof on encrypted envelopes;
- close alignment with CFRG hash-to-curve and DLEQ machinery.

This is VRF-like, but the base protocol should not use full ECVRF as the wire
object. The encrypted path already has a ZK proof, and the pool wants the group
element `N` itself as the slot key.

### Alternatives Considered

| Alternative | Decision | Reason |
| --- | --- | --- |
| `H(address || nonce)` | Reject | Publicly enumerable from chain state. |
| `PRF_sk(slot)` / HMAC / Poseidon PRF | Defer | ZK-friendly, but plaintext validators cannot cheaply verify correctness from `pk`. |
| Randomized commitments | Reject | No deterministic cross-path slot equality. |
| Deterministic public commitments | Reject | Enumerable, same problem as public hash. |
| Full ECVRF | Defer | Useful security model, but public VRF proofs are redundant for encrypted envelopes. |
| Ring/linkable signatures | Defer | Solve signer anonymity over explicit rings, which GhostPool does not need in the base design. |
| Zcash/Penumbra nullifiers | Use as precedent | They are note/UTXO nullifiers, not native Ethereum account-slot nullifiers. |
| Semaphore-style external nullifiers | Defer | Requires an opt-in credential layer, not native txpool admission. |
| PLUME/ERC-7524 | Borrow shape | `h^sk` plus Chaum-Pedersen verification is close, but GhostPool specializes the message to account-slot consumption. |

### Security Assumptions

- Discrete-log hardness in secp256k1.
- DDH-style hardness for non-enumerability of guessed slots.
- RFC 9380 hash-to-curve behaves as a domain-separated random oracle to the
  curve group.
- Fiat-Shamir DLEQ soundness and zero-knowledge in the random oracle model.
- ZK proof soundness for the encrypted path.
- Canonical curve point encoding and validation.
- Rejection of invalid points and identity points.
- Domain separation includes protocol version and chain ID.

### Implementation Notes

Recommended Rust path:

- use `k256` for secp256k1 scalar and point arithmetic;
- implement or import RFC 9380 `secp256k1_XMD:SHA-256_SSWU_RO_`;
- implement a GhostPool-specific DLEQ transcript rather than forcing the full
  `voprf` crate API;
- store the public nullifier as compressed SEC1 bytes;
- optionally index as:

  ```text
  Keccak256("ghostpool/nullifier-index/v1" || compressed(N))
  ```

The current `Nullifier(B256)` abstraction can remain as an index type, but the
spec should distinguish the canonical group element from the local pool key.

## Ciphertext and Payload Binding

GhostPool should specify a scheme-agnostic authenticated opening requirement,
not one concrete encrypted mempool scheme.

Define:

```text
ctx = Encode(
  "ghostpool/encryption-binding/v1",
  chain_id,
  protocol_version,
  encryption_scheme_id,
  key_provider_id,
  key_id_or_epoch,
  anchor_block_hash,
  anchor_state_root,
  public_meta_commitment,
  nullifier,
  payload_commitment
)

ciphertext_commitment =
  H("ghostpool/ciphertext/v1" || ctx || public_encryption_transcript || ciphertext)
```

A GhostPool-compatible encryption adapter must satisfy:

```text
Open(ctx, payload_commitment, ciphertext, decryption_transcript)
  returns payload only if:
    1. the encryption transcript, key message, or threshold shares verify for ctx;
    2. ciphertext authentication succeeds for ctx and payload_commitment;
    3. CommitPayload(ctx, payload) == payload_commitment.
```

### Preferred Implementation Profile

Use a KEM/DEM structure:

```text
kem_context = ctx
dem_key = KDF(KEM_shared_secret, kem_context)

ciphertext = AEAD.Seal(
  key = dem_key,
  aad = ctx,
  plaintext = CanonicalPayloadEnvelope {
    payload,
    payload_commitment,
  }
)
```

On decrypt:

```text
payload_envelope = AEAD.Open(dem_key, aad = ctx, ciphertext)
require payload_envelope.payload_commitment == public payload_commitment
require CommitPayload(ctx, payload_envelope.payload) == public payload_commitment
```

AEAD associated data alone is not enough. A malicious sender could prove payload
A and encrypt payload B while using A's commitment as associated data. The
decryption-time `CommitPayload(payload) == payload_commitment` check is required.

### Encrypted Mempool Composition

- **Shutter-style threshold encryption:** bind Shutter key/eon/session identity
  to `ctx`; if the API lacks native associated data, wrap the payload commitment
  inside the plaintext envelope and require the post-decrypt opening check.
- **Multiparty delay encryption:** use MDE as the key-release/KEM layer, then
  use an AEAD DEM over `ctx`; raw ElGamal-like delayed encryption is not enough
  as a payload binding story.
- **Universal encrypted mempool proposals:** borrow the scheme-agnostic adapter
  idea, but not the privacy model; GhostPool's goal is sender/nonce admission
  privacy.
- **Batched threshold encryption:** best fit for later pending-transaction
  privacy. The batch transcript should commit to tuples such as
  `(ciphertext_commitment, payload_commitment, nullifier, public_meta_commitment,
  key_epoch)`.

## Proof Backend Choice

### Recommendation

Use a staged proof path:

1. Build a native Rust statement checker.
2. Generate deterministic test vectors.
3. Prove the same checker in SP1.
4. Benchmark SP1 proof generation, proof size, and verification throughput.
5. Only after the statement stabilizes, consider Plonky3/Halo2 dedicated
   circuits for performance.

### Backend Comparison

| Backend | Fit | Strengths | Risks |
| --- | --- | --- | --- |
| SP1 zkVM | Best first real backend | Normal Rust guest, Ethereum-adjacent ecosystem, verifier crates, fast iteration. | Higher prover cost than tuned circuits; guest dependency control required. |
| RISC Zero zkVM | Strong alternative | Mature guest/host model, receipts, Steel for Ethereum state proof patterns. | Similar prover cost; dev-mode/fake receipt hygiene; Steel may be broader than needed. |
| Jolt | Research benchmark | Clean lookup/sumcheck zkVM direction. | Less Ethereum-specific integration for immediate MVP. |
| Halo2 | Long-term SNARK circuit | Good custom circuit ecosystem. | Keccak, RLP/MPT, secp256k1, and variable proofs are substantial circuit work. |
| arkworks Groth16/Marlin | Narrow fixed-circuit option | Tiny Groth16 proofs and fast verification. | R1CS awkward for this statement; Groth16 setup; many components are academic prototypes. |
| Plonky3 AIR/STARK | Long-term custom path | Natural for chip-based Keccak/MPT/secp/Poseidon2 and recursion. | Low-level engineering; validator hardening needed. |

### Shared Checker Crate

Add a shared checker before adding a proof backend:

```text
crates/leaf-statement
```

Responsibilities:

- parse one hidden EIP-1559 transaction;
- verify signature/recovered address;
- verify EIP-1186 account proof against `anchor_state_root`;
- check nonce and solvency;
- derive and check nullifier;
- compute payload and metadata commitments;
- compute expected public inputs;
- produce deterministic JSON test vectors.

Then add:

```text
crates/verifier-backends (feature `sp1`)
```

behind the existing `LeafVerifier` trait.

## Reth and Chain Boundary

The first sidecar integration should use Reth's JSON-RPC surface through Alloy,
not direct MDBX internals.

Add or extend chain APIs:

```text
state_root(block_hash | block_number) -> B256
account_proof(address, block_id) -> AccountProofWitness
canonical_window(window) -> Vec<BlockInfo>
head_stream() -> stream NewBlockEvent
```

Use EIP-1186 `eth_getProof` for account proof witness generation. The witness
shape includes account `balance`, `nonce`, `storageHash`, `codeHash`,
`accountProof`, and optional storage proofs.

Direct Reth DB integration can be revisited later. The current direct adapter is
useful for headers and events, but historical proof correctness is the paper
requirement, and RPC proof generation is the safer first boundary.

## Evaluation Plan

### Workload Classes

Generate deterministic workloads with fixed seeds:

- valid fresh envelopes;
- stale anchors;
- invalid ciphertext commitments;
- invalid payload/tx commitments;
- invalid proofs;
- duplicate nullifiers;
- replacement attempts with sufficient and insufficient fee bump;
- oversized envelopes;
- confirmed-nullifier readmission;
- bursty mainnet-like arrivals.

### Metrics

Expose at least:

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
```

### Artifacts

Each experiment run should produce:

```text
bench-results/<date>/config.toml
bench-results/<date>/machine.json
bench-results/<date>/workload.jsonl
bench-results/<date>/summary.csv
bench-results/<date>/criterion/
bench-results/<date>/plots/
```

### Required Figures and Tables

- Proof generation latency distribution.
- Verification throughput per core.
- Admission latency breakdown.
- Throughput vs concurrency.
- Rejection reason breakdown under invalid/spam workloads.
- Bandwidth overhead per envelope.
- Nullifier store size and pruning cost over time.
- Reth RPC/account-proof latency.
- Sensitivity curves for proof size and verifier latency.

## Immediate Implementation Milestones

### Milestone 1: Spec Alignment

- Add `anchor_state_root` to the spec and public inputs.
- Rename `ciphertext_commitment` vs `payload_commitment` consistently.
- Define `EncryptionContext`.
- Define nullifier group element vs local index encoding.

### Milestone 2: Native Statement Checker

- Add account proof witness types.
- Add EIP-1559 hidden transaction parsing.
- Add native account proof verification.
- Add secp256k1 nullifier derivation and DLEQ verification.
- Generate test vectors from a local Reth or devnet provider.

### Milestone 3: Reth RPC Sidecar

- Add `--reth-rpc-url`.
- Fetch canonical headers and state roots.
- Fetch EIP-1186 account proofs.
- Keep the current mock provider for tests.

### Milestone 4: SP1 Backend

- Prove the native checker.
- Commit exactly the agreed public inputs.
- Verify SP1 receipts through `LeafVerifier`.
- Benchmark proof generation and verification.

### Milestone 5: Evaluation Harness

- Add workload generator.
- Add Criterion microbenchmarks.
- Add Tokio HTTP load harness.
- Add Prometheus metrics.
- Produce reproducible run artifacts.

## Sources

- RFC 9380, hashing to elliptic curves:
  <https://www.rfc-editor.org/rfc/rfc9380.html>
- RFC 9497, VOPRF and DLEQ proof machinery:
  <https://www.rfc-editor.org/rfc/rfc9497.html>
- RFC 9381, VRF security model:
  <https://www.rfc-editor.org/rfc/rfc9381.html>
- RFC 9180, HPKE:
  <https://www.rfc-editor.org/rfc/rfc9180.html>
- RFC 5116, AEAD interface:
  <https://www.rfc-editor.org/rfc/rfc5116>
- EIP-155, chain ID replay separation:
  <https://eips.ethereum.org/EIPS/eip-155>
- EIP-1186, `eth_getProof`:
  <https://eips.ethereum.org/EIPS/eip-1186>
- EIP-1559, EIP-1559 transaction semantics:
  <https://eips.ethereum.org/EIPS/eip-1559>
- ERC-7524 / PLUME:
  <https://eips.ethereum.org/EIPS/eip-7524>
- EIP-8105, universal enshrined encrypted mempool:
  <https://eips.ethereum.org/EIPS/eip-8105>
- Ethereum Merkle Patricia Trie documentation:
  <https://ethereum.org/developers/docs/data-structures-and-encoding/patricia-merkle-trie/>
- Shutter encrypted mempool roadmap:
  <https://docs.shutter.network/docs/shutter/research/the_road_towards_an_encrypted_mempool_on_ethereum>
- Multiparty delay encryption mempool paper:
  <https://eprint.iacr.org/2023/1612>
- Batched threshold encryption mempool paper:
  <https://eprint.iacr.org/2024/1516>
- Zcash protocol specification:
  <https://zips.z.cash/protocol/protocol.pdf>
- Orchard nullifier design:
  <https://zcash.github.io/orchard/design/nullifiers.html>
- Monero linkable ring signatures / key images:
  <https://www.getmonero.org/resources/research-lab/pubs/MRL-0005.pdf>
- SP1:
  <https://github.com/succinctlabs/sp1>
- RISC Zero zkVM:
  <https://docs.rs/risc0-zkvm/>
- Plonky3:
  <https://github.com/Plonky3/Plonky3>
- Halo2 book:
  <https://zcash.github.io/halo2/>
- arkworks:
  <https://arkworks.rs/>
- `k256` Rust secp256k1 library:
  <https://docs.rs/k256/latest/k256/>
- `voprf` Rust implementation:
  <https://docs.rs/voprf/latest/voprf/>
- Reth `StateProofProvider`:
  <https://reth.rs/docs/reth/providers/trait.StateProofProvider.html>
