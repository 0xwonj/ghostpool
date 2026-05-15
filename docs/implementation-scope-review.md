# Review: GhostPool Implementation Scope Research

Date: 2026-05-08

Reviewed document:

- [`docs/implementation-scope-research.md`](./implementation-scope-research.md)

This review challenges the proposed implementation scope before turning it into
a protocol spec and implementation plan. The overall direction is sound, but the
research document needs several corrections before it is strong enough for an
NDSS/USENIX Security target.

## Overall Verdict

Keep the main direction:

```text
native statement checker
-> SP1 first implementation backend
-> RISC Zero comparison before paper evaluation
-> Reth-backed canonical anchor and state-root checks
-> explicit nullifier and encryption adapter specs
```

But revise the scope in five important ways:

1. The sidecar must not fetch private account witnesses for encrypted
   transactions. Witness generation belongs to the client/prover side.
2. The leaf statement must include more consensus-grade transaction validity:
   base fee, intrinsic gas, sender code hash, signature constraints, nonce
   bounds, checked arithmetic, and exact MPT semantics.
3. The shared nullifier namespace must be stated as a deployment assumption or
   protocol requirement, not an implicit property of Ethereum.
4. The proof-backend story must distinguish SP1 proof modes, prover privacy,
   remote prover assumptions, and RISC Zero comparison.
5. The encrypted payload binding must separate admission-time commitment checks
   from post-decryption opening checks and explicitly model late failures.

## Branch A: Nullifier Construction and Shared Namespace

### Verdict

The `N = sk * H2C(slot)` construction remains the best next-scope choice, but it
should be framed more formally.

Use this language:

```text
GhostPool uses an ECVRF-compatible account-slot key:

slot = Encode("ghostpool/nullifier/v1", chain_id, address, nonce)
B_slot = HashToCurve_secp256k1_XMD_SHA256_SSWU_RO(slot)
Gamma = sk * B_slot
nullifier_index = H("ghostpool/nullifier-index/v1" || SEC1(Gamma))
```

The canonical cryptographic object is `Gamma`. The pool may index by
`nullifier_index`.

### Findings

#### Critical: shared namespace requires complete slot-consumption visibility

Ethereum plaintext transactions do not natively carry GhostPool nullifiers. If a
normal plaintext transaction bypasses GhostPool and consumes `(address, nonce)`,
validators cannot derive the corresponding encrypted nullifier. An encrypted
proof against a recent old root can remain admitted until expiry.

The paper and spec must state:

```text
GhostPool security holds inside an admission domain where all slot-consuming
plaintext and encrypted submissions carry canonical nullifier artifacts.
```

Then specify at least one artifact-retention mechanism:

- sidecar block log over the reorg horizon;
- builder commitment to included nullifier artifacts;
- on-chain extension;
- bounded sidecar consensus;
- or explicit “closed admission domain” assumption for the prototype.

#### High: avoid presenting the nullifier as bespoke crypto

The current “VRF-like but not ECVRF” framing is weak. The construction is the
core ECVRF shape `Gamma = x * H`. The paper should use the known VRF/DLEQ
security frame and then explain the reduced wire profile:

- encrypted path proves the relation inside the leaf proof;
- plaintext path carries a DLEQ/Chaum-Pedersen proof equivalent to the VRF proof
  relation;
- full ECVRF proof objects are a fallback if reviewers dislike a custom DLEQ
  profile.

#### High: “non-enumerability” needs a formal game

Replace informal non-enumerability with games:

- **slot correctness:** honest derivation for the same `(address, nonce)` yields
  the same nullifier;
- **slot unforgeability:** adversaries cannot produce a valid nullifier proof for
  another account slot without the signing scalar;
- **slot hiding:** given `G`, `pk = skG`, `B_slot`, and `Gamma`, distinguish
  whether `Gamma = skB_slot`.

State assumptions separately:

- ECDLP for forging resistance;
- DDH-style hardness for slot hiding;
- random-oracle behavior for hash-to-curve;
- address collision resistance for account-slot uniqueness;
- ZK soundness for encrypted-path proofs.

#### High: H2C cost inside zkVM may dominate

RFC 9380 secp256k1 hash-to-curve uses XMD:SHA-256, SSWU, and an isogeny map.
This is standard but likely expensive inside SP1/RISC Zero. Make nullifier cost a
first-class benchmark:

- native H2C latency;
- SP1 cycle/prover gas for H2C;
- scalar multiplication by hidden `sk`;
- plaintext DLEQ verification;
- full leaf proof with and without nullifier derivation.

#### Medium: DLEQ transcript must be frozen

The spec must define:

- exact point encodings;
- point validation and identity rejection;
- transcript domain separation;
- challenge scalar derivation;
- deterministic or randomized nonce generation;
- all public transcript fields.

Use RFC 9497 machinery as closely as possible with a GhostPool domain string.

Recommended transcript fields:

```text
DST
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

#### Medium: plaintext fallback causes delayed deanonymization

If a plaintext transaction for the same slot appears, its DLEQ proof publicly
links `Gamma` to `(address, nonce)`. This is inherent to shared namespace
compatibility. State it explicitly as residual leakage.

## Branch B: Leaf Relation, State Roots, and Transaction Validity

### Verdict

The document is right that `anchor_block_hash` alone is insufficient, but the
proposed leaf relation is not yet complete enough for the claim that GhostPool
preserves admission validity.

### Required Leaf Relation

The real checker should require:

```text
tx.type == 0x02
canonical EIP-1559 RLP payload
tx.chain_id == public chain_id
signature is valid, low-s, range-checked, and recovers address
MPT(accountProof, keccak256(address), anchor_state_root) yields account
account.nonce == tx.nonce
tx.nonce < 2^64 - 1
account.codeHash == EMPTY_CODE_HASH
tx.gas_limit >= intrinsic_gas(tx.data, tx.access_list, tx.to)
tx.max_fee_per_gas >= tx.max_priority_fee_per_gas
checked(balance >= tx.value + tx.gas_limit * tx.max_fee_per_gas)
public fee/gas metadata equals hidden tx fields
nullifier binds the same sk/address/nonce
payload/ciphertext/meta/tx commitments bind all public inputs and anchors
```

Sidecar-only checks:

```text
canonical(anchor_block_hash, W)
state_root(anchor_block_hash) == anchor_state_root
base_fee(anchor_block_hash or admission head) policy is satisfied
```

### Findings

#### Critical: base-fee validity is missing

EIP-1559 requires `max_fee_per_gas >= block.base_fee_per_gas` for inclusion. The
research doc checks fee solvency but not whether the transaction is willing to
pay the relevant base fee.

Spec options:

- include `anchor_base_fee_per_gas` as a public input and prove
  `tx.max_fee_per_gas >= anchor_base_fee_per_gas`;
- or treat base-fee compatibility as sidecar policy against the current/admission
  head and revalidate pending entries on base-fee changes.

For this prototype, prefer sidecar policy plus an explicit envelope field recording the
base-fee value used at admission.

#### Critical: intrinsic gas cannot be deferred

The current doc says intrinsic gas can wait. That weakens the DoS-aware
admission claim. EIP-1559 inherits EIP-2930 intrinsic gas:

```text
21000
+ 16 * nonzero_calldata_bytes
+ 4 * zero_calldata_bytes
+ 1900 * access_list_storage_key_count
+ 2400 * access_list_address_count
```

The first real native checker should include this.

#### High: EIP-1186 semantics must be precise

RPC proof fields are not trusted. The checker must reconstruct account state
from the proof:

```text
state trie key = keccak256(address)
account leaf value = rlp([nonce, balance, storageRoot, codeHash])
```

The spec must cover:

- canonical RLP;
- hex-prefix nibble paths;
- branch, extension, and leaf nodes;
- inline versus hashed node references;
- absence proofs and default empty account behavior;
- equality between decoded trie account and witness fields.

#### High: sender code hash must be checked

For the base scope, EIP-7702 is out of scope. Therefore require:

```text
account.codeHash == EMPTY_CODE_HASH
```

Otherwise EIP-3607-style sender-code invalidity is not captured. Future EIP-7702
support needs a separate delegated-account statement.

#### Medium: signature validity needs consensus-grade constraints

“Signature verifies” should expand into:

- EIP-1559 signing preimage;
- public `chain_id` match;
- valid `y_parity`;
- nonzero and range-checked `r` and `s`;
- low-`s` rule;
- recovered address equals the account proof address.

#### Medium: nonce and arithmetic bounds need explicit rejection rules

Add:

- `tx.nonce < 2^64 - 1`;
- checked unsigned 256-bit arithmetic for value, balance, gas, and fees;
- overflow rejects.

#### Medium: RPC witness generation needs EIP-1898-style exact block queries

When using RPC, request proofs by exact block hash where possible:

```text
eth_getProof(address, slots, { blockHash, requireCanonical: true })
```

Then independently verify:

```text
state_root(anchor_block_hash) == anchor_state_root
```

## Branch C: Proof Backend Strategy

### Verdict

Keep SP1 as the first implementation backend, but do not make SP1 alone the
paper proof-backend story.

Revised recommendation:

```text
native checker first
-> SP1 compressed integration as the first real zkVM artifact
-> custom-circuit/Plonky3-style admission ZK backend for production claims
-> RISC Zero comparison before paper evaluation
-> OpenVM only after the statement stabilizes
```

### Findings

#### High: SP1 proof mode changes the trust model

SP1 proof modes have different properties. Groth16 is small and Ethereum-cost
friendly but depends on a trusted setup. PLONK has a different setup and
performance profile. Treating “SP1” as one backend hides these distinctions.

Spec and evaluation should record:

- proof mode;
- verifying key;
- setup assumptions;
- proof size;
- verifier cost;
- verifier implementation version.

Default Milestone 4 paper claim should use the real compressed SP1 artifact
only as zkVM integration evidence. It must not claim zero-knowledge privacy or
production admission. Admission-grade paper claims should move to the later
custom-circuit/Plonky3-style backend, or to `SP1 PLONK`/`SP1 Groth16` only if
those wrapped modes later produce valid local artifacts with their setup and
performance assumptions disclosed.

#### High: prover privacy is underspecified

The private witness includes hidden transaction fields, signature material or
relations, nullifier witness, and account proof. Local proving preserves the
privacy model. Remote proving does not automatically do so.

Evaluation must distinguish:

- local prover;
- remote prover that sees witness;
- remote prover with privacy-preserving/TEE assumptions, if used.

Do not imply that ZK verification means the proving service never sees private
inputs.

#### High: benchmark results need backend manifests

Every run should include:

```text
backend
backend version
proof mode
guest ELF/image hash
public input encoding hash
native checker commit
hardware
CPU/GPU
local vs remote proving
warm/cold cache
prover memory peak
```

Report native checker latency as a systems baseline, then SP1, then at least one
RISC Zero run over the same witness set.

#### Medium: RISC Zero should be a required comparator

RISC Zero is the most credible independent zkVM comparator for a
security-systems paper. Do not switch the first backend to RISC Zero, but make a
minimal RISC Zero port a pre-submission gate.

Also ensure dev/fake receipt modes are disabled in evaluation.

#### Medium: long-term path should consider OpenVM/Plonky3 before Halo2/arkworks

Halo2 and arkworks require substantial custom circuit work for Keccak, RLP/MPT,
secp256k1, and variable proof handling. Once the statement is stable, the likely
optimization paths are:

- OpenVM/custom extensions;
- Plonky3 AIR/STARK;
- only then narrower Halo2/arkworks experiments if a concrete bottleneck
  demands it.

## Branch D: Encryption Binding, Reth Boundary, and Evaluation

### Verdict

The scheme-agnostic encrypted-opening abstraction is the right direction, but
the implementation plan must sharply separate:

```text
client/prover private witness generation
validator canonical anchor checks
admission-time ciphertext commitment checks
post-decryption payload opening checks
```

### Findings

#### High: sidecar witness fetching would break encrypted sender privacy

`eth_getProof(address, ...)` requires the hidden address. If the admission
sidecar fetches account proofs for encrypted transactions, then the sidecar or
RPC provider learns the sender.

Split the APIs:

```text
ChainAnchorProvider      // validator side
PrivateWitnessProvider   // client/prover side
```

For encrypted transactions:

- client/prover privately fetches the EIP-1186 witness;
- client/prover creates the leaf proof;
- validator receives only public inputs and proof;
- validator checks canonical block, state root, freshness, pool policy, and proof.

#### High: pre-decryption and post-decryption binding need a state machine

The proof can show that a hidden payload opens `payload_commitment`, but it does
not prove that a ciphertext decrypts to that payload unless the encryption
scheme itself is proven inside the leaf statement. Without that, a sender can
submit:

```text
valid proof for payload A
authenticated ciphertext for payload B
```

The system then detects mismatch only after decryption.

Either:

- add scheme-specific verifiable encryption proof, which is too expensive and
  scheme-binding for the prototype; or
- explicitly model late failure.

For this prototype, choose late-failure modeling:

```text
admitted_pre_decryption
opened_valid
opened_invalid_payload_commitment
opened_invalid_ciphertext
expired_unopened
```

Add a workload and metric for valid-proof/bad-ciphertext submissions.

#### High: RPC-first is fine, but evaluate against in-process Reth provider

Use RPC first for implementation speed, but top-tier systems evaluation should
include an in-process/direct Reth provider baseline if feasible.

Required RPC behavior:

- exact block-hash proof request;
- canonicality requirement where supported;
- local proof verification;
- reorg/race handling.

#### Medium: encrypted-mempool adapter claims need trust/liveness boundaries

If the prototype does not implement one concrete Shutter/MDE/BTE adapter, say so.

Recommended wording:

```text
GhostPool evaluates GhostPool admission against an abstract authenticated-opening
interface. It does not claim threshold-encryption liveness, pending transaction
privacy, early-decryption resistance, or MEV mitigation.
```

#### Medium: workloads are too synthetic

Add:

- replayed mainnet block traces;
- sampled public mempool traces if available;
- hot-account conflicts;
- reorg-window scenarios;
- archive/full-node RPC differences;
- varying invalid proof/ciphertext/anchor rates;
- late decryption failure workloads.

#### Medium: metrics should measure claim costs and leakage

Add:

```text
decrypt_open_fail_total
valid_proof_bad_ciphertext_total
prover_wall_time_seconds
prover_cpu_seconds
prover_peak_rss_bytes
envelope_bytes{component}
admission_work_per_rejected_byte
anchor_window_sensitivity
metadata_leakage_table
```

## Consolidated Required Changes

Before writing the protocol spec, update the research decision set as follows:

1. Replace the broad claim with:

   ```text
   GhostPool hides sender and nonce from admission validators under client-side
   witness generation and ZK soundness. It intentionally leaks fee/gas metadata,
   ciphertext length, anchor, timing, and same-slot equality.
   ```

2. Split provider roles:

   ```text
   ChainAnchorProvider: validator side, public canonical chain data
   PrivateWitnessProvider: client/prover side, address-dependent witnesses
   ```

3. Define nullifier as an ECVRF-compatible slot key, with DLEQ/Chaum-Pedersen
   as the plaintext certificate.

4. State the shared namespace assumption explicitly:

   ```text
   every slot-consuming path in the GhostPool admission domain must publish or
   prove the canonical slot nullifier
   ```

5. Move the following into Milestone 1/2:

   - `anchor_state_root`;
   - `anchor_base_fee_per_gas` or base-fee sidecar policy;
   - `EncryptionContext`;
   - intrinsic gas;
   - EIP-1559 signature constraints;
   - sender code-hash check;
   - exact MPT verification semantics;
   - checked arithmetic and nonce bounds.

6. Add a proof-backend trust table:

   ```text
   backend
   setup assumptions
   proof privacy / ZK status
   remote prover assumptions
   verifier key pinning
   dev/fake proof modes
   reproducibility controls
   ```

7. Add a claims table:

   ```text
   property
   adversary
   trusted component
   leakage
   evidence / experiment
   residual risk
   ```

8. Add post-decryption failure states and evaluation workloads.

9. Make RISC Zero comparison a paper gate, not an optional future item.

10. Add artifact-review planning now:

    - deterministic scripts;
    - pinned datasets;
    - machine metadata;
    - backend manifests;
    - reusable plotting pipeline.

## Recommended Next Document

The next document should be a formal spec:

```text
docs/protocol-spec.md
```

It should not simply copy the research doc. It should incorporate the review
findings and freeze:

1. system model and deployment assumptions;
2. adversary and leakage table;
3. envelope fields;
4. public inputs;
5. nullifier scheme and proof;
6. encrypted-opening adapter;
7. exact leaf statement;
8. sidecar admission algorithm;
9. freshness/reorg/base-fee policy;
10. implementation milestones.

## Sources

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
- EIP-1559, EIP-1559 transaction validity:
  <https://eips.ethereum.org/EIPS/eip-1559>
- EIP-1186, `eth_getProof`:
  <https://eips.ethereum.org/EIPS/eip-1186>
- EIP-1898, block-hash RPC state queries:
  <https://eips.ethereum.org/EIPS/eip-1898>
- EIP-3607, sender code rejection:
  <https://eips.ethereum.org/EIPS/eip-3607>
- EIP-2681, account nonce limit:
  <https://eips.ethereum.org/EIPS/eip-2681>
- EIP-2, low-s signature rule:
  <https://eips.ethereum.org/EIPS/eip-2>
- EIP-7702, delegated EOA semantics:
  <https://eips.ethereum.org/EIPS/eip-7702>
- EIP-8105, universal encrypted mempool draft:
  <https://eips.ethereum.org/EIPS/eip-8105>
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
- RISC Zero Ethereum integration:
  <https://github.com/risc0/risc0-ethereum>
