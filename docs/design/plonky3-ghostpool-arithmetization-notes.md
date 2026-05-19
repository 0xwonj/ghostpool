# Plonky3 GhostPool Arithmetization Notes

Date: 2026-05-19

Status: arithmetization reference for the Plonky3 prover backend master plan.
This document owns component-level AIR feasibility, cost risks, and ablation
hooks. It does not own the overall implementation scope or final primitive
selection.

The current v1 relation is useful as a reference and cost baseline. The
production Plonky3 path should preserve Ethereum-bound semantics while replacing
GhostPool-owned commitments, nullifiers, binders, and internal protocol hashes
with STARK-friendly suites selected under the master plan.

Primary local context:

- [Plonky3 research and design plan](./plonky3-research-design-plan.md)
- [Phase 3 crypto statement](./phase-3-crypto-statement.md)
- [Phase 4 proof backends](./phase-4-proof-backends.md)
- [Phase 4R verifier/prover boundary](./phase-4r-proof-verifier-prover-boundary.md)
- [Protocol spec](../protocol-spec.md)
- [Rust architecture](../rust-architecture.md)
- [`NativeChecker`](../../crates/statement/src/native.rs)
- [`LeafWitness`](../../crates/statement/src/witness.rs)
- [`LeafPublicInputs`](../../crates/primitives/src/proof.rs)
- [`tx.rs` transaction checks](../../crates/statement/src/tx.rs)
- [`account.rs` account proof checks](../../crates/statement/src/account.rs)
- [`nullifier.rs` H2C/Gamma](../../crates/crypto/src/nullifier.rs)
- [`encryption_binding.rs`](../../crates/crypto/src/encryption_binding.rs)
- [`Keccak256WireV1`](../../crates/commitments/src/keccak.rs) as a v1 reference
  and ablation baseline
- [`ProofBackendManifest`](../../crates/proof-types/src/manifest/types.rs)

External references used:

- [Plonky3 repository](https://github.com/Plonky3/Plonky3)
- [`p3-commit` crate docs](https://docs.rs/crate/p3-commit/latest)
- [`MerkleTreeHidingMmcs` docs](https://docs.rs/p3-merkle-tree/latest/p3_merkle_tree/struct.MerkleTreeHidingMmcs.html)
- [Least Authority Plonky3 audit report](https://leastauthority.com/wp-content/uploads/2024/11/Updated_071124_Polygon_Plonky3_Final_Audit_Report.pdf)
- [A note on adding zero-knowledge to STARKs](https://eprint.iacr.org/2024/1037.pdf)
- [EIP-1559](https://eips.ethereum.org/EIPS/eip-1559)
- [EIP-2718](https://eips.ethereum.org/EIPS/eip-2718)
- [EIP-2930](https://eips.ethereum.org/EIPS/eip-2930)
- [EIP-1186](https://eips.ethereum.org/EIPS/eip-1186)
- [EIP-2](https://eips.ethereum.org/EIPS/eip-2)
- [RFC 9380](https://datatracker.ietf.org/doc/rfc9380/)
- [Ethereum RLP docs](https://ethereum.org/developers/docs/data-structures-and-encoding/rlp/)
- [Ethereum MPT docs](https://ethereum.org/developers/docs/data-structures-and-encoding/patricia-merkle-trie/)

## Executive Summary

The current v1 relation is arithmetizable, but a direct v1 AIR is the wrong
production default for the Plonky3 backend. It spends large proving cost on
GhostPool-owned Keccak/H2C/encryption choices that do not buy Ethereum
compatibility.

The production path should separate:

1. Ethereum-bound costs that remain because they prove Ethereum facts:
   EIP-1559/RLP, secp256k1 authorization, Ethereum Keccak, MPT/account proofs,
   nonce, gas, fee, and balance semantics.
2. GhostPool-owned primitives that should be STARK-friendly from the first
   backend: commitments, nullifiers, binders, public-input compression, and
   internal protocol binding.
3. Encryption correctness, which is excluded from the first leaf AIR through the
   late-opening baseline and handled by lifecycle/DoS policy.

The Plonky3 backend should not be a single monolithic AIR. It should be a set of
dedicated AIR chips with explicit lookup/permutation interfaces:

```text
public input loader
  -> typed EIP-1559/RLP parser
  -> ECDSA/sender recovery
  -> account proof MPT verifier
  -> fee/gas/solvency arithmetic
  -> Ethereum Keccak helper
  -> GhostPool-native nullifier chip
  -> GhostPool-native commitment/binder chips
  -> optional encryption-binding chip only for non-baseline modes
  -> public output checker
```

Even that decomposition is only a research candidate. Admission eligibility is
blocked until the proof-system configuration is proven zero-knowledge for this
exact relation, Plonky3 hiding commitments and randomization are pinned in the
manifest, GhostPool-owned suites are reviewed, and Ethereum-bound costs are
measured.

## Relation Boundary

The executable reference relation is `NativeChecker::check`. A production
Plonky3 AIR must preserve the same Ethereum-bound acceptance semantics, while
intentionally replacing GhostPool-owned v1 commitments, nullifiers, binders, and
encryption-binding boundary where the master plan says to do so.

The production public input vector is versioned. It preserves the logical roles
of `LeafPublicInputs`, but may use STARK-native field encodings and non-v1 suite
outputs:

| Field | Visibility | AIR role |
| --- | --- | --- |
| `nullifier` | public | selected STARK-friendly same-slot equality tag |
| `payload_commitment` | public | selected STARK-friendly commitment to hidden signed transaction bytes |
| `ciphertext_commitment` | public | selected STARK-friendly commitment to ciphertext plus public encryption context |
| `public_meta_commitment` | public | selected STARK-friendly commitment to gas and fee metadata |
| `tx_commit` | public | selected STARK-friendly final envelope binder |
| `anchor` | public | supplies block hash, block number, state root, and base fee |
| `chain_id` | public | checked against transaction and statement config |
| `protocol_hash` | public | checked against manifest-derived protocol binding |
| `protocol_version` | public | checked against statement config and commitments |

The private witness is `LeafWitness`:

| Field | Visibility | AIR role |
| --- | --- | --- |
| `signed_eip1559_tx` | private | parsed transaction, signature, payload commitment, encryption plaintext |
| `public_meta` | private opening, values intentionally public through commitment and envelope metadata | must equal transaction gas and fee fields |
| `account_proof.account_rlp` | private | decoded account nonce, balance, storage root, code hash |
| `account_proof.proof_nodes` | private | MPT proof against public state root |
| `nullifier_witness.signing_scalar` | private | binds sender address and nullifier |
| `encryption_binding` | mixed | public header/ciphertext are envelope data; scheme witness is private |

Important boundary: validators must continue to see only public inputs and
serialized proof data through `LeafVerifier`. The AIR design must not require
validator-side `LeafWitness`, account proof nodes, signed payload bytes, sender,
nonce, signing scalar, encryption scalar, or decrypted payload bytes.

## NativeChecker Reference Step Map

The current checker enforces the following sequence. Steps marked as
Ethereum-bound should be preserved semantically. Steps marked as GhostPool-owned
are v1 references and should be replaced by the selected STARK-friendly suites
in the production Plonky3 relation.

1. Protocol binding: `chain_id`, `protocol_version`, `protocol_hash`, suite
   identifiers, and admission domain consistency.
2. Witness limits: transaction bytes, calldata, access list size, account proof
   nodes, ciphertext, encryption header components, and scheme witness size.
3. EIP-1559 transaction decode: typed envelope `0x02`, EIP-2718 canonical
   encoding, no trailing bytes, non-create destination.
4. ECDSA checks: `r` and `s` nonzero and below secp256k1 order, low-s per
   EIP-2, signature recovery, and sender address derivation.
5. Signing scalar consistency: private `SigningScalar` derives the same
   Ethereum address as the recovered signature sender.
6. Account proof: MPT proof under `anchor.state_root`, key
   `Keccak256(sender)`, account RLP decoding, and default account on absence.
7. Head-of-line checks: `account.nonce == tx.nonce`, `tx.nonce != u64::MAX`,
   and `account.code_hash == KECCAK_EMPTY`.
8. Gas and fee checks: intrinsic gas, fee cap at least tip cap, fee cap at
   least anchor base fee, checked `gas_limit * max_fee_per_gas + value`, and
   account balance coverage.
9. Public metadata binding: witness metadata equals transaction gas/fee fields.
10. Payload commitment: v1 uses `Keccak256WireV1`; production Plonky3 should
    use the selected STARK-friendly commitment suite.
11. Nullifier: v1 uses RFC 9380 secp256k1 H2C, `Gamma = sk * B_slot`,
    compressed SEC1, and Keccak nullifier index; production Plonky3 should use
    the selected STARK-friendly nullifier suite.
12. Encryption binding: v1 production can bind ECIES/HKDF/ChaCha at admission;
    production Plonky3 first uses late-opening baseline and excludes full
    ciphertext correctness from the leaf AIR.
13. Ciphertext, public metadata, nullifier, and transaction commitments or
    binders equal the versioned public inputs under the selected suites.

The AIR should preserve this ordering only where it affects soundness or
resource bounds. Internally it can reorder independent checks, but each output
that feeds another component needs an explicit bus or public/private column
contract.

## Suggested AIR Components

### Public Input and Protocol Binding AIR

Inputs:

- versioned public inputs;
- manifest-pinned constants: statement ID, encoding hash, suite IDs, fork
  ruleset, admission domain ID, statement limits, Plonky3 configuration hash.

Constraints:

- range-check fixed-width public fields;
- reconstruct or import `protocol_hash`;
- assert `inputs.chain_id == config.chain_id`;
- assert `inputs.protocol_version == config.protocol_version`;
- assert `protocol_binding.admission_domain_id == config.admission_domain_id`;
- bind `statement_limits_hash` and Plonky3 proof identity into the manifest
  hash used by `protocol_hash`.

Cost:

- low if the manifest hash is verified outside the AIR and only
  `protocol_hash` is public;
- medium if the AIR recomputes `protocol_hash` using Keccak.

Design risk:

- If `protocol_hash` is checked only by verifier code and not by the AIR public
  input map, malformed proof envelopes could drift from GhostPool admission
  semantics. The public input map hash must be manifest-pinned.

### EIP-1559 and RLP Parser AIR

Inputs:

- private `signed_eip1559_tx` bytes;
- statement limits for maximum byte length, calldata bytes, access-list counts.

Constraints:

- first byte is `0x02`;
- decode exactly `rlp([chain_id, nonce, max_priority_fee_per_gas,
  max_fee_per_gas, gas_limit, to, value, data, access_list, y_parity, r, s])`;
- reject trailing bytes;
- enforce canonical RLP length forms and integer minimality;
- re-encode and byte-equal the original EIP-2718 payload;
- enforce `to` is a 20-byte address, not contract creation;
- count calldata zero/nonzero bytes;
- count access-list addresses and storage keys, including duplicate entries if
  Ethereum permits them.

Recommended decomposition:

- byte trace for RLP tokenization;
- list-stack trace for nested access lists;
- integer parser tables for u64 and U256 fields;
- byte-copy buses to feed signature, calldata, access-list, commitment, and
  encryption components.

Cost risk:

- medium to high. The transaction and calldata limits are currently large
  enough for a worst-case byte AIR to dominate proving. Limits used by a custom
  backend likely need a smaller admission profile or a chunked proof design.

Protocol-change candidate:

- Add a custom GhostPool transaction witness encoding that carries parsed
  fields plus a proof of canonical EIP-1559 byte reconstruction. This does not
  remove RLP costs, but it may simplify parser control logic.
- Consider protocol-level maximums for encrypted admission that are lower than
  the native default limits.

### ECDSA and Sender Recovery AIR

Inputs:

- transaction signing hash;
- signature `y_parity`, `r`, `s`;
- private signing scalar `sk`;
- recovered public key/address.

Constraints:

- `0 < r < n`, `0 < s < n`;
- low-s: `s <= n / 2`;
- recovered public key is valid on secp256k1;
- ECDSA equation holds for the EIP-1559 signing hash;
- `address == last20(Keccak256(uncompressed_pubkey[1..]))`;
- `sk * G` derives the same address.

Recommended decomposition:

- non-native secp256k1 field arithmetic chip over the Plonky3 base field;
- scalar range and limb tables;
- Keccak helper for address derivation;
- optional alternative equation that avoids full recovery if the witness
  provides `pk` and proves signature verification against `pk`.

Cost risk:

- very high. secp256k1 is not native to common STARK fields, and ECDSA
  verification or recovery is a major custom-circuit cost.

Protocol-change candidates:

- Require the witness to provide `pk` and prove ECDSA verification instead of
  reproducing library-style recovery. The relation still derives `address` from
  `pk`; this may reduce branching but not elliptic-curve cost.
- Long term, add an account abstraction or delegated admission key path that
  uses a circuit-friendly signature while preserving Ethereum authorization
  separately. This is a protocol change and does not satisfy current v1 by
  itself.

### Keccak AIR

Uses:

- transaction signing hash and transaction hash;
- Ethereum address derivation;
- account trie key `Keccak256(sender)`;
- MPT node references;
- any Ethereum-defined or current-v1 reference digest used in ablation runs.

Constraints:

- implement Keccak-f[1600] permutation and sponge padding for each domain;
- keep Ethereum-required Keccak uses separate from GhostPool-owned commitment
  and nullifier suites.

Recommended decomposition:

- shared Keccak permutation table;
- sponge schedule rows keyed by domain/use case;
- byte buses from parser and MPT chips;
- optional buses from v1-ablation nullifier/encryption/commitment chips;
- public digest checks at component boundaries.

Cost risk:

- very high for Ethereum compatibility, especially transaction hashing, address
  derivation, and trie nodes. The production path should not add GhostPool-owned
  Keccak calls on top unless a slice-local security review finds a concrete
  reason.

Design guidance:

- Use Poseidon2 or another reviewed Plonky3-native hash for GhostPool-owned
  commitments and binders, subject to slice-local research.
- Ethereum-required Keccak for transaction, address, and MPT semantics remains
  unless the account proof model changes in a clearly labeled ablation.
- Publish additional public commitments generated outside the proof only if the
  proof still constrains their correctness. Do not replace hidden payload
  binding with unverifiable public claims.

### Account Proof, RLP, and MPT AIR

Inputs:

- public `anchor.state_root`;
- hidden sender address;
- private `account_rlp`;
- private proof nodes.

Constraints:

- trie key is `Keccak256(sender)`;
- verify proof path against public state root;
- implement canonical Ethereum hex-prefix paths, branch/extension/leaf nodes,
  inline child references, hashed child references, absence proofs, and default
  account behavior;
- decode account RLP as `[nonce, balance, storageRoot, codeHash]`;
- reject trailing account RLP bytes;
- expose account nonce, balance, and code hash to the head-of-line component.

Recommended decomposition:

- MPT node parser AIR;
- nibble path matcher;
- child-reference checker;
- Keccak node-hash helper;
- account RLP decoder;
- proof-node memory table with bounded node count and total bytes.

Cost risk:

- very high. Ethereum MPT combines irregular byte parsing, branchy control
  flow, and Keccak-heavy node hashing. Absence proofs add additional edge cases.

Protocol-change candidates:

- Replace direct MPT verification with a chain-provided state witness format
  that is more circuit-friendly. This is a major dependency on Ethereum witness
  standardization and cannot be assumed for v1.
- Use a recursive proof: one specialized proof verifies account proof/MPT, and
  the leaf AIR verifies that proof plus the rest of the relation. This changes
  backend architecture but can preserve protocol semantics if public inputs are
  bound correctly.

### Head-of-Line, Gas, Fee, and Solvency AIR

Inputs:

- parsed transaction fields;
- decoded account fields;
- public anchor base fee;
- parsed calldata/access-list counts.

Constraints:

- `account.nonce == tx.nonce`;
- `tx.nonce != u64::MAX`;
- `account.code_hash == KECCAK_EMPTY`;
- intrinsic gas:
  `21000 + 4 * zero_calldata + 16 * nonzero_calldata
  + 2400 * access_list_addresses + 1900 * storage_keys`;
- `gas_limit >= intrinsic_gas`;
- `max_fee_per_gas >= max_priority_fee_per_gas`;
- `max_fee_per_gas >= anchor.base_fee_per_gas`;
- checked U256 multiplication and addition for
  `gas_limit * max_fee_per_gas + value`;
- `account.balance >= max_cost`;
- public metadata opening equals `(gas_limit, max_fee_per_gas,
  max_priority_fee_per_gas)`.

Recommended decomposition:

- 64-bit and 256-bit limb arithmetic tables;
- less-than and equality tables;
- calldata/access-list counter bus from parser.

Cost risk:

- low to medium compared with cryptographic components. U256 checked arithmetic
  is straightforward but must be exact.

Protocol-change candidate:

- None needed for arithmetization. This is one of the most AIR-friendly parts
  of the statement.

### Nullifier AIR

Inputs:

- private authorization/nullifier witness;
- hidden sender address and nonce;
- public chain ID, protocol version;
- manifest/config admission domain ID;
- public `nullifier`.

Constraints:

- encode the slot under a manifest-bound domain:
  `(admission_domain_id, chain_id, protocol_version, sender, nonce)`;
- prove the nullifier was derived from the hidden Ethereum-authorized account
  under the selected STARK-friendly nullifier suite;
- prove deterministic same-slot equality and target collision resistance;
- avoid exposing sender, nonce, public key, signing scalar, or account proof
  data beyond the public nullifier equality relation.

Recommended decomposition:

- field-native hash or PRF chip selected by slice-local research;
- authorization bridge from the Ethereum sender chip to the nullifier chip;
- domain-separation and range checks for public slot fields;
- optional v1 H2C/Gamma/Keccak chip only for ablation or compatibility wrappers.

Cost risk:

- low to medium if the selected suite is field-native and avoids v1 H2C/Gamma;
- extremely high for the v1 RFC 9380 secp256k1 H2C/Gamma/Keccak construction.

Design guidance:

- Do not keep v1 H2C/Gamma in the encrypted Plonky3 path merely for wire
  compatibility.
- Preserve any required plaintext compatibility through a separate certificate,
  wrapper proof, or explicitly labeled compatibility relation.
- Publish compressed `Gamma` instead of only its Keccak index for cheaper proof
  checking is not a free win: it changes allowed leakage and public protocol
  semantics. It may be acceptable only after privacy review.

### Encryption Binding AIR

The research should evaluate encryption binding in two modes.

**Late-opening baseline.** The AIR does not prove full ciphertext correctness.
It proves the hidden payload relation and commitment binding, while public
admission checks bind ciphertext bytes and the public encryption transcript via
`ciphertext_commitment`. The opening layer later decrypts/authenticates and
checks that the opened payload recomputes `payload_commitment`. This mode is
expected to remove one of the largest GhostPool-owned costs from the custom
STARK relation, at the price of handling valid-proof/garbage-ciphertext
submissions as late lifecycle failures.

**Admission-time binding mode.** The AIR proves ciphertext correctness. For the
current production suite, this means:

- public transcript: recipient SEC1, ephemeral SEC1, AEAD nonce;
- private scheme witness: 32-byte ephemeral scalar;
- ECDH: ephemeral scalar times recipient public key;
- HKDF-SHA256 with GhostPool AAD;
- ChaCha20-Poly1305 encryption of hidden payload;
- ciphertext byte equality.

Constraints:

- parse and validate public ECIES transcript length and SEC1 points;
- `key_provider_id == Keccak256(domain || recipient_public_key)`;
- private ephemeral scalar is valid and derives the public ephemeral key;
- ECDH shared x-coordinate is computed correctly;
- HKDF-SHA256 derives the AEAD key over the exact GhostPool AAD;
- ChaCha20-Poly1305 encrypts the hidden signed transaction bytes to the public
  ciphertext;
- the AAD binds chain ID, protocol version, encryption header, anchor,
  public metadata commitment, nullifier, payload commitment, recipient key,
  ephemeral key, and nonce.

Recommended decomposition:

- secp256k1 scalar multiplication chip shared with ECDSA/nullifier;
- SHA-256/HKDF helper;
- ChaCha quarter-round and Poly1305 modular arithmetic chips;
- byte equality bus from signed transaction bytes to encryption plaintext.

Cost risk:

- baseline mode removes this component from the leaf AIR and shifts DoS handling
  to lifecycle/economic policy;
- admission-time binding mode is extremely high cost. This component alone may
  be too expensive for a first custom AIR unless the binding suite changes.

Protocol-change candidates:

- Use late-opening binding as the baseline and explicitly measure the security
  and DoS tradeoff against admission-time binding.
- Move from "prove exact ECIES encryption" to a verifiable encryption scheme
  designed for Plonky3 fields. This is a protocol change and requires opening
  adapter redesign.
- Use an external verifiable encryption proof recursively verified by the leaf
  proof. This preserves modularity but shifts complexity to proof composition.
- Keep the default fail-closed suite for any backend that cannot prove the
  production encryption binding. Fixture binding must remain test-only.

### Commitment Binder AIR

Inputs:

- outputs from parser, metadata, nullifier, encryption-context, and public input
  loader.

Constraints:

- `payload_commitment` equals the selected STARK-friendly suite commitment to
  the exact signed transaction bytes;
- `public_meta_commitment` equals the selected suite commitment to canonical
  public metadata;
- `ciphertext_commitment` equals the selected suite commitment to encryption
  context, public transcript, and ciphertext;
- `tx_commit` equals the selected suite binder over chain ID, protocol version,
  protocol hash, payload commitment, ciphertext commitment, nullifier, public
  metadata commitment, and anchor fields;
- all domains, encodings, field/byte conversions, and suite parameters are
  manifest-bound.

Cost risk:

- low to medium under a well-chosen Plonky3-native hash suite;
- high in v1-ablation mode if Keccak wire commitments are retained.

Design guidance:

- Add the Plonky3-native commitment suite as the production target, not as a
  later optimization.
- Keep v1 Keccak commitment binding only as a reference, migration, or ablation
  path.

## Public and Private Boundary

Allowed public leakage from the current protocol:

- nullifier equality for the same slot;
- public fee/gas metadata;
- ciphertext size and encryption header fields;
- payload, ciphertext, metadata, protocol, and transaction commitments;
- anchor block hash, number, state root, and base fee;
- chain ID, protocol version, proof backend identity through `protocol_hash`;
- proof size, verification success/failure, and timing metadata.

Forbidden leakage:

- sender address;
- nonce;
- signing scalar;
- recovered public key unless explicitly made public by a future protocol;
- signed transaction bytes and calldata;
- transaction destination and value;
- account proof path and account RLP;
- account balance and code hash;
- ECIES ephemeral scalar;
- decrypted payload;
- intermediate Keccak, SHA, MPT, ECDSA, H2C, and encryption values that are not
  already committed public outputs.

Relation-level leakage must be analyzed separately from proof-system
zero-knowledge. Even a hiding Plonky3 proof does not hide values intentionally
made public by the versioned public inputs, envelope fields, proof length,
timing, or same-nullifier replacement behavior.

## Plonky3-Specific Requirements

Plonky3 is a toolkit, not a turnkey GhostPool privacy proof. The relevant docs
explicitly include non-hiding commitment variants, while
`MerkleTreeHidingMmcs` exists as a configurable hiding MMCS. A future manifest
must therefore pin at least:

- Plonky3 crate versions;
- STARK/AIR identity and constraint-system hash;
- public input map hash;
- base field and extension field;
- PCS/MMCS identity;
- hiding commitment type and salt size;
- FRI parameters, query counts, blowup, proof-of-work bits, and challenger;
- Fiat-Shamir domain separators;
- RNG requirements for hiding commitments and witness polynomial masking;
- statement limits;
- verifier code identity;
- audit references and unresolved caveats.

The Least Authority audit is useful but not sufficient for GhostPool. Its
findings around verifier parameter validation, Fiat-Shamir initialization, input
validity checks, and soundness calculation point directly at fields that
GhostPool must pin or recompute from trusted configuration rather than trusting
proof-carried values.

The STARK ZK note is directly relevant: adding zero-knowledge to FRI-based
STARKs requires careful masking/randomization of witness polynomials, quotient
decomposition analysis, and special care for permutation or memory arguments.
GhostPool is likely to need lookup/permutation-style arguments for byte
parsing, memory, range checks, and crypto tables, so the ZK proof cannot be
claimed merely because the backend uses a STARK-family PCS.

## Cost Risk Register

| Component | Expected cost | Primary reason | Current recommendation |
| --- | --- | --- | --- |
| Public input/protocol binding | low to medium | mostly fixed-width checks, maybe Keccak | keep in main AIR |
| EIP-1559/RLP parser | medium to high | variable-length canonical byte parsing | bounded byte AIR and lower admission limits |
| ECDSA/sender recovery | very high | non-native secp256k1 and Keccak address | dedicated chip or reconsider signature path |
| Ethereum Keccak helper | very high | many sponge calls over variable bytes | shared optimized table for Ethereum-bound uses only |
| MPT account proof | very high | RLP, path logic, Keccak, absence proofs | specialized AIR or recursive subproof |
| Gas/fee/solvency | low to medium | U256 arithmetic only | direct AIR |
| STARK-friendly nullifier | target low to medium | depends on selected suite | production target; compare against v1 H2C/Gamma ablation |
| v1 H2C/Gamma nullifier | extremely high | SHA-256 XMD, secp256k1 H2C, scalar mul, Keccak | ablation/reference only unless master plan changes |
| Encryption binding baseline | lower than full binding | excludes ECIES/HKDF/ChaCha from the leaf AIR | compare with DoS controls and late-opening failure rate |
| ECIES admission-time encryption binding | extremely high | ECDH, HKDF-SHA256, ChaCha20-Poly1305 | keep as stronger comparison mode; likely needs redesign or recursion |
| STARK-friendly commitment binding | target low to medium | field-native hash/binder | production target |
| v1 Keccak commitment binding | high | Keccak suite | ablation/reference only |
| ZK masking/permutations | unknown | Plonky3 configuration dependent | admission blocker until reviewed |

## Design And Ablation Candidates

These are candidates to evaluate during slice-local research. Production
variants must preserve the master-plan scope; ablation variants must be labeled
as non-production unless they satisfy the production relation.

1. Smaller custom-backend statement limits for signed transaction bytes,
   calldata, access lists, account proof nodes, and ciphertext.
2. GhostPool-owned commitment suite using a Plonky3-native hash while retaining
   Ethereum Keccak where required by Ethereum semantics.
3. Signature relation that proves ECDSA verification against a witnessed public
   key instead of library-style sender recovery.
4. Circuit-friendly delegated admission key or account-abstraction path. This
   is not compatible with the current EOA-only v1 claim without additional
   protocol work.
5. Recursive subproof for account proof/MPT and possibly encryption binding.
6. Late-opening baseline that removes full ciphertext correctness from the
   admission proof and handles mismatches as lifecycle failures with explicit
   DoS controls.
7. Verifiable encryption suite designed for finite-field circuits rather than
   proving ECIES plus ChaCha20-Poly1305 directly.
8. STARK-friendly nullifier suite using a field-native PRF/hash or
   circuit-friendly authorization bridge, with a separate compatibility
   mechanism for plaintext slot consumption if needed.
9. Optional public `Gamma` or proof-carried `Gamma` opening for verifier
   efficiency only after privacy and linkability review.

## Admission Blockers

The following block admission eligibility for a Plonky3 custom backend:

- No source-backed Plonky3 configuration proving zero-knowledge for this exact
  AIR, including hiding commitments, masking, FRI openings, quotient
  decomposition, lookup/permutation arguments, and Fiat-Shamir transcript.
- No manifest schema extension that pins PCS/MMCS, hiding parameters, FRI
  parameters, challenge fields, RNG assumptions, public input map hash, and
  constraint-system hash.
- No cost evidence for Ethereum-bound secp256k1, Ethereum Keccak, and MPT under
  GhostPool statement limits.
- No reviewed STARK-friendly commitment and nullifier suite for GhostPool-owned
  primitives.
- No implemented late-opening DoS policy for excluding full encryption binding
  from the leaf AIR.
- No exact canonical AIR spec for EIP-1559/RLP/MPT edge cases.
- No independent review of relation-level leakage and proof-system ZK.
- Any remote prover mode that receives signing scalar, transaction bytes,
  account proof, or encryption witness and is still labeled safe for real
  accounts.
- Any non-hiding Plonky3 commitment or unmasked STARK proof mode presented as
  admission-grade privacy.
- Any verifier path that trusts prover-provided degree, FRI, AIR, public-input,
  or commitment parameters instead of manifest-pinned verifier configuration.

## Open Questions

| Topic | Question | Blocks implementation? | Blocks admission? |
| --- | --- | --- | --- |
| Plonky3 ZK mode | Which exact hiding MMCS/PCS and masking construction should be used? | yes for serious backend | yes |
| Field choice | Which Plonky3 base/extension field gives acceptable Keccak and secp256k1 costs? | yes | yes |
| ECDSA | Is direct secp256k1 ECDSA verification cheaper than recovery plus `sk * G` consistency? | no for research spike | yes |
| Nullifier | Which STARK-friendly nullifier suite preserves same-slot equality and account authorization without v1 H2C cost? | yes | yes |
| H2C ablation | What is the cost of RFC 9380 secp256k1 XMD:SHA-256 SSWU in AIR as a v1 baseline? | no | no unless v1 mode is proposed |
| MPT | Is direct account MPT proof feasible under current limits, or is recursion required? | no for isolated spike | yes |
| Encryption | What DoS controls make the late-opening baseline acceptable, and what is the delta to admission-time binding? | yes | yes |
| Commitments | Which STARK-friendly commitment suite should be used for GhostPool-owned binders? | yes | yes |
| Limits | What custom backend limits are acceptable without weakening the paper claim? | yes | yes |
| Public `Gamma` | Would exposing compressed `Gamma` leak more than intended nullifier equality? | no | yes if proposed |
| Reports | What proof timing, trace size, and warning data can be exposed without side-channel leakage? | no | yes |
| Audit | What independent review is required beyond Plonky3's existing audit? | no | yes |

## Near-Term Research Plan

1. Freeze a backend-agnostic leaf statement document that rewrites
   `NativeChecker::check` as a mathematical relation with exact encodings.
2. Produce a public/private leakage table for every intermediate value in this
   note.
3. Build a paper design for the AIR decomposition, including buses between
   parser, crypto, MPT, arithmetic, encryption, and commitment components.
4. Research Plonky3 hiding commitments and STARK masking requirements deeply
   enough to define a candidate manifest identity.
5. Estimate costs component-by-component before committing to a monolithic
   Plonky3 backend.
6. Select production-target STARK-friendly GhostPool-owned commitment and
   nullifier suites, then measure v1 Keccak/H2C only as an ablation baseline.

## Current Conclusion

A faithful Plonky3 AIR for the current GhostPool v1 leaf statement is possible
in principle but should not be the production default. It is useful as a cost
baseline for showing why GhostPool-owned Keccak/H2C/encryption choices should
not be carried into the custom STARK backend.

The practical path is to implement the master-plan relation: preserve
Ethereum-bound semantics, use STARK-friendly GhostPool-owned primitives, keep
encryption correctness in the late-opening baseline, and require hard ZK,
soundness, manifest, and independent-review gates before admission claims.
