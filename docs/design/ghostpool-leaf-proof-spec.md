# GhostPool Leaf Proof Spec

Date: 2026-05-19

Status: relation design artifact for the Plonky3 prover backend master plan.
This document owns the proof relation and public/private boundary. It does not
own Plonky3 parameter selection, AIR engineering details, or implementation
sequencing.

Primary inputs:

- [`plonky3-prover-backend-master-plan.md`](./plonky3-prover-backend-master-plan.md)
- [`NativeChecker`](../../crates/statement/src/native.rs)
- [`LeafWitness`](../../crates/statement/src/witness.rs)
- [`LeafPublicInputs`](../../crates/primitives/src/proof.rs)
- [`ProofBackendManifest`](../../crates/proof-types/src/manifest/types.rs)
- [`protocol-spec.md`](../protocol-spec.md)
- [`phase-4-proof-backends.md`](./phase-4-proof-backends.md)
- [`plonky3-ghostpool-arithmetization-notes.md`](./plonky3-ghostpool-arithmetization-notes.md)

## Role In The Document Set

This document defines the target relation for the production Plonky3 backend.
The current native/SP1 relation is a correctness reference for Ethereum-bound
semantics, not a requirement to keep GhostPool-owned Keccak/H2C choices. When
this document conflicts with older v1 protocol notes about GhostPool-owned
commitments, nullifiers, or encryption binding, the master plan controls.

## Purpose

The leaf proof must show that one encrypted GhostPool envelope represents an
Ethereum-compatible head-of-line EIP-1559 transaction, without giving validators
the private witness.

The Plonky3 production relation is:

```text
R_plonky3_v2(public_inputs_v2, manifest, witness) = accept
```

where:

- `public_inputs_v2` are the versioned public inputs for the Plonky3 relation;
- `manifest` binds the proof relation, public-input schema, GhostPool-owned
  suites, Ethereum fork ruleset, Plonky3 configuration, and `protocol_hash`;
- `witness` contains the private transaction, account proof, authorization,
  nullifier, and optional encryption-binding material.

The native checker remains the executable reference for overlapping Ethereum
semantics, but it is not a privacy-preserving proof system and it is not the
source of truth for STARK-native GhostPool-owned primitives.

## Public Instance

The public instance must be versioned and manifest-bound. It should preserve the
same logical roles as the current `LeafPublicInputs`, but it may use a new
schema, encoding, and field representation when required for STARK-friendly
commitments and nullifiers.

| Field | Role |
| --- | --- |
| `nullifier` | Public pool key for same-slot conflict detection. |
| `payload_commitment` | STARK-friendly commitment to the hidden signed EIP-1559 payload. |
| `ciphertext_commitment` | STARK-friendly commitment to ciphertext, encryption header, and public encryption context. |
| `public_meta_commitment` | STARK-friendly commitment to public fee/gas metadata. |
| `tx_commit` | Envelope-level binder over all public leaf fields. |
| `anchor` | Public block hash, block number, state root, and base fee. |
| `chain_id` | Public replay-protection chain ID. |
| `protocol_hash` | Manifest-derived statement/backend/fork/suite binding. |
| `protocol_version` | Public GhostPool protocol version. |

The public-input schema hash must bind field order, encoding, widths, domain
separators, and whether values are bytes, base-field elements, extension-field
elements, or digests. Existing `LeafPublicInputs::encode` is a v1 reference; a
Plonky3 v2 schema must be explicit rather than inferred from current Rust
layout.

## Private Witness

The private witness contains:

| Field | Private content |
| --- | --- |
| `signed_eip1559_tx` | Exact signed EIP-2718/EIP-1559 transaction bytes. |
| `public_meta` | Opening for public metadata; values are intentionally public through commitments/envelope policy. |
| `account_proof.account_rlp` | Account state opening, or absence/default-account witness. |
| `account_proof.proof_nodes` | EIP-1186/MPT proof nodes for the hidden sender. |
| `authorization_witness` | Ethereum account signing scalar, public key witness, or equivalent material needed to prove sender authorization. |
| `nullifier_witness` | Secret material and intermediate values required by the selected STARK-friendly nullifier suite. |
| `encryption_binding.scheme_witness` | Present only for an optional admission-time binding mode; not required by the first production backend. |

The verifier, mempool, validator, public artifacts, and reports must not receive
private witness material.

## Required Relation

The proof must establish all checks below, either inside the private relation or
as manifest-bound verifier checks that are explicitly outside the private
relation. A backend may reorder internal constraints only when the accepted
language and leakage boundary remain equivalent.

### Protocol Binding

The statement binds:

- `inputs.chain_id == config.chain_id`;
- `inputs.protocol_version == config.protocol_version`;
- the configured admission domain;
- statement ID, public-input schema, GhostPool-owned suite IDs, encryption
  binding mode, Ethereum fork ruleset, and backend proof binding hash;
- the complete Plonky3 configuration identity;
- `inputs.protocol_hash == manifest.protocol_hash()`.

The proof must not accept prover-supplied backend, field, FRI, PCS, MMCS,
statement-limit, suite, or public-input-map parameters that differ from the
manifest.

### Witness Limits

The relation must enforce the active statement limits for:

- signed transaction bytes;
- calldata bytes;
- access-list addresses and storage keys;
- ciphertext bytes;
- encryption-header component sizes;
- account proof node count, per-node size, and total proof-node bytes;
- any optional encryption-binding witness size if the stronger mode is enabled.

If a limit affects proof shape, the privacy spec must classify the resulting
length leakage as allowed or require padding.

### Ethereum Transaction Validity

The relation must prove Ethereum-compatible transaction semantics:

- the payload is an EIP-2718 typed transaction with type byte `0x02`;
- the RLP structure is canonical and fully consumed;
- `chain_id` matches public input and manifest configuration;
- contract creation is rejected unless a later manifest-bound fork explicitly
  permits it;
- `r` and `s` are in range and nonzero;
- `s` satisfies the low-s rule;
- ECDSA verification or recovery proves the transaction is authorized by the
  hidden Ethereum account;
- the hidden sender address is the Ethereum address derived from the authorized
  secp256k1 public key.

This part is Ethereum-bound. It may be optimized internally, but it must not
change Ethereum authorization semantics.

### Account Proof and Head-Of-Line Checks

The relation must prove:

- account proof key is `Keccak256(sender)`;
- the provided MPT proof verifies against `anchor.state_root`;
- the account RLP decodes canonically, or absence is handled as the default
  account case;
- `account.nonce == tx.nonce`;
- `tx.nonce != u64::MAX`;
- `account.code_hash == KECCAK_EMPTY`;
- intrinsic gas is computed exactly from calldata and access-list counts;
- `gas_limit >= intrinsic_gas`;
- `max_fee_per_gas >= max_priority_fee_per_gas`;
- `max_fee_per_gas >= anchor.base_fee_per_gas`;
- `gas_limit * max_fee_per_gas + value` does not overflow and is covered by
  account balance.

This part is also Ethereum-bound. Keccak, RLP, MPT, and U256 exactness remain
because they buy Ethereum compatibility.

### GhostPool-Owned Commitments

The production Plonky3 relation should use a STARK-friendly GhostPool-owned
commitment suite from the first implementation path. The selected suite must be
manifest-bound and should cover:

- payload commitment;
- public metadata commitment;
- ciphertext commitment;
- transaction/admission binder;
- public-input binding where not already handled by the proof system;
- any digest used only by GhostPool and not by Ethereum consensus.

The proof must constrain each public commitment to the selected suite's canonical
encoding. Ethereum-required Keccak uses are separate from the GhostPool-owned
commitment suite and must not force GhostPool-owned commitments back to Keccak.

### Nullifier

The production Plonky3 relation should use a STARK-friendly nullifier suite from
the first implementation path. The suite must satisfy:

- deterministic equality for the same `(admission_domain, chain_id,
  protocol_version, sender, nonce)` slot;
- unforgeability tied to the Ethereum account authorization witness;
- no sender, nonce, public key, signing scalar, or account-proof leakage beyond
  the public nullifier equality relation;
- collision resistance at the target security level;
- manifest-bound domain separation, encoding, and suite parameters.

The current v1 RFC 9380 secp256k1 H2C/Gamma/Keccak construction is a reference
and ablation baseline, not the default production target for Plonky3. If
plaintext compatibility still needs the v1 nullifier path, that compatibility
should be handled by an explicit wrapper, certificate, or separate relation
rather than silently reintroducing v1 H2C cost into the encrypted STARK path.

### Encryption Binding

The first production Plonky3 backend uses the late-opening baseline.

**Mode A: late-opening baseline.** The leaf relation proves the hidden payload,
payload commitment, nullifier, metadata, and `tx_commit`. Admission-side public
checks bind ciphertext bytes, the public encryption transcript, and public
context through `ciphertext_commitment`, but the proof does not prove that the
ciphertext decrypts to the hidden payload. Opening later authenticates the
ciphertext and accepts it only if the opened payload recomputes the admitted
`payload_commitment`.

This mode keeps standard encryption outside the STARK relation. Its DoS/liveness
risk is that a submitter can provide a valid proof for one payload and a garbage
or mismatched ciphertext. That risk must be handled by lifecycle state, expiry,
fee/deposit policy, rate limits, and builder-safe output that only releases
opened-valid payloads.

**Mode B: admission-time ciphertext binding.** The proof additionally proves
that the public ciphertext encrypts the same hidden payload. This is out of
scope for the first production backend and remains a comparative or later
cryptographic design track.

Fixture encryption is test-only and cannot support an admission-grade claim.

## Checks Outside The Private Relation

The admission path may perform public checks outside the proof:

- manifest structural validation;
- `inputs.protocol_hash == manifest.protocol_hash()`;
- public commitment recomputation from envelope fields already public to the
  validator;
- anchor freshness and canonicality;
- duplicate/replacement checks by public nullifier;
- pool policy over public fee/gas metadata;
- proof parsing and verifier error handling.

No outside check may fetch private account witnesses, sender-dependent RPC
proofs, signing scalars, transaction plaintext, or encryption witnesses.

## Proof Shape

For privacy, proof shape is part of the observable verifier view. The backend
design must either make the following a function of public manifest parameters
and public inputs only, or explicitly classify the leakage:

- proof size;
- trace length and width;
- number of lookup/permutation tables;
- account-proof and transaction-parser shape;
- ciphertext and payload length classes;
- verifier error class;
- verification timing buckets;
- `ProofReport` warnings and metadata.

Private byte lengths, private table multiplicities, failing row IDs, and
private parser branch structure must not leak accidentally.

## Equivalence Criteria

Before a backend can claim it proves this relation, its design evidence must
show:

- every Ethereum-bound native acceptance path is represented where the v2
  relation preserves the same Ethereum semantics;
- every native rejection path relevant to Ethereum authorization, account state,
  gas, fees, and solvency is represented;
- intentional differences from v1 commitments, nullifiers, or encryption binding
  are explicit, manifest-bound, and covered by privacy/security review;
- public inputs are exactly the versioned public instance for this relation;
- private witnesses are not exposed to validator-side APIs or reports;
- optimizations do not weaken the active privacy claim.

## Open Design Items

Slice-local research must still select and justify:

- the concrete STARK-friendly commitment suite;
- the concrete STARK-friendly nullifier suite;
- public-input field and encoding representation;
- whether plaintext compatibility needs a wrapper/certificate relation;
- padding strategy for private byte lengths and table multiplicities;
- cost and security deltas against the v1 Keccak/H2C reference relation.
