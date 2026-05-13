# Review: GhostPool Protocol Spec

Date: 2026-05-08

Status: superseded review snapshot. Use `docs/protocol-spec.md` as the active
specification and `docs/implementation-master-plan.md` for current roadmap
state.

Reviewed document:

- [`docs/protocol-spec.md`](./protocol-spec.md)

Status: reviewed and patched for implementation-readiness.

## Verdict

The protocol spec now has the right paper-grade shape:

- validator-side admission does not fetch private account witnesses;
- encrypted witness generation is client/prover-side;
- envelope fields include anchor block number, state root, and base fee;
- the nullifier is framed as an ECVRF-compatible slot key;
- the leaf statement includes consensus-relevant EIP-1559 validity checks;
- ciphertext/payload mismatch is modeled as a post-decryption failure;
- SP1 is first implementation backend, with RISC Zero required as a comparator.

The most important review corrections were incorporated directly into the spec.

## Corrections Applied

### 1. Admission Claim Narrowed

The original claim risked implying that admission can reject every invalid
ciphertext/payload mismatch before decryption. The spec now says admission
rejects invalid proof statements, duplicate nullifiers, stale anchors, and
under-resourced transactions against a fresh anchor, while ciphertext/payload
mismatch is detected by the authenticated opening adapter after decryption.

### 2. Encryption Header Added

`EncryptionContext` previously depended on fields not present in the envelope.
The spec now includes:

```text
EncryptionHeader {
  scheme_id: u16,
  key_provider_id: B256,
  key_id_or_epoch: bytes,
  public_encryption_transcript: bytes,
}
```

The envelope carries `encryption_header`, and validators can recompute
`ciphertext_commitment`.

### 3. Canonical Encoding Added

The spec now defines commitment encoding rules:

- fixed-width integers are big-endian;
- `U256` is 32-byte big-endian;
- byte arrays are `u32_be_len || bytes`;
- structs encode fields in spec order;
- no Serde/JSON/debug formatting as commitment input.

This is necessary before implementing Rust commitment functions and test
vectors.

### 4. Wire Hash Suite Defined

The spec now defines:

```text
H_wire = Keccak256
```

This avoids ambiguity with the current code's Poseidon2 helpers. Poseidon2 can
remain an internal proof/backend optimization only if constrained to the same
public wire digest.

### 5. Private Witness Provider Trust Clarified

The spec now states that a third-party `PrivateWitnessProvider` sees the hidden
address unless it is local or anonymity-preserving. GhostPool hides
sender/nonce from admission validators, not necessarily from the witness source
used by the prover.

### 6. Payload Commitment Leakage Added

The leakage list now includes public payload commitment and later payload
equality. A deterministic payload commitment is linkable after payload reveal.

### 7. Protocol Hash Defined

The spec now defines:

```text
protocol_hash = H_wire(
  "ghostpool/protocol-hash/v1" ||
  statement_id ||
  encoding_id ||
  commitment_suite_id ||
  nullifier_h2c_suite_id ||
  proof_binding_hash ||
  fork_ruleset_id ||
  admission_domain_id
)
```

`protocol_hash` is now included in `tx_commit`.

### 8. Base Fee Made Mandatory

`anchor_base_fee_per_gas` is now required, and validator anchor checks include:

```text
header(anchor_block_hash).base_fee_per_gas == anchor_base_fee_per_gas
```

The proof must assert:

```text
tx.max_fee_per_gas >= anchor_base_fee_per_gas
```

The validator still revalidates against admission/current-head base-fee policy.

### 9. Remote Proving Warning Added

The spec now warns that remote proving can expose the Ethereum signing scalar if
the witness contains `sk`. Production proving must be local or use a construction
that never exports the account signing scalar.

### 10. H2C and DLEQ Details Tightened

The spec now gives concrete suite identifiers:

```text
H2C_SUITE = "secp256k1_XMD:SHA-256_SSWU_RO_"
H2C_DST   = "GHOSTPOOL-V1-NULLIFIER-H2C-SECP256K1_XMD:SHA-256_SSWU_RO_"
DLEQ_DST  = "GHOSTPOOL-V1-DLEQ-SECP256K1-SHA256"
```

RFC 9497-style DLEQ handling is now a MUST.

### 11. Replacement Policy Tightened

Replacement now requires checked public fee-cap and priority-fee bump:

```text
checked(new.max_fee_per_gas >= old.max_fee_per_gas + min_replacement_bump)
checked(new.max_priority_fee_per_gas >= old.max_priority_fee_per_gas + min_replacement_bump)
```

### 12. `PublicMeta.version` Removed

Protocol version is top-level envelope data. Public metadata no longer carries a
duplicate version field in the spec.

### 13. Current Code Gap Noted

The spec now explicitly says the current Rust workspace predates this spec and
must migrate `TxEnvelope`, `LeafPublicInputs`, and admission checks. In
particular, spec-compliant admission must reject wildcard `chain_id == 0`.

## Remaining Design Notes

The spec is implementable, but two points should stay visible during
architecture and implementation:

1. **Canonical encoding must be finalized with vectors before backend work.**
   Proof backends, workload generators, and admission tests will all depend on
   these bytes.

2. **The closed-admission-domain assumption is central.**
   If plaintext Ethereum transactions bypass GhostPool without nullifier
   artifacts, the shared namespace cannot track those slots. The prototype must
   either use a closed domain or implement an artifact-retention mechanism.

## Next Step

Use the spec as the authority for:

- [`docs/rust-architecture.md`](./rust-architecture.md)
- implementation migration tickets;
- test-vector generation;
- benchmark harness design.
