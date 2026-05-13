# GhostPool

GhostPool is a research prototype for an encrypted Ethereum mempool sidecar. The
active code path focuses on one narrow base protocol:

```text
encrypted envelope
-> cheap admission checks
-> canonical fresh-anchor check
-> manifest-bound leaf verifier
-> nullifier-keyed lifecycle pool
-> authenticated opening result
-> builder-safe opened-payload handoff
```

Future transactions, dependency proofs, tick artifacts, recursive aggregation,
and the old Plonky3 prototype are archived or documented as future work. They
are not active implementation claims.

SP1 Groth16/PLONK verification is wired behind the `sp1` feature. RISC Zero
receipt verification is wired behind the `risc0` feature, with composite
receipts kept non-admission-eligible and dev/fake receipts rejected. SP1
core/compressed modes remain fail-closed. The fixture and native-reference
verifiers are not production proof systems. Checked-in valid SP1/RISC Zero proof
fixtures are still blocked by prover/tooling availability and must not be used
as Phase 7 or paper evidence yet.

## Active Protocol Surface

Users submit a `TxEnvelope` containing:

- encrypted payload bytes
- ciphertext commitment
- public nullifier
- one leaf proof
- public EIP-1559 fee metadata
- transaction commitment
- canonical anchor block hash
- chain ID and protocol version

The mempool admits an envelope only if:

- the envelope is structurally valid and within size limits
- domain, chain ID, protocol version, ciphertext commitment, and transaction commitment match
- the nullifier is not already confirmed in the GhostPool admission domain
- the anchor block hash is canonical and within the configured freshness window
- the leaf proof verifies against the envelope public inputs

Pending transactions are keyed by nullifier. A transaction with the same
nullifier may replace the existing entry only if its fee cap satisfies the
configured bump policy.

After admission, the pool tracks each entry's opening lifecycle separately from
proof verification. Decryption transcripts are applied through a scheme-neutral
opening adapter, the decrypted payload commitment is rechecked centrally, and
builder/txpool consumers can only receive `BuilderReadyPayload` values after
current head, base fee, replacement state, and confirmed-nullifier state are
revalidated. Confirmed nullifiers are retained by canonical block identity for a
horizon covering both reorg rollback and anchor freshness.

## Workspace

- `crates/primitives`: base protocol types, suite IDs, and canonical encoding
- `crates/commitments`: GhostPool-owned public commitment suite implementations
- `crates/crypto`: secp256k1 nullifier H2C, Gamma, and DLEQ primitives
- `crates/statement`: deterministic native leaf statement checker
- `crates/proof-types`: proof backend manifests and protocol-binding metadata
- `crates/verifier`: backend-neutral `LeafVerifier` boundary and verification reports
- `crates/verifier-backends`: fixture, native reference, SP1, and RISC Zero verifier adapters
- `crates/prover`: backend-neutral prover boundary with generic witness input
- `crates/prover-backends`: user-side concrete prover host scaffolding
- `crates/client`: user-side witness, proving, and envelope preparation scaffolding
- `crates/chain`: public chain anchor/event provider traits, mock/Reth support, and optional Ethereum plaintext DLEQ adapters
- `crates/opening`: scheme-neutral opening context, adapter trait, and opening state
- `crates/mempool`: admission pipeline, lifecycle storage, and builder-safe handoff
- `crates/validator`: sidecar node and HTTP RPC server
- `guests/sp1-leaf`: SP1 leaf-statement guest scaffold

## Research Notes

Local research notes and planning drafts live under `docs/`, which is ignored
until the documents are cleaned up for versioned publication.

## Quick Check

```bash
cargo test --workspace --all-targets
```
