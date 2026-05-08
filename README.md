# GhostPool

GhostPool is a research prototype for an encrypted Ethereum mempool sidecar. The
active code path focuses on one narrow base protocol:

```text
encrypted envelope
-> cheap admission checks
-> canonical fresh-anchor check
-> leaf proof verification
-> nullifier-keyed verified pool
-> chain-event pruning
```

Future transactions, dependency proofs, tick artifacts, recursive aggregation,
and the old Plonky3 prototype are archived or documented as future work. They
are not active implementation claims.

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
- the nullifier is not already confirmed on-chain
- the anchor block hash is canonical and within the configured freshness window
- the leaf proof verifies against the envelope public inputs

Pending transactions are keyed by nullifier. A transaction with the same
nullifier may replace the existing entry only if its fee cap satisfies the
configured bump policy.

## Workspace

- `crates/primitives`: base protocol types and domain-separated commitments
- `crates/proof`: `LeafVerifier` boundary and deterministic `StubBackend`
- `crates/chain`: chain, state, and event provider traits with mock/Reth adapters
- `crates/mempool`: admission pipeline and verified transaction storage
- `crates/validator`: sidecar node and HTTP RPC server

## Research Notes

- `docs/ethresearch-ghostpool.md`: current EthResearch version of the idea
- `docs/paper-storyline.md`: paper contribution and structure draft
- `docs/implementation-master-plan.md`: phased implementation and review plan
- `docs/protocol-spec.md`: active protocol specification
- `docs/rust-architecture.md`: target Rust architecture
- `docs/future-transactions/`: unresolved future-transaction design notes
- `docs/archive/`, `archive/code/pre-v0.2-reset/`, and `archive/code/legacy-client/`: stale material kept for reference

## Quick Check

```bash
cargo test --workspace --all-targets
```
