# Shared Nullifier Namespace Closure

Date: 2026-05-13

Status: Milestone 3 closure record.

2026-05-21 paper-harness update: the E8 retention harness now includes a
mixed namespace row that submits an encrypted GhostPool candidate and confirms
the same `NullifierIndex` through a plaintext-DLEQ artifact. This makes the
shared-namespace claim visible in the paper artifact stream while preserving
the boundary that live Reth extraction remains E10 operator evidence.

This record closes the repository-level path for encrypted and plaintext
slot-consuming events to reach one confirmed-nullifier view inside a GhostPool
admission domain.

## Scope

Implemented:

- protocol-visible confirmed-nullifier and plaintext DLEQ certificate artifacts;
- chain events that carry ordered confirmed-nullifier artifacts instead of raw
  nullifier lists;
- mempool validation of confirmed-nullifier artifact shape, domain, protocol
  version, commitment suite, and nullifier H2C suite before mutating retained
  confirmations;
- plaintext DLEQ adapter verification from a signed EIP-1559 transaction plus a
  public certificate;
- shared confirmed-nullifier retention, conflict detection, reorg rollback, and
  pending-pool removal for encrypted and plaintext artifacts.

Not implemented here:

- real Reth block-body nullifier extraction;
- a live builder or txpool sidecar transport;
- real encrypted proving or client witness flow.

The selected Milestone 3 event boundary is a deterministic sidecar artifact
stream represented by ordered `ChainEvent` values carrying
`ConfirmedNullifierArtifact` values. Reth DB access remains anchor-only and
does not expose a `ChainEventSource` until a real extractor and total-order
event stream exist.

## Artifact Types

`ghostpool-primitives` now owns:

- `ConfirmedNullifierSourceKind`;
- `ConfirmedNullifierArtifact`;
- `ConfirmedNullifierBlockBatch`;
- `PlaintextDleqCertificateArtifact`;
- canonical artifact encoding and artifact hashes.

These are protocol DTOs. They do not implement hash-to-curve, DLEQ, transaction
decoding, or commitment-suite hashing.

## Ethereum Plaintext Adapter

`ghostpool-chain::ethereum::plaintext` verifies plaintext compatibility
inclusions behind the `ethereum-plaintext` feature.

The verifier:

- decodes a signed EIP-1559 transaction;
- rejects malformed, trailing, or non-canonical transaction bytes;
- recovers the Ethereum signer;
- checks certificate chain ID, protocol version, admission domain, commitment
  suite, and nullifier H2C suite;
- checks transaction type, signing hash, signer address, and nonce against the
  certificate;
- resolves the configured H2C suite and verifies the DLEQ proof through
  `ghostpool-crypto`;
- resolves the configured commitment suite and computes
  `nullifier_index_from_sec1_gamma`;
- returns a `ConfirmedNullifierArtifact::PlaintextDleq` carrying the computed
  shared nullifier.

This keeps DLEQ math in `ghostpool-crypto`, commitment hashing in
`ghostpool-commitments`, protocol artifact data in `ghostpool-primitives`, and
Ethereum plaintext adapter policy outside `validator` and `mempool`. The adapter
lives under `ghostpool-chain` because it is part of the Ethereum evidence
extraction boundary, not a standalone protocol crate.

## Mempool Semantics

`ghostpool-mempool` now records block confirmations from
`ConfirmedNullifierArtifact` values.

For every artifact, mempool validates:

- source-kind shape;
- local `chain_id`;
- local protocol version;
- local admission-domain ID;
- active commitment suite ID;
- active nullifier H2C suite ID.

Only then does it record the artifact's `nullifier_index` in the retained
confirmed-nullifier store.

The same retained set is used for:

- encrypted admission rejection;
- post-proof insertion rejection;
- builder-ready handoff filtering;
- plaintext DLEQ confirmations;
- reorg rollback;
- duplicate confirmation conflict detection.

## Tests

Coverage added or preserved:

- encrypted artifact confirms and removes a pending encrypted envelope;
- plaintext artifact confirms and removes a pending encrypted envelope with the
  same `NullifierIndex`;
- cross-domain confirmed artifacts are rejected before mutating confirmed state;
- duplicate nullifier artifacts in different canonical blocks conflict unless
  the earlier block is rolled back;
- reorg rollback removes only nullifiers from reverted block identities;
- retention pruning still covers the configured reorg/freshness horizon;
- valid plaintext DLEQ certificate produces a confirmed-nullifier artifact;
- cross-domain plaintext DLEQ certificate is rejected;
- replaying a certificate against a different signed transaction is rejected;
- the E8 retention harness records a plaintext-DLEQ confirmed artifact removing
  an encrypted candidate with the same nullifier, and suite admission requires
  that mixed row before E8 is paper-usable.

## Evidence Boundary

This milestone supports the repository claim that encrypted and plaintext
slot-consuming artifacts can enter the same GhostPool confirmed-nullifier view.

It does not yet support a real-Ethereum extraction claim. Any paper wording
about live Ethereum plaintext/encrypted coexistence still needs the later
integration milestone to provide a real extractor or sidecar transport evidence.

## Verification

Commands run:

```bash
cargo fmt --check
cargo test -p ghostpool-primitives -p ghostpool-chain -p ghostpool-mempool --all-targets
cargo test -p ghostpool-chain --features ethereum-plaintext --all-targets
cargo test -p ghostpool-validator --all-targets
cargo test -p ghostpool-validator --test e2e_rpc
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
git diff --check
```

The sandboxed validator test command fails only for the `e2e_rpc` loopback
listener. The exact e2e target must be run with local socket permission.
