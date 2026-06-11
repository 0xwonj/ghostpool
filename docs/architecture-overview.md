# GhostPool Architecture Overview

![GhostPool architecture overview](./architecture-overview.png)

This diagram summarizes the active architecture across the protocol and Rust
implementation docs:

- client/prover code owns private witness fetching, nullifier derivation,
  envelope construction, and proving;
- validator-side code owns public admission checks, proof verification,
  nullifier-keyed pool storage, replacement, and reorg-aware confirmation state;
- plaintext compatibility is represented as `SEC1(Gamma) + DLEQProof` feeding
  the same shared nullifier namespace;
- the paper harness is a protocol runtime plus trace reducers, so measurements
  are derived from runtime events rather than synthetic formulas or claim
  certification.

Primary source documents:

- [`protocol-spec.md`](./protocol-spec.md)
- [`rust-architecture.md`](./rust-architecture.md)
- [`harness-runtime-architecture.md`](./harness-runtime-architecture.md)

The PNG is generated from [`architecture-overview.svg`](./architecture-overview.svg).
