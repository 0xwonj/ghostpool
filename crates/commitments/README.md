# ghostpool-commitments

Commitment suite implementations for GhostPool-owned public commitments.

This crate owns the active `keccak256-wire/v1` commitment suite:

- payload commitment
- public metadata commitment
- ciphertext commitment
- transaction commitment
- public nullifier index from compressed SEC1 `Gamma`
- leaf public-input hash
- leaf public-input encoding hash
- protocol hash

It does not own Ethereum-required Keccak semantics, secp256k1 hash-to-curve,
DLEQ, proof manifest fingerprints, RPC, or backend SDK integrations.
