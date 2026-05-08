# ghostpool-primitives

Core data types and commitment helpers for the active GhostPool base protocol.

## Active Types

| Module | Description |
| --- | --- |
| `nullifier` | Opaque public nullifier key |
| `envelope` | `TxEnvelope` and `TxCommit` |
| `proof` | Serialized `LeafProof` container |
| `meta` | Public EIP-1559 fee metadata |
| `binding` | Protocol version and chain-domain binding |
| `hash` | Domain-separated commitment helpers |
| `poseidon2` | BabyBear Poseidon2 sponge helper |

## Envelope Shape

```text
TxEnvelope
├── ciphertext
├── ciphertext_commitment
├── nullifier
├── leaf_proof
├── public_meta
├── tx_commit
├── anchor_block_hash
└── chain_id
```

Reference snapshots, dependency proofs, tick artifacts, and set commitments are
archived under `archive/code/pre-v0.2-reset/` and are not part of this active
crate surface.
