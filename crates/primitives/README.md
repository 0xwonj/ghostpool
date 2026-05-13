# ghostpool-primitives

Core protocol data types and canonical encoding for the active GhostPool base
protocol.

## Active Types

| Module | Description |
| --- | --- |
| `nullifier` | Public `NullifierIndex` pool key |
| `envelope` | `TxEnvelope`, `EncryptionHeader`, and `ChainAnchor` |
| `proof` | Serialized `LeafProof` and `LeafPublicInputs` |
| `meta` | Public EIP-1559 fee metadata |
| `binding` | Protocol version, suite IDs, domain binding, and protocol binding |
| `encoding` | Canonical binary encoding for protocol and commitment inputs |

GhostPool-owned commitment calculations live in `ghostpool-commitments`.
Ethereum-specific hashes and nullifier hash-to-curve logic do not live in this
crate.

## Envelope Shape

```text
TxEnvelope
├── ciphertext
├── encryption_header
├── payload_commitment
├── ciphertext_commitment
├── nullifier
├── leaf_proof
├── public_meta
├── tx_commit
├── anchor
├── chain_id
└── protocol_version
```

Reference snapshots, dependency proofs, tick artifacts, and set commitments are
archived under `archive/code/pre-v0.2-reset/` and are not part of this active
crate surface.
