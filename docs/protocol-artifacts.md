# GhostPool Protocol Artifact Formats

Date: 2026-05-13

Status: Milestone 1 output, with confirmed-nullifier and plaintext DLEQ
artifact types implemented in Milestone 3.

The formats here are v1 formats. Do not introduce v2 names for the current
refactor. There are no production consumers to preserve yet; stale fixture-only
names should be removed or renamed rather than kept as compatibility aliases.

Implemented Milestone 3 formats:

- `ConfirmedNullifierArtifact`;
- `ConfirmedNullifierBlockBatch`;
- `PlaintextDleqCertificateArtifact`.

Pending formats:

- real SP1/RISC Zero proof envelopes backed by checked-in valid proof artifacts;
- benchmark artifact bundle output.

## Encoding Rules

Artifacts use the same canonical binary encoding policy as protocol
commitments:

- `u8`, `u16`, `u32`, and `u64` are big-endian fixed width;
- `U256` is 32-byte big-endian;
- `B256` is 32 raw bytes;
- `Address` is 20 raw bytes and is encoded through `EncodeBytes(address)`;
- byte strings are `u32_be_len || bytes`;
- lists are `u32_be_count || item_0 || ... || item_n`;
- optional fields are `0x00` for none or `0x01 || encoded_value` for some;
- enum tags are explicit `u8` values listed below;
- JSON, TOML, Serde debug output, and display strings are never commitment or
  artifact-hash inputs.

## Confirmed Nullifier Artifacts

Confirmed nullifier artifacts make included GhostPool-domain slot consumption
visible to validators over the reorg and freshness horizon.

### Domain Identifiers

```text
CONFIRMED_NULLIFIER_ARTIFACT_ID = "ghostpool/confirmed-nullifier-artifact/v1"
CONFIRMED_NULLIFIER_BLOCK_BATCH_ID = "ghostpool/confirmed-nullifier-block-batch/v1"
CONFIRMED_NULLIFIER_ARTIFACT_HASH_ID = "ghostpool/confirmed-nullifier-artifact-hash/v1"
```

### Source Kind Tags

```text
1 = encrypted_envelope
2 = plaintext_dleq
3 = external_domain_artifact
```

`external_domain_artifact` is reserved for a future bounded deployment
mechanism such as a builder commitment or on-chain extension field. It is not
active production behavior.

### `ConfirmedNullifierArtifact`

```text
ConfirmedNullifierArtifact {
  artifact_id: EncodeBytes(CONFIRMED_NULLIFIER_ARTIFACT_ID),
  protocol_version: u8,
  chain_id: u64,
  admission_domain_id: B256,
  commitment_suite_id: EncodeBytes,
  nullifier_h2c_suite_id: EncodeBytes,
  nullifier_index: B256,
  source_kind: u8,
  source_tx_hash: Option<B256>,
  tx_commit: Option<B256>,
  gamma_sec1: Option<EncodeBytes>,
  plaintext_certificate_hash: Option<B256>,
}
```

Rules:

- `nullifier_index` is the pool key confirmed by this artifact.
- `source_tx_hash` is the Ethereum transaction hash or deployment-specific
  inclusion hash when available.
- encrypted inclusions SHOULD set `tx_commit` when the included payload can be
  linked to an admitted GhostPool envelope.
- plaintext DLEQ inclusions MUST set `gamma_sec1` and
  `plaintext_certificate_hash`.
- `gamma_sec1` MUST be canonical compressed SEC1 and exactly 33 bytes when
  present.
- `plaintext_certificate_hash` is the hash of the canonical
  `PlaintextDleqCertificateArtifact` bytes under
  `CONFIRMED_NULLIFIER_ARTIFACT_HASH_ID`.
- validators MUST reject an artifact whose `chain_id`, `protocol_version`,
  `admission_domain_id`, commitment suite, or H2C suite does not match local
  configuration.

### `ConfirmedNullifierBlockBatch`

```text
ConfirmedNullifierBlockBatch {
  batch_id: EncodeBytes(CONFIRMED_NULLIFIER_BLOCK_BATCH_ID),
  chain_id: u64,
  admission_domain_id: B256,
  block_hash: B256,
  block_number: u64,
  parent_hash: B256,
  event_source_id: EncodeBytes,
  artifacts: List<ConfirmedNullifierArtifact>,
}
```

Rules:

- artifact order MUST match deterministic block/event order;
- reorg rollback removes the batch associated with reverted block identity;
- reorg addition inserts the batch associated with the new canonical block;
- duplicate `nullifier_index` in different canonical block identities is a
  conflict unless the earlier block was reverted first;
- retention MUST cover at least the larger of reorg horizon and anchor
  freshness window.

## Plaintext DLEQ Certificate Artifact

The plaintext path lets a visible Ethereum transaction participate in the same
GhostPool nullifier namespace without a ZK proof.

### Domain Identifier

```text
PLAINTEXT_DLEQ_CERTIFICATE_ID = "ghostpool/plaintext-dleq-certificate/v1"
```

### `PlaintextDleqCertificateArtifact`

```text
PlaintextDleqCertificateArtifact {
  certificate_id: EncodeBytes(PLAINTEXT_DLEQ_CERTIFICATE_ID),
  protocol_version: u8,
  chain_id: u64,
  admission_domain_id: B256,
  commitment_suite_id: EncodeBytes,
  nullifier_h2c_suite_id: EncodeBytes,
  tx_type: u8,
  tx_signing_hash: B256,
  address: EncodeBytes,
  nonce: u64,
  public_key_sec1: EncodeBytes,
  gamma_sec1: EncodeBytes,
  challenge: [u8; 32],
  response: [u8; 32],
}
```

Rules:

- `address` MUST be the Ethereum address recovered from `public_key_sec1`.
- `public_key_sec1` and `gamma_sec1` MUST be canonical compressed SEC1
  encodings and exactly 33 bytes.
- `tx_type` is the EIP-2718 transaction type; the active base protocol expects
  EIP-1559 type `0x02`.
- `tx_signing_hash` is the typed Ethereum signing hash for the plaintext
  transaction.
- the validator computes the slot base from:

  ```text
  admission_domain_id,
  chain_id,
  protocol_version,
  address,
  nonce
  ```

- the validator verifies the DLEQ relation:

  ```text
  public_key = sk * G
  Gamma      = sk * B_slot
  ```

- the validator computes:

  ```text
  nullifier_index =
    CommitmentSuite::nullifier_index_from_sec1_gamma(gamma_sec1)
  ```

- the DLEQ Fiat-Shamir transcript is the one implemented in
  `ghostpool-crypto`: it binds `DLEQ_DST`, H2C suite ID, admission domain, chain
  ID, protocol version, transaction type, signing hash, address, nonce, `G`,
  public key, slot base, Gamma, and prover commitments `A` and `B`.

### Privacy Note

Plaintext DLEQ compatibility causes delayed deanonymization for the same slot:
if an encrypted envelope and a later plaintext transaction share the slot, the
plaintext certificate publicly links that nullifier to visible `(address,
nonce)`. This is inherent to the shared namespace design.

## Proof Artifacts

Proof artifacts are backend-specific payloads carried by `LeafProof.data`.
They are not private witness formats.

### SP1 Proof Envelope

Serialization ID:

```text
SP1_PROOF_ENVELOPE_ID = "ghostpool/sp1-proof-envelope/v1"
```

Canonical field order:

```text
Sp1ProofEnvelope {
  serialization_id: EncodeBytes(SP1_PROOF_ENVELOPE_ID),
  proof_mode: u8,
  sp1_version: EncodeBytes,
  proof_bytes: EncodeBytes,
  public_values: EncodeBytes,
  provenance_metadata: Option<EncodeBytes>,
}
```

`provenance_metadata` is non-critical debug/provenance data. Verifiers MUST NOT
rely on it for soundness, eligibility, or manifest binding.

Supported SP1 mode tags:

```text
10 = Sp1Core
11 = Sp1Compressed
12 = Sp1Groth16
13 = Sp1Plonk
```

Only admission-eligible modes may be accepted by runtime policy.

### RISC Zero Receipt Envelope

Serialization ID:

```text
RISC0_RECEIPT_ENVELOPE_ID = "ghostpool/risc0-receipt/rmp-serde/v1"
```

Canonical field order:

```text
Risc0ReceiptEnvelope {
  serialization_id: EncodeBytes(RISC0_RECEIPT_ENVELOPE_ID),
  proof_mode: u8,
  risc0_zkvm_version: EncodeBytes,
  receipt_bytes: EncodeBytes,
  provenance_metadata: Option<EncodeBytes>,
}
```

Supported RISC Zero mode tags:

```text
20 = Risc0Composite
21 = Risc0Succinct
22 = Risc0Groth16
23 = Risc0DevFake
```

`Risc0DevFake` and non-admission modes must remain fail-closed for production
admission.

## Artifact Bundle Layout

Benchmark and paper artifacts should use this layout:

```text
artifacts/
  manifest.json
  public-inputs.bin
  leaf-proof.bin
  proof-envelope.bin
  prover-report.json
  verifier-report.json
  witness-disclosure.md
  environment.json
  workload.json
```

Required bundle fields are defined in
[`evidence-contract.md`](./evidence-contract.md).

## Native Witness Encoding

Native witness encoding is not a production artifact format in Milestone 1.

Current policy:

- native witness encoding may remain test-only while it is used only by fixture
  or native-reference tests;
- if SP1/RISC Zero guests or concrete prover hosts need a shared witness file,
  the format must be promoted to a neutral witness codec with its own domain
  identifier and vectors;
- validators must never receive native witness artifacts for encrypted
  admission.

## Vector Requirements

Every implemented artifact format must have:

- at least one non-empty golden vector;
- one round-trip test;
- one wrong-domain or wrong-serialization-ID rejection test;
- one trailing-bytes rejection test where the format is binary;
- explicit test coverage for optional fields being absent and present.

The current proof envelope golden-layout tests satisfy this requirement for the
SP1 and RISC Zero envelope layouts after the `provenance_metadata` rename.
