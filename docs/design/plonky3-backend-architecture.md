# Plonky3 Backend Architecture Design

Date: 2026-05-19

Status: architecture artifact for the Plonky3 prover backend master plan. This
document owns backend layering, manifest identity, verifier policy, proof
envelope shape, and AIR component boundaries. It does not own the mathematical
relation, primitive selection, or implementation sequencing.

Primary inputs:

- [`plonky3-prover-backend-master-plan.md`](./plonky3-prover-backend-master-plan.md)
- [`ghostpool-leaf-proof-spec.md`](./ghostpool-leaf-proof-spec.md)
- [`ghostpool-zk-privacy-requirements.md`](./ghostpool-zk-privacy-requirements.md)
- [`plonky3-suitability-research.md`](./plonky3-suitability-research.md)
- [`phase-4-proof-backends.md`](./phase-4-proof-backends.md)
- [`phase-4r-proof-verifier-prover-boundary.md`](./phase-4r-proof-verifier-prover-boundary.md)

## Architecture Goal

A Plonky3 backend should fit behind GhostPool's verifier boundary while using a
versioned STARK-friendly relation for GhostPool-owned primitives:

```text
admission -> LeafVerifier -> LeafProof + versioned public inputs + ProofBackendManifest
```

Validator and mempool code must not depend on prover-only witness code or
receive private witnesses. The manifest-derived `protocol_hash` remains the
admission anchor.

The architecture is not a v1-compatible wrapper. It preserves Ethereum semantics
where required, but it should support STARK-native GhostPool-owned commitment,
nullifier, binder, and protocol-binding suites from the first production path.

## High-Level Shape

Recommended logical split:

```text
prover-only package
  - witness encoding
  - AIR trace generation
  - Plonky3 prover configuration
  - CSPRNG and salt generation
  - optional benchmarking and research harnesses

verifier package
  - proof envelope parser
  - manifest/config allowlist
  - Plonky3 verifier call
  - panic-to-error and allocation bounds
  - ProofReport construction

shared spec package or generated artifacts
  - AIR identity
  - public input map
  - GhostPool-owned suite identity
  - constraint system hash
  - Plonky3 configuration hash
  - transcript and serialization vectors
```

This is a design boundary, not a crate creation instruction.

## Manifest Identity

Current `ProgramIdentity::Custom` contains:

```text
proof_system_id
circuit_id
constraint_system_hash
public_input_map_hash
curve_or_field_id
```

That is too coarse for inspectable Plonky3 admission policy. A future design
should either extend the manifest schema or define a canonical
`plonky3_config_hash` that is bound by `proof_binding_hash` and `protocol_hash`.

The Plonky3 identity should bind:

- Plonky3 source revision, crate versions, feature set, and lockfile;
- base field, extension field, and challenge field;
- DFT and evaluation-domain configuration;
- PCS type and `Pcs::ZK` status;
- trace MMCS and FRI MMCS identities;
- hiding salt size and digest widths;
- RNG profile and entropy assumptions;
- FRI parameters, query count, blowup, cap height, and proof-of-work settings;
- quotient decomposition method and chunking;
- lookup, permutation, memory, and table argument configuration;
- transcript/challenger hash, sponge padding, and domain separators;
- public and preprocessed column classification;
- AIR source hash and generated constraint-system hash;
- public-input map hash;
- statement limits hash;
- proof serialization ID;
- verifier binary/crate hash;
- audit references and advisory status.

Human-readable `assumptions` are not enough. Security-critical fields must be
machine-bound.

### Current Manifest Validation Caveat

The current custom backend shape is already fail-closed in an important way:
`ProofBackendKind::Custom`, `ProofMode::Custom`, and `ProgramIdentity::Custom`
are validated through `ensure_zk_backend_security`, which requires the manifest
to declare zero knowledge, hide private witnesses from validators, and disable
dev/fake modes.

That is a good admission default, but it is too coarse for Plonky3 research
spikes that intentionally evaluate non-hiding or partially specified
configurations. Those modes should either stay outside the admission manifest
path or use a future explicitly experimental identity that cannot be confused
with an admission candidate. A Plonky3 admission manifest should not be accepted
until the richer configuration identity above exists.

## Proof Envelope

The proof envelope should contain only data that is safe for validators:

```text
Plonky3LeafProofEnvelope {
  envelope_id,
  envelope_version,
  plonky3_config_hash,
  constraint_system_hash,
  public_input_map_hash,
  proof_bytes,
  optional_public_input_hash,
}
```

The verifier must treat envelope hashes as consistency checks, not as authority.
Authoritative values come from the configured manifest. The proof must not carry
untrusted FRI parameters, field choices, MMCS choices, degree bounds, or public
input layouts.

The proof envelope should identify the versioned public-input schema. It should
not assume the current Rust `LeafPublicInputs` byte encoding when the active
Plonky3 relation uses STARK-native field elements or non-v1 GhostPool-owned
commitment outputs.

## Transcript Design

The Fiat-Shamir transcript should be byte-specified before implementation. It
must domain-separate and bind at least:

- GhostPool statement ID;
- manifest hash and protocol hash;
- Plonky3 configuration hash;
- public-input encoding hash and public-input value hash;
- statement limits hash;
- all public inputs in canonical order;
- every trace, quotient, lookup, permutation, and FRI commitment;
- FRI parameters and terminal polynomial data before query derivation;
- proof serialization version.

Golden challenge vectors should be part of the design evidence. A transcript
omission is both a soundness risk and a ZK review blocker.

## Security Parameter Worksheet

A Plonky3 backend design should include a worksheet or derivation that separates
soundness and zero-knowledge budgets. At minimum it should record:

- base field and extension field sizes;
- trace domain size and blowup factor;
- quotient degree bounds and decomposition method;
- FRI query count, DEEP query count, and extension degree;
- proof-of-work or grinding bits, if any;
- random-codeword count and randomization degree;
- hiding MMCS salt elements and effective salt bits;
- hash/challenger collision and preimage assumptions;
- lookup/permutation argument privacy costs;
- final estimated soundness error;
- final estimated ZK statistical distance or hiding margin.

The worksheet should reject parameters that are chosen only from benchmarks or
examples. It should also make clear which values are proven, conjectured,
audit-reviewed, or still assumptions.

## Verifier Policy

The verifier should fail closed:

- reject if `inputs.protocol_hash != manifest.protocol_hash()`;
- reject if backend kind, proof mode, program identity, or serialization ID do
  not match the allowlisted Plonky3 configuration;
- reject non-hiding PCS/MMCS identities;
- reject unknown salt/RNG/randomization parameters;
- reject dependency or audit status not approved for the configuration;
- reject proof-carried parameters that differ from manifest values;
- reject any proof that panics, over-allocates, exceeds budget, or returns an
  inconsistent report.

Plonky3's README currently warns that verifier panic on some invalid proofs is a
known issue. Since admission validators process attacker-controlled proofs, the
future verifier design needs panic-free malformed-proof behavior as a hard gate.

## ProofReport Privacy

`ProofReport` should not mirror native `StatementReport`. The report should
avoid sender, transaction hash, signing hash, private failure position, private
trace size, table multiplicity, and raw backend warnings that depend on witness
shape.

Allowed report fields should be limited to:

- backend identity;
- public-input hash;
- verification result;
- public security profile ID;
- fixed manifest-derived limits;
- standardized public warnings.

Timing and proof-size metadata should be reported only if the privacy spec
classifies them as allowed leakage or they are coarse/fixed enough for the
claim.

## Prover Trust Model

For real encrypted admission privacy:

```text
remote prover that sees LeafWitness == witness disclosure
```

Therefore the default admission-grade prover profile should be local-only.
Remote proving can still be useful for synthetic workloads, fixtures, public
benchmarks, or future separately reviewed remote-private proving schemes, but
those artifacts should not support the sender/nonce privacy claim unless the
remote model is part of the proof.

## Encryption Binding Modes

The backend architecture should keep two modes visible during research.

**Late-opening baseline.** The admission proof excludes full encryption
correctness. It proves the hidden payload relation and public commitment
binding, while the admission path checks `ciphertext_commitment` over public
ciphertext bytes, encryption transcript, and context. The opening layer later
decrypts/authenticates and compares the opened payload commitment to the
admitted `payload_commitment`.

This mode is the recommended baseline for STARK cost analysis because it removes
the existing ECIES ECDH, HKDF-SHA256, and ChaCha20-Poly1305 relation from the
leaf proof. Its architecture must include explicit DoS controls:

- bounded encrypted pool size;
- per-origin or policy-level rate limits;
- fee/deposit or cost accounting for proof-verified but unopened entries;
- expiry for unopened entries;
- invalid-opening state and metrics;
- builder-facing APIs that only expose opened-valid payloads.

**Admission-time binding mode.** The proof additionally proves that the public
ciphertext encrypts the same hidden payload. This should remain a comparative
design because it gives stronger garbage-ciphertext rejection at admission, but
the existing ECIES/HKDF/ChaCha suite is not STARK-friendly. A future
STARK-friendly verifiable encryption suite may be possible, but it belongs to a
separate cryptographic design and review track.

## AIR Decomposition

The backend should be designed as components with explicit buses and with a hard
boundary between Ethereum compatibility and GhostPool-native cryptography:

| Component | Main job | Main risk |
| --- | --- | --- |
| Public input loader | Load versioned public inputs, manifest constants, protocol binding, and suite IDs. | Incorrect public input map or protocol hash drift. |
| EIP-1559/RLP parser | Prove canonical typed transaction decoding. | Variable shape and parser branch leakage. |
| ECDSA/sender chip | Prove signature validity and signing-scalar/address consistency. | Non-native secp256k1 cost. |
| Ethereum Keccak helper | Prove transaction hash, address derivation, trie keys, MPT node hashes, and other Ethereum-required digests. | Many variable-length sponge calls. |
| MPT/account proof | Prove account opening under public state root. | Irregular path logic and Keccak-heavy nodes. |
| Gas/fee arithmetic | Prove intrinsic gas, fee order, and solvency. | U256 exactness. |
| GhostPool-native nullifier chip | Prove the selected STARK-friendly nullifier suite and same-slot equality relation. | Security design must preserve unforgeability and privacy while avoiding v1 H2C cost. |
| GhostPool-native commitment chips | Prove payload, metadata, ciphertext, transaction, and public-input binders under the selected STARK-friendly suite. | Suite choice must be reviewed and manifest-bound. |
| Encryption binding | Baseline excludes full binding from the proof; strong mode proves ECIES/HKDF/ChaCha20-Poly1305 payload binding. | Baseline shifts DoS handling to lifecycle policy; strong mode has very high cost and witness sensitivity. |
| Ablation adapters | Measure v1 Keccak/H2C or hypothetical Ethereum-friendly replacements without changing production semantics. | Research variants must be labeled non-production unless they satisfy the production relation. |

The architecture should make the cost of Ethereum compatibility measurable
without forcing GhostPool-owned primitives to remain Keccak/H2C based.

## Review Gates

Implementation can proceed slice-by-slice under the master plan, but
`admission_eligible = true` must remain blocked until these artifacts exist:

- exact mathematical leaf relation;
- allowed/forbidden leakage table;
- Plonky3 configuration identity schema;
- transcript schedule and challenge vectors;
- proof serialization schema;
- manifest/protocol-hash binding vectors;
- AIR decomposition and public/private bus spec;
- STARK-friendly commitment and nullifier suite specifications;
- ZK simulator obligations for trace, quotient, FRI, DEEP, lookup, and
  permutation data;
- malformed-proof and panic-resistance plan;
- dependency advisory and audit-scope policy;
- comparison matrix against credible alternatives;
- clear admission status labels for every artifact.

Intermediate slices may produce research-only or fixture-only artifacts. Those
artifacts must remain fail-closed for admission until the gates above are
resolved.
