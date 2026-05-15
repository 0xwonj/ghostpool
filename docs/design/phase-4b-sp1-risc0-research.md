# Phase 4B: SP1 and RISC Zero Integration Research

Date: 2026-05-11

Status: research and implementation-design note for Phase 4B. This document
records the verifier, encoding, manifest, fixture, and crate-boundary decisions
that guided SDK wiring. The implementation status is tracked in
[`phase-4b-zkvm-verifiers.md`](./phase-4b-zkvm-verifiers.md).

Primary references:

- [`phase-4-proof-backends.md`](./phase-4-proof-backends.md)
- [`phase-4r-proof-verifier-prover-boundary.md`](./phase-4r-proof-verifier-prover-boundary.md)
- [`../implementation-master-plan.md`](../implementation-master-plan.md)
- [SP1 proof types](https://docs.succinct.xyz/docs/sp1/generating-proofs/proof-types)
- [SP1 off-chain verification](https://docs.succinct.xyz/docs/sp1/generating-proofs/off-chain-verification)
- [SP1 compiling and reproducible builds](https://docs.succinct.xyz/docs/sp1/writing-programs/compiling)
- [SP1 security model](https://docs.succinct.xyz/docs/sp1/security/security-model)
- [`sp1-verifier` API](https://docs.rs/sp1-verifier/latest/sp1_verifier/)
- [`sp1-sdk` proof type](https://docs.rs/sp1-sdk/latest/sp1_sdk/proof/struct.SP1ProofWithPublicValues.html)
- [RISC Zero receipts](https://dev.risczero.com/api/zkvm/receipts)
- [`risc0-zkvm::Receipt`](https://docs.rs/risc0-zkvm/latest/risc0_zkvm/struct.Receipt.html)
- [RISC Zero proving options](https://dev.risczero.com/api/generating-proofs/proving-options)
- [RISC Zero dev mode](https://dev.risczero.com/api/generating-proofs/dev-mode)
- [RISC Zero local proving](https://dev.risczero.com/api/generating-proofs/local-proving)
- [RISC Zero remote proving](https://dev.risczero.com/api/generating-proofs/remote-proving)
- [RISC Zero cryptographic security model](https://dev.risczero.com/api/security-model)
- [RISC Zero trusted setup](https://dev.risczero.com/api/trusted-setup-ceremony)

## Research Questions

Phase 4B must answer five implementation questions before coding:

1. Which verifier SDK crates should validator builds depend on?
2. What exact public-output bytes should zkVM guests publish and verifier
   adapters compare?
3. What proof or receipt envelope should `LeafProof.data` contain?
4. Which backend modes may ever be admission-eligible?
5. How do we generate real proof fixtures without pulling prover SDKs into
   validator or mempool builds?

## Current GhostPool Boundary

The existing Phase 4R boundary is the right baseline:

- `ghostpool-primitives` owns `LeafProof`, `LeafPublicInputs`, and
  `ProtocolHash`.
- `ghostpool-proof-types` owns `ProofBackendManifest`, backend identities,
  proof modes, security profiles, and manifest-derived protocol binding.
- `ghostpool-verifier` owns the `LeafVerifier` trait and `ProofReport`.
- `ghostpool-verifier-backends` owns concrete verifier adapters.
- `ghostpool-prover` is only a prover port; it is not a validator dependency.

The main 4B research finding was that SP1 and RISC Zero journal encoders should
not live inside verifier adapter modules. Guest code, prover fixtures, verifier
adapters, and tests must all use the same public-output encoder.

## Shared Public-Output Encoding

Phase 4B moved SP1/RISC Zero journal encoding into an SDK-free shared boundary
before wiring either verifier.

Recommended target:

```text
crates/proof-types/src/journal/mod.rs
```

If guest `no_std` constraints become awkward later, split this module into a
small `ghostpool-proof-codec` crate. Do not add that crate now unless the SDK
integration forces it; the current crate count is already high enough.

The shared module should expose:

```rust
pub const SP1_JOURNAL_DOMAIN: &[u8] = b"ghostpool/sp1-journal/v1";
pub const RISC0_JOURNAL_DOMAIN: &[u8] = b"ghostpool/risc0-journal/v1";

pub fn encode_sp1_journal(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
) -> Result<Vec<u8>, JournalError>;

pub fn encode_risc0_journal(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
) -> Result<Vec<u8>, JournalError>;
```

The byte layout should stay what the skeletons already test:

```text
domain ||
EncodeBytes(statement_id) ||
EncodeB256(public_input_encoding_hash) ||
EncodeB256(leaf_public_inputs.hash()) ||
EncodeB256(manifest.protocol_hash())
```

This is intentionally compact. The guest proves the full statement and commits
only a stable digest of public inputs plus the manifest-derived protocol hash.
The validator already reconstructs and checks the full `LeafPublicInputs`.

Required tests:

- SP1 and RISC Zero journal golden vectors.
- Journal changes when `LeafPublicInputs` changes.
- Journal changes when manifest protocol binding changes.
- `inputs.protocol_hash != manifest.protocol_hash()` rejects before encoding.
- Verifier adapters call the shared encoder, not backend-local copies.

## SP1 Integration

### Version and Crates

Target SP1 v6.1.0 unless implementation discovers a blocker. Validator-side
verification should use:

```toml
sp1-verifier = { version = "=6.1.0", default-features = false }
```

Do not add `sp1-sdk` to validator or mempool builds. `sp1-sdk` is the proving,
execution, build, and network-facing SDK; it belongs in future prover tooling or
fixture-generation code, not the verifier adapter used by admission.

### Verifier API

For production-shaped Phase 4B verifier paths, wire only Groth16 and PLONK
first:

```rust
Groth16Verifier::verify(
    proof_bytes,
    sp1_public_inputs,
    sp1_vkey_hash,
    GROTH16_VK_BYTES,
)

PlonkVerifier::verify(
    proof_bytes,
    sp1_public_inputs,
    sp1_vkey_hash,
    PLONK_VK_BYTES,
)
```

The expected `sp1_public_inputs` are the shared GhostPool journal bytes.
`sp1_vkey_hash` must come from the manifest's `program_vkey_hash`, generated by
the SP1 verifying key path (`vk.bytes32()` in SP1 SDK terminology). The manifest
must not trust proof-carried or SDK metadata for this identity.

### Proof Envelope

`LeafProof.data` should not be raw bincode or a raw SDK object. Define a
GhostPool-owned bounded envelope:

```text
ghostpool/sp1-proof-envelope/v1
mode
sp1_version
proof_bytes
public_values
optional_fixture_metadata
```

For Groth16/PLONK, `proof_bytes` are the bytes accepted by `sp1-verifier`. For
compressed mode, `proof_bytes` are the bincode-serialized `SP1Proof::Compressed`
value accepted by `SP1CompressedVerifierRaw`. In all cases, `public_values` must
equal the shared SP1 journal bytes. `sp1_version` is useful diagnostic metadata
but the manifest remains authoritative for admission policy.

Recommended Phase 4B behavior:

- `Sp1Groth16`: parse bounded envelope, check mode, check public values, call
  `Groth16Verifier::verify`, then return `ProofReport`.
- `Sp1Plonk`: parse bounded envelope, check mode, check public values, call
  `PlonkVerifier::verify`, then return `ProofReport`.
- `Sp1Compressed`: parse bounded envelope, check mode, check public values,
  call `SP1CompressedVerifierRaw::verify_with_public_values`, then return a
  warning-bearing `ProofReport` that remains non-admission and non-ZK.
- `Sp1Core`: keep fail-closed and not admission-eligible.

### Security Profile

SP1 proof modes must not all be labeled identically.

| Mode | Phase 4B policy |
| --- | --- |
| `Sp1Core` | Dev/smoke only, not admission-eligible. SP1's security model says individual STARK proofs are not currently zero-knowledge. |
| `Sp1Compressed` | Real off-chain verifier-backed integration/benchmark mode; keep non-admission-eligible and do not claim zero-knowledge for GhostPool's privacy claim. |
| `Sp1Groth16` | Admission-eligible after real verifier wiring, but record circuit-specific trusted setup assumptions. |
| `Sp1Plonk` | Admission-eligible after real verifier wiring; preferred when lower setup trust matters more than proof size/proving cost. |

The SP1 security model says Groth16/PLONK wrapping is zero-knowledge, while
individual STARK proofs are not currently zero-knowledge. GhostPool should
therefore avoid treating core or compressed proofs as privacy-preserving
admission evidence until separately justified.

### Manifest Identity

An SP1 admission-eligible manifest must pin:

- `backend_kind = Sp1`;
- exact `proof_mode`;
- SP1 version;
- deployment `admission_domain_id`;
- deployment `fork_ruleset_id`;
- `public_input_encoding_hash`;
- reproducible guest ELF hash;
- program verifying-key hash;
- Groth16 or PLONK verifier-key hash when relevant;
- trusted setup class and assumptions;
- remote prover disclosure, even if Phase 4B uses local/offline fixtures.

SP1 docs recommend reproducible Docker builds for production ELF artifacts and
checking an ELF SHA-512. GhostPool's manifest currently stores `B256`; keep that
as the protocol hash, but record SHA-512 in artifact metadata.

## RISC Zero Integration

### Version and Crates

Target `risc0-zkvm` 3.0.5 unless implementation discovers a blocker. The
validator-side dependency should be verifier-only:

```toml
risc0-zkvm = { version = "3.0.5", default-features = false, features = ["std", "disable-dev-mode"] }
```

Avoid `prove`, `client`, `cuda`, `metal`, `docker`, `risc0-build`, Bonsai, or
remote-prover features in validator builds. Those belong in prover tooling,
fixture generation, or Phase 6.

### Verifier API

RISC Zero's central verification path is:

```rust
receipt.verify(image_id)
```

`Receipt::verify(image_id)` verifies the seal, successful guest exit, expected
image ID, and journal integrity. After that succeeds, the verifier adapter must
compare:

```text
receipt.journal.bytes == encode_risc0_journal(manifest, inputs)
```

Do not use `receipt.metadata` for admission decisions. RISC Zero documents that
receipt metadata is interoperability context and is not security-bound in the
way the receipt claim and journal are.

### Receipt Envelope

Receipt bytes are attacker-controlled. Phase 4B should use a fixed, bounded
GhostPool serialization ID before parsing:

```text
ghostpool/risc0-receipt/rmp-serde/v1
```

or update the existing `ghostpool/risc0-receipt/v1` definition to name one fixed
bounded codec. RISC Zero supports serde and Borsh; its docs warn that recursive
receipt structures should be parsed with depth-limited codecs when accepting
untrusted third-party bytes. Add an outer GhostPool size cap before attempting
to deserialize.

Recommended Phase 4B behavior:

- enforce `LeafProof.size_hint` and configured max proof size before parsing;
- deserialize with the chosen bounded codec;
- reject fake/dev receipts;
- require the receipt kind to match the manifest proof mode;
- call `receipt.verify(guest_image_id)`;
- compare journal bytes to the shared GhostPool journal;
- return `ProofReport`.

### Proof-Mode Policy

| Mode | Phase 4B policy |
| --- | --- |
| `Risc0Composite` | Useful for local/off-chain experiments; larger proof. It remains non-admission-eligible unless a future phase explicitly reopens proof-size and privacy review. |
| `Risc0Succinct` | Preferred first real RISC Zero fixture: constant-size recursion-backed receipt without Groth16 setup. |
| `Risc0Groth16` | Optional production-shaped/on-chain comparison path; record Groth16 trusted setup and verifier-parameter/control-root digest. |
| `Risc0DevFake` | Always non-admission-eligible and impossible in production verifier builds. |

RISC Zero's security model says the zkVM targets zero-knowledge but also warns
that whoever generates proofs can see secret data, and that non-recursed
RISC-V prover receipts may leak execution length. GhostPool should record those
facts in manifests and benchmark reports.

### Manifest Identity

A RISC Zero admission-eligible manifest must pin:

- `backend_kind = Risc0`;
- exact `proof_mode`;
- `risc0-zkvm` version;
- deployment `admission_domain_id`;
- deployment `fork_ruleset_id`;
- `public_input_encoding_hash`;
- `guest_image_id`;
- independent guest ELF hash;
- journal schema hash;
- verifier-parameter or control-root digest for Groth16/non-default contexts;
- dev mode disabled;
- remote prover disclosure.

The image ID is the verifier-supplied program identity. The verifier must not
accept a proof merely because it carries metadata claiming a version or guest.

## Fixture Strategy

Phase 4B needs real verifier fixtures, but not full client/prover workflow.

Recommended layout:

```text
crates/verifier-backends
  depends on sp1-verifier and risc0-zkvm verifier-only features
  consumes checked-in fixture bytes with include_bytes!

tools/sp1-fixtures
  outside default workspace or behind explicit xtask command
  depends on sp1-sdk, sp1-zkvm, sp1-build/cargo prove
  emits SP1 Groth16/PLONK proof envelopes and manifest snippets

tools/risc0-fixtures
  outside default workspace or behind explicit xtask command
  depends on risc0-zkvm proving features and risc0-build
  emits RISC Zero receipt envelopes and manifest snippets
```

Fixture guests should be minimal:

- read or construct canonical GhostPool journal bytes;
- publish exactly those bytes as public output;
- halt successfully;
- avoid chain, mempool, RPC, or witness-fetching dependencies.

This verifies the SDK integration path without turning Phase 4B into Phase 6.
The full statement guest and real witness/prover workflow can land later, but
the verifier adapters will already know how to parse, verify, and journal-check
real backend artifacts.

## Recommended Phase 4B Order

1. Move SP1/RISC Zero journal encoding into `ghostpool-proof-types::journal`.
2. Add journal golden-vector tests and delete backend-local encoder copies.
3. Parameterize SP1/RISC Zero manifest constructors by admission domain and fork
   rules.
4. Define bounded SP1 proof envelope and RISC Zero receipt serialization IDs.
5. Add verifier-only dependencies:
   - `sp1-verifier` under `verifier-backends/sp1`;
   - `risc0-zkvm` verifier-only with `disable-dev-mode` under
     `verifier-backends/risc0`.
6. Wire SP1 Groth16/PLONK verification; wire compressed as a non-admission,
   non-ZK off-chain mode; keep core fail-closed.
7. Wire RISC Zero receipt verification; reject fake/dev receipts.
8. Add minimal checked-in real proof/receipt fixtures generated by explicit
   tooling outside validator builds. Phase 4B attempted this but local
   prover/tooling blockers kept the positive fixtures out of tree; Phase 6 must
   repair it before Phase 7 or paper evidence uses valid zkVM artifacts.
9. Add cheap public fee/gas/base-fee admission checks before proof verification
   where the information is already public.
10. Run Gate E and the final multi-lens Phase 4B review.

## Non-Goals For Phase 4B

Phase 4B should not implement:

- full client witness fetching;
- local versus remote prover UX;
- persistent prover services;
- txpool or payload-builder handoff;
- opening lifecycle;
- benchmark harnesses beyond verifier smoke/fixture tests;
- paper artifact automation.

Those remain Phase 5 through Phase 8.

## Open Risks

- `sp1-verifier` supports Groth16/PLONK directly; compressed verification may be
  available but needs a separate API/security review before admission use.
- RISC Zero receipt deserialization must be bounded before parsing untrusted
  bytes.
- Checked-in proof fixtures can become stale when SDK versions, guest build
  flags, manifest schema, or journal encoding changes; fixture metadata must
  record the generator command and source revision.
- Remote proving is not automatically private for GhostPool witnesses. Any
  remote proving path must disclose exactly what the prover sees.
- Real statement guests may reveal performance or dependency constraints that a
  minimal journal fixture does not exercise. Phase 6 and Phase 7 must not treat
  Phase 4B fixtures as proof-generation benchmarks.
