# Phase 4: Proof Backends and Manifest Binding

Date: 2026-05-11

Status: Phase 4 implementation note. Manifest/report binding, admission
protocol-hash replacement, runtime manifest policy, fixture gating,
`NativeReferenceVerifier`, the proof/verifier/prover crate split, and Phase 4B
SP1/RISC Zero cryptographic verifier wiring have landed. Positive checked-in
zkVM proof fixtures are still blocked by local prover/tooling availability and
must not be used as paper evidence until repaired.

Primary references:

- [`../implementation-master-plan.md`](../implementation-master-plan.md)
- [`../protocol-spec.md`](../protocol-spec.md)
- [`../rust-architecture.md`](../rust-architecture.md)
- [`phase-4b-zkvm-verifiers.md`](./phase-4b-zkvm-verifiers.md)
- [`phase-4b-sp1-risc0-research.md`](./phase-4b-sp1-risc0-research.md)
- [`phase-4r-proof-verifier-prover-boundary.md`](./phase-4r-proof-verifier-prover-boundary.md)
- [`phase-3-crypto-statement.md`](./phase-3-crypto-statement.md)
- [SP1 proof types](https://docs.succinct.xyz/docs/sp1/generating-proofs/proof-types)
- [SP1 off-chain verification](https://docs.succinct.xyz/docs/sp1/generating-proofs/off-chain-verification)
- [SP1 compiling and reproducible builds](https://docs.succinct.xyz/docs/sp1/writing-programs/compiling)
- [SP1 security model](https://docs.succinct.xyz/docs/sp1/security/security-model)
- [RISC Zero receipts](https://dev.risczero.com/api/zkvm/receipts)
- [RISC Zero proving options](https://dev.risczero.com/api/generating-proofs/proving-options)
- [RISC Zero terminology](https://dev.risczero.com/terminology)
- [Cargo features](https://doc.rust-lang.org/cargo/reference/features.html)

## Goal

Replace the current fixture proof path with a manifest-bound proof interface that
can safely host multiple proof backends:

- fixture verifiers for tests only;
- native statement checking as a reference backend;
- SP1 as the first real zkVM backend;
- RISC Zero as the required independent comparator;
- later custom circuits or other zkVMs without changing mempool admission.

The key Phase 4 invariant is:

```text
admission accepts a proof only because it verifies against public inputs under a
manifest-derived protocol_hash; admission never fetches or receives the private
account witness needed to create that proof.
```

## Non-Goals

Phase 4 does not implement:

- opening adapter lifecycle;
- client/prover witness fetching;
- local versus remote prover workflow UX;
- benchmark harnesses beyond backend smoke tests;
- paper artifact bundle generation.

Those remain Phase 5 through Phase 8 work.

Phase 4 may add prover-side helpers only when needed to create backend fixtures
or smoke tests. Those helpers must not introduce a validator dependency on
private witness providers.

## Current Code Facts

The active proof boundary is manifest-bound:

```rust
#[async_trait::async_trait]
pub trait LeafVerifier: Send + Sync {
    fn manifest(&self) -> &ProofBackendManifest;

    fn protocol_hash(&self) -> ProtocolHash {
        self.manifest().protocol_hash()
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport>;
}
```

`InsecureFixtureVerifier` is compiled only for tests or explicit fixture
features. It verifies a deterministic hash over `LeafPublicInputs` and is
useful for mempool and RPC fixtures, but it is not a proof system. Its manifest
is `admission_eligible = false`.

Production-shaped admission now uses `leaf_verifier.protocol_hash()` for:

- recomputing `tx_commit`;
- constructing `LeafPublicInputs` for proof verification.

`default_protocol_hash()` remains only for explicit fixture/test construction
and legacy vectors.

`NativeReferenceVerifier` is available behind `native-reference`. It wraps
`ghostpool-statement` and carries encoded native witness material inside
`LeafProof`, so it is marked non-ZK, private-witness-visible, and not production
admission eligible.

SP1 and RISC Zero verifier modules are available behind `sp1` and `risc0` on
`ghostpool-verifier-backends`, and `verifier-sp1`/`verifier-risc0` on the
validator. SP1 Groth16/PLONK paths call `sp1-verifier` after checking the
GhostPool proof envelope, public-values journal, SP1 version, program verifying
key hash, embedded circuit verifier-key hash, and statement-limits hash. SP1
core/compressed modes remain fail-closed and non-admission-eligible.

RISC Zero paths parse bounded MessagePack receipt envelopes, reject fake/dev
receipts and wrong receipt kinds, verify receipts with a production verifier
context against the manifest image ID, optionally check verifier-parameter
digests and statement-limits hash, and compare the receipt journal to the shared
GhostPool journal. RISC Zero composite verification is wired for non-admission
experiments but remains non-admission-eligible; succinct and Groth16 are
production-shaped modes.

The admission pipeline already has the correct high-level dependency direction:

```text
mempool admission -> Arc<dyn LeafVerifier>
mempool admission -> ChainAnchorProvider
mempool admission -> public TxEnvelope fields
```

Validator and mempool code do not depend on `LeafWitness`. Native reference
witness decoding is contained behind the optional `ghostpool-verifier-backends`
`native-reference` feature.

## Design Principles

### Manifest First

Every backend must publish a manifest before it can verify admission proofs.
Admission must use the configured verifier's manifest-derived `protocol_hash`
when recomputing `tx_commit` and `LeafPublicInputs`.

Admission must not infer backend identity from proof bytes, feature flags, or
environment variables.

### Backend Agnostic Admission

Mempool admission should not know whether a proof came from native checking,
SP1, RISC Zero, or a custom circuit. It should only know:

- the configured `ProofBackendManifest`;
- the manifest-derived `protocol_hash`;
- the `LeafVerifier` trait object;
- the returned `ProofReport` or `ProofError`.

### Additive Features, Runtime Policy

Cargo features should make backend code available, not decide which backend is
safe for production. Cargo features are additive and can be unified across the
dependency graph, so Phase 4 must also enforce runtime manifest policy.

If a manifest requests `sp1` but the binary was not built with the SP1 feature,
configuration must fail. It must never fall back to fixture or native.

### No Private Witnesses in Production Admission

SP1 and RISC Zero guests may consume private witnesses during proving. Verifiers
must only receive public inputs and serialized proofs/receipts.

Native verification may require `LeafWitness` or equivalent witness bytes. That
mode is useful as a reference checker and fixture path, but if witness material
is carried inside `LeafProof`, its manifest must mark it as:

```text
zero_knowledge = false
private_witness_to_validator = true
admission_eligible = false
```

## Target API

Recommended proof trait:

```rust
#[async_trait::async_trait]
pub trait LeafVerifier: Send + Sync {
    fn manifest(&self) -> &ProofBackendManifest;

    fn protocol_hash(&self) -> ProtocolHash {
        self.manifest().protocol_hash()
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport>;
}
```

`LeafVerifier::protocol_hash()` exists so admission can use the same configured
backend binding for both commitment recomputation and proof public inputs.

Recommended success report:

```rust
pub struct ProofReport {
    pub backend_kind: ProofBackendKind,
    pub proof_mode: ProofMode,
    pub manifest_hash: B256,
    pub protocol_hash: ProtocolHash,
    pub public_input_hash: B256,
    pub proof_size_bytes: usize,
    pub verifier_version: String,
    pub verification_time: Duration,
    pub privacy_profile: PrivacyProfile,
    pub warnings: Vec<String>,
}
```

Recommended proof errors:

```rust
pub enum ProofError {
    MalformedProof,
    UnsupportedProofFormat,
    UnsupportedBackendFeature,
    ManifestMismatch,
    ProtocolHashMismatch,
    VerifierIdentityMismatch,
    PublicInputEncodingMismatch,
    PublicInputMismatch,
    InvalidProof,
    GuestRejectedStatement,
    Timeout,
    BackendUnavailable,
    InternalVerifierError,
}
```

Admission policy errors should remain separate and wrap proof errors only at the
boundary:

```rust
AdmissionError::ProofVerification(ProofError)
```

## Manifest Schema

`ProofBackendManifest` should be a versioned object with two representations:

- canonical binary encoding for protocol hashing;
- human-readable JSON/TOML artifact output for debugging and evaluation.

Do not derive `protocol_hash` from arbitrary Serde JSON. Protocol hashing must
use GhostPool canonical encoding.

Recommended common fields:

```rust
pub struct ProofBackendManifest {
    pub schema_version: u16,
    pub backend_kind: ProofBackendKind,
    pub proof_mode: ProofMode,
    pub statement_id: Bytes,
    pub protocol_version: u8,
    pub public_input_encoding_id: Bytes,
    pub public_input_encoding_hash: B256,
    pub commitment_suite_id: CommitmentSuiteId,
    pub nullifier_h2c_suite_id: NullifierH2cSuiteId,
    pub fork_ruleset_id: Bytes,
    pub admission_domain_id: AdmissionDomainId,
    pub program_identity: ProgramIdentity,
    pub verifier_identity: VerifierIdentity,
    pub proof_serialization_id: Bytes,
    pub statement_limits_hash: B256,
    pub security: SecurityProfile,
}
```

Recommended supporting enums:

```rust
pub enum ProofBackendKind {
    Fixture,
    Native,
    Sp1,
    Risc0,
    Custom(Bytes),
}

pub enum ProofMode {
    Fixture,
    NativeReference,
    Sp1Core,
    Sp1Compressed,
    Sp1Groth16,
    Sp1Plonk,
    Risc0Composite,
    Risc0Succinct,
    Risc0Groth16,
    Risc0DevFake,
    Custom(Bytes),
}

pub struct SecurityProfile {
    pub admission_eligible: bool,
    pub zero_knowledge: bool,
    pub private_witness_to_validator: bool,
    pub trusted_setup: TrustedSetupKind,
    pub remote_prover: RemoteProverProfile,
    pub dev_or_fake_modes_disabled: bool,
    pub assumptions: String,
}
```

Backend-specific identities should be explicit:

```rust
pub enum ProgramIdentity {
    Fixture { fixed_insecure_id: B256 },
    Native {
        statement_checker_crate: String,
        statement_checker_version: String,
        statement_config_hash: B256,
        witness_encoding_id: Bytes,
    },
    Sp1 {
        sp1_version: String,
        guest_elf_hash: B256,
        program_vkey_hash: B256,
        circuit_vk_hash: Option<B256>,
    },
    Risc0 {
        risc0_zkvm_version: String,
        guest_image_id: B256,
        guest_elf_hash: B256,
        journal_schema_hash: B256,
        verifier_parameters_digest: Option<B256>,
    },
    Custom {
        proof_system_id: Bytes,
        circuit_id: Bytes,
        constraint_system_hash: B256,
        public_input_map_hash: B256,
        curve_or_field_id: Bytes,
    },
}
```

## Protocol Hash Derivation

The Phase 4A implementation still stores the backend protocol-manifest hash in
`ProtocolBinding.proof_binding_hash`. Phase 4R renames that field to a
proof/backend binding name without changing the byte order used by
`protocol_hash`. The full `manifest_hash()` remains audit/report metadata and
includes verifier implementation identity plus declared trust profile.
`protocol_hash()` uses `protocol_manifest_hash()`, which excludes mutable
verifier implementation metadata and human-readable trust-assumption wording.

Preferred derivation:

```text
backend_protocol_manifest_hash =
  H_wire(
    "ghostpool/proof-backend-manifest/v1" ||
    CanonicalEncode(protocol_manifest_fields)
  )

protocol_hash =
  H_wire(
    "ghostpool/protocol-hash/v1" ||
    EncodeBytes(statement_id) ||
    EncodeBytes(public_input_encoding_id) ||
    EncodeBytes(commitment_suite_id) ||
    EncodeBytes(nullifier_h2c_suite_id) ||
    backend_protocol_manifest_hash ||
    EncodeBytes(fork_ruleset_id) ||
    admission_domain_id
  )
```

Changing any of these must change `protocol_hash`:

- backend kind;
- proof mode;
- verifier key, program vkey, image ID, circuit ID, or equivalent;
- public-input encoding;
- statement ID;
- fork ruleset;
- admission domain.

Verifier crate version, verifier binary hash, security wording, benchmark
metadata, hardware metadata, timestamps, and free-form notes must not affect
`protocol_hash`.

## Backend Plans

### Fixture

`InsecureFixtureVerifier` remains useful for fixture construction and
RPC/mempool tests.
Phase 4 should:

- compile it only behind `test-utils` or test builds;
- keep fixture proof generation in `ghostpool_verifier_backends::fixtures`, not
  as verifier methods;
- mark all fixture manifests as `admission_eligible = false`;
- reject fixture manifests in production validator configuration unless an
  explicit insecure override exists for local development;
- add a production/default feature test proving fixture verification is
  unavailable or rejected.

### Native Reference

`NativeReferenceVerifier` wraps `ghostpool-statement` and checks the Phase 3
relation directly.

Phase 4 must decide the native proof format. Two acceptable approaches:

1. `LeafProof` carries encoded `LeafWitness` for reference verification.
2. Test-only helpers call `NativeStatementChecker` directly and
   `NativeReferenceVerifier` is not production-admissible.

If `LeafProof` carries witness material, `NativeReferenceVerifier` must be
opt-in and must not be described as privacy-preserving encrypted admission. It
is a reference backend for relation conformance, not a ZK proof system.

### SP1

Research baseline: SP1 v6 docs describe multiple proof types with different
proof size, verification cost, and setup assumptions. Phase 4 should model SP1
as one backend kind with several proof modes:

| Mode | Use |
| --- | --- |
| `Sp1Core` | Development or local correctness only; large proof. |
| `Sp1Compressed` | Real off-chain zkVM integration artifact for Milestone 4; non-admission-eligible and not claimed zero-knowledge. |
| `Sp1Groth16` | Optional admission-grade experiment if later valid artifacts are generated; setup assumptions must be disclosed. |
| `Sp1Plonk` | Optional admission-grade experiment if wrapping later succeeds; not a Milestone 4 blocker. |

SP1 public values must commit to a deterministic GhostPool journal:

```text
domain = "ghostpool/sp1-journal/v1"
statement_id
public_input_encoding_hash
public_input_hash
protocol_hash
```

Verifier logic must reject if public values differ from the admission-side
expected journal.

SP1 manifest fields must include:

- SP1 version;
- proof mode;
- guest ELF hash;
- program verifying key or vkey hash;
- circuit verifier-key hash for Groth16/PLONK where applicable;
- verifier API path: SDK, Rust verifier, or EVM gateway;
- setup assumptions;
- zero-knowledge status;
- remote prover assumptions;
- whether mock/dev proof modes were disabled.

SP1 reported measurements must not use execute-only runs, mock proofs, fixture
proofs, or native reference results as proof-system evidence.

### RISC Zero

RISC Zero receipts bind a seal and journal to a guest program image ID. The
normal verifier path should be:

```text
deserialize receipt
receipt.verify(manifest.guest_image_id)
decode journal
compare journal to expected GhostPool public-input hash
reject fake/dev receipts for production and reported measurements
```

The RISC Zero guest journal should commit:

```text
domain = "ghostpool/risc0-journal/v1"
statement_id
public_input_encoding_hash
public_input_hash
protocol_hash
```

RISC Zero manifest fields must include:

- `risc0-zkvm` version;
- receipt kind: composite, succinct, Groth16, or dev/fake;
- guest image ID used for `receipt.verify`;
- guest ELF hash for reproducibility;
- journal schema hash;
- verifier parameter digest or control root if customized;
- dev mode disabled status;
- fake receipt rejection policy;
- remote prover provider and assumptions.

Remote proving must not be treated as private. For privacy-sensitive GhostPool
witnesses, local proving is the default safe assumption. Remote proving is
acceptable only for synthetic/public witnesses or when the manifest states that
the remote prover sees witness material.

### Custom Circuits and Later Backends

Custom backends must implement the same `LeafVerifier` contract and manifest
schema. A custom backend must pin:

- proof system ID;
- circuit ID;
- constraint-system hash;
- verifier key hash;
- proving-parameter or setup ID;
- public-input map hash;
- curve or field ID;
- security assumptions and audit references.

No custom backend should require admission changes if it implements the manifest
and journal/public-input binding rules.

## Feature Layout

This section records the post-4B feature layout.

`ghostpool-verifier-backends`:

```toml
[features]
default = []
test-utils = []
native-reference = ["dep:ghostpool-crypto", "dep:ghostpool-statement"]
sp1 = ["dep:sp1-verifier"]
risc0 = ["dep:risc0-zkvm", "dep:rmp-serde"]
```

SP1 SDK/prover dependencies and RISC Zero prover/remote dependencies should be
kept out of validator verification builds where possible. If prover helpers are
needed, use `ghostpool-prover` or later prover-backend crates instead of adding
them to validator or verifier builds.

Runtime selection:

```text
validator config
  -> manifest path or manifest ID
  -> ProofBackendKind
  -> feature-available backend factory
  -> Arc<dyn LeafVerifier>
  -> admission
```

If the selected backend is not compiled in, startup fails.

Validator-facing features:

```toml
# ghostpool-validator
mock = ["ghostpool-chain/test-utils", "dep:ghostpool-verifier-backends", "ghostpool-verifier-backends/test-utils"]
verifier-sp1 = ["dep:ghostpool-verifier-backends", "ghostpool-verifier-backends/sp1"]
verifier-risc0 = ["dep:ghostpool-verifier-backends", "ghostpool-verifier-backends/risc0"]
reth = ["ghostpool-chain/reth"]
```

SP1/RISC Zero verifier features include verifier-side SDK dependencies only.
Prover SDK crates, guest build tooling, remote proving dependencies, and witness
fetching do not belong in validator or mempool builds.

## Admission Changes

Admission construction remains:

```text
AdmissionPipeline(domain, config, chain, leaf_verifier)
```

with manifest-derived binding enforced by the verifier:

```text
AdmissionPipeline(domain, config, chain, leaf_verifier)
  where leaf_verifier.protocol_hash() is the only protocol hash used by admission
```

Current behavior:

- `check_tx_commitment` recomputes `tx_commit` with
  `leaf_verifier.protocol_hash()`;
- `verify_leaf` builds `LeafPublicInputs` with the same protocol hash;
- the verifier checks that `inputs.protocol_hash == manifest.protocol_hash()`;
- production admission no longer imports or calls `default_protocol_hash()`.

Fixture builders may still call `default_protocol_hash()` explicitly.

## Implementation Order

Phase 4 was implemented in this order:

1. Write canonical manifest types, enums, hashing, and serialization tests.
2. Extend `LeafVerifier` to expose `manifest`, `protocol_hash`, and
   `ProofReport`.
3. Update admission to use `leaf_verifier.protocol_hash()`.
4. Add runtime manifest policy checks and gate `InsecureFixtureVerifier` behind
   `test-utils`; update tests and helpers.
5. Add `NativeReferenceVerifier` as opt-in reference backend.
6. Run the mandatory mid-Phase 4 deep review before SP1 or RISC Zero work.
7. Add initial fail-closed SP1 adapter and journal/public-value binding tests.
8. Add initial fail-closed RISC Zero adapter and journal binding tests.
9. Add feature matrix checks:
   - default build rejects or cannot instantiate fixture verifiers;
   - native build reports non-ZK reference status;
   - SP1 and RISC Zero builds expose manifests;
   - unsupported manifest/backend combinations fail startup.
10. Run the final multi-lens Phase 4A/4R review.
11. Complete Phase 4B real verifier wiring before Phase 5:
    - keep SP1/RISC Zero journal/public-output encoding in a neutral shared
      boundary used by verifier adapters, guest programs, and future prover
      adapters;
    - connect SP1 SDK verifier to proof bytes and expected journal;
    - connect RISC Zero `Receipt::verify(image_id)` to proof bytes and expected
      journal;
    - make admission-eligible manifests possible only through real verifier
      paths, never through fail-closed initial adapters;
    - attempt guest/program artifact generation and reproducibility notes; if
      local prover tooling blocks checked-in fixtures, record the exact blocker
      and keep the gap out of paper evidence.

Future SP1/RISC Zero prover or fixture work must preserve the manifest hashing,
admission binding, fixture gating, `NativeReferenceVerifier` labeling, and
mid-review corrections recorded here.

## Mid-Phase 4 Deep Review

This checkpoint happened immediately after `NativeReferenceVerifier` landed and
before SP1 or RISC Zero skeleton work continued. It remains the required pattern
for future cryptographic verifier wiring.

The review must cover:

- code quality: trait shape, error taxonomy, report fields, test helpers,
  feature-gated modules, and fixture ergonomics;
- architecture: crate dependency direction, object-safety, validator/mempool
  privacy boundaries, and whether backend code can remain pluggable;
- admission safety: manifest-derived protocol hash use, production fixture
  rejection, native non-ZK labeling, and runtime policy behavior;
- plan direction: whether the SP1/RISC Zero order, custom backend extension
  point, and Phase 5-8 sequencing still match the paper goals;
- document drift: this design note, the master plan, protocol spec, and Rust
  architecture must match the implemented boundary.

Any issue found at this checkpoint must be fixed before SP1/RISC Zero work or
explicitly assigned to Phase 5, Phase 6, Phase 7, or Phase 8.

Review outcome on 2026-05-11:

- fixed canonical anchor defense by requiring hash lookups to resolve to the
  same canonical block hash in admission and Reth-backed chain lookup;
- fixed native proof decoding so attacker-controlled proof-node counts and byte
  lengths are checked against `StatementLimits` before allocation;
- added validator proof-backend configuration and a feature-gated backend
  factory that fails closed for unavailable backends;
- added node-level manifest checks for protocol version, admission-domain ID,
  and fork ruleset;
- replaced the placeholder public-input encoding hash with a frozen
  field-schema hash;
- assigned address-dependent `StateProvider` surface cleanup to client/prover
  boundary work and kept active validator/mempool admission on
  `ChainAnchorProvider`;
- kept RPC connection-limit enforcement as a general validator hardening item,
  not a proof-backend blocker.

## Final Multi-Lens Review

Final review on 2026-05-11 used four lenses: proof-admission security, Rust
architecture/API quality, feature matrix/build behavior, and documentation
drift/roadmap correctness.

Required corrections applied after that review:

- split `protocol_manifest_hash()` from full `manifest_hash()` so transaction
  commitments are not tied to verifier crate versions or trust-assumption
  wording;
- added common manifest invariant validation for schema version, statement ID,
  public-input encoding ID/hash, hash suite, backend/proof-mode/program identity
  coherence, proof serialization ID, and hard security facts for built-in
  fixture/reference/dev modes;
- marked SP1/RISC Zero/custom skeleton manifests as not admission-eligible until
  real cryptographic verifier wiring exists;
- made mempool admission validate `PoolConfig`, manifest protocol version,
  admission-domain ID, and fork ruleset directly, so direct mempool users cannot
  bypass validator-level manifest checks;
- scoped insecure test backends to local `chain_id = 31337`;
- made admission reject inconsistent `ProofReport` metadata from future/custom
  verifiers;
- removed the old validator native-verifier feature because the validator factory
  intentionally does not expose witness-visible native verification;
- made the validator binary compile without `mock`, with production-shaped
  `reth,verifier-sp1` builds no longer requiring fixture features;
- split the Phase 4A proof crate into `ghostpool-proof-types`,
  `ghostpool-verifier`, `ghostpool-verifier-backends`, and `ghostpool-prover`;
- deleted the old proof facade and moved deterministic fixture proof
  construction under explicit fixture utilities;
- added mode-specific manifest validation for SP1 SNARK verifier-key hashes and
  RISC Zero Groth16 verifier-parameter digests;
- made SP1/RISC Zero skeleton constructors reject manifests whose verifier
  identity does not match the compiled adapter;
- made the prover port generic over witness input so the port itself does not
  depend on native statement witness types;
- removed implementation/evaluation roadmap material from the protocol spec and
  updated architecture feature names.

Final review also identified one remaining Phase 4B item: real SP1 and RISC Zero
cryptographic verifier wiring still had to be completed before Phase 5. Phase
4B has now wired those verifier paths; positive checked-in proof fixtures remain
a documented evidence gap until the local prover/tooling blockers are removed.

## Test Plan

### Manifest

- canonical manifest encoding vector;
- manifest hash changes when backend kind, proof mode, verifier key/image ID,
  public-input encoding, fork ruleset, or admission domain changes;
- manifest hash ignores non-critical benchmark metadata;
- JSON/TOML artifact round trip does not define protocol hashing.

### Admission

- production admission recomputes `tx_commit` with manifest-derived
  `protocol_hash`;
- production admission no longer calls `default_protocol_hash()`;
- wrong manifest/protocol hash rejects before or during proof verification;
- manifest admission-domain and fork mismatches reject at mempool construction;
- inconsistent verifier `ProofReport` metadata rejects after verification;
- unsupported backend feature fails startup;
- insecure fixture/native witness-carrying manifests are rejected unless an
  explicit local override is enabled.

### Fixture

- fixture proof round trip still works under `test-utils`;
- default feature set cannot instantiate `InsecureFixtureVerifier`;
- fixture manifest is never reportable as paper evidence.

### Native

- valid Phase 3 native statement accepts;
- invalid statement classes reject;
- manifest marks native as reference/non-ZK;
- native witness-carrying proof format is never privacy-preserving production
  admission.

### SP1

- manifest pins SP1 version, proof mode, ELF hash, and vkey hash;
- public values/journal match expected GhostPool public-input hash;
- mismatched public values reject;
- core/compressed modes are not admission-eligible and fail closed;
- Groth16/PLONK proofs call `sp1-verifier` after envelope and journal checks;
- mock/dev/execute-only proofs are rejected or non-reportable;
- Groth16/PLONK setup assumptions are recorded distinctly.

### RISC Zero

- manifest pins image ID and journal schema hash;
- receipt envelopes are bounded before MessagePack parsing;
- receipts call `verify_with_context(image_id)` under a production verifier
  context;
- receipt kind must match the manifest proof mode;
- composite mode is wired but not admission-eligible;
- journal mismatch rejects;
- fake/dev receipts are rejected or non-reportable;
- remote prover assumptions are recorded.

## Resolved Architecture Follow-Up

The final Phase 4A review chose the separate-boundary direction before real SDK
integration. Phase 4R split the former proof-crate responsibilities into proof
metadata, verifier port, verifier backend, and prover port crates, with
validator builds depending on verifier backends only.

SP1 compressed verification is the Milestone 4 real-artifact path. SP1 Groth16
and PLONK verifier wiring remains available, but wrapped artifacts are optional
experiments and are not blockers for Milestone 4. Admission-grade ZK claims move
to the later custom-circuit/Plonky3-style backend unless a wrapped SP1 artifact
is generated and documented separately.

## Implementation Evidence

Recorded on 2026-05-11:

| Command | Result | Notes |
| --- | --- | --- |
| `cargo fmt --check` | Pass | Formatting clean after Phase 4B closure edits. |
| `cargo metadata --no-deps --format-version 1` | Pass | Workspace contains the 4R proof-types/verifier/verifier-backends/prover split and no old proof facade member. |
| `cargo check --workspace --all-targets` | Pass | Default feature workspace check passed. |
| `cargo clippy --workspace --all-targets --all-features -- -D warnings` | Pass | Cargo all-features union lint passed. |
| `cargo check -p ghostpool-validator --no-default-features --bin ghostpool` | Pass | Validator binary compiles without fixture features and fails at runtime if no chain provider feature is configured. |
| `cargo check -p ghostpool-validator --no-default-features --features reth --bin ghostpool` | Pass | Reth production-shaped validator binary compiles. |
| `cargo check -p ghostpool-validator --no-default-features --features reth,verifier-sp1 --bin ghostpool` | Pass | SP1 production-shaped validator binary no longer requires `mock`. |
| `cargo check -p ghostpool-validator --no-default-features --features reth,verifier-risc0 --bin ghostpool` | Pass | RISC Zero production-shaped validator binary no longer requires `mock`. |
| `cargo check -p ghostpool-validator --no-default-features --features mock --bin ghostpool` | Pass | Local fixture binary remains explicit. |
| `cargo check -p ghostpool-verifier-backends --features native-reference,sp1,risc0 --all-targets` | Pass | Verifier backend feature union compiles. |
| `cargo test -p ghostpool-proof-types --lib` | Pass | Manifest invariant tests passed, including SP1/RISC Zero mode-specific parameter validation and rejection of admission-eligible zero statement-limits hashes. |
| `cargo test -p ghostpool-verifier-backends --features native-reference,sp1,risc0 --lib` | Pass | Manifest invariant, protocol-hash stability, native reference, nonzero statement-limits binding, SP1 SDK invalid-proof path, RISC Zero bounded parsing, fake/dev rejection, and journal tests passed. |
| `cargo test -p ghostpool-validator --no-default-features --features verifier-sp1 --lib` | Pass | SP1 backend factory rejects wrong manifest kind. |
| `cargo test -p ghostpool-chain --features reth --all-targets` | Pass | Reth feature build/tests passed after canonical-hash fix. |
| `cargo test --workspace --all-targets` | Environment-blocked full run | All non-RPC tests passed; `e2e_rpc` could not bind localhost sockets inside the sandbox. |
| `cargo test -p ghostpool-validator --test e2e_rpc` | Pass with socket permission | Validator RPC e2e passed when localhost sockets were allowed. |
| `cargo test --workspace --all-features --all-targets` | Environment-blocked full run | All non-RPC all-feature tests passed; `e2e_rpc` hit the same sandbox socket denial. |
| `cargo test -p ghostpool-validator --all-features --test e2e_rpc` | Pass with socket permission | All-feature RPC e2e passed when localhost sockets were allowed. |
| Static drift checks from Phase 4R | Pass with expected migration-record matches | No active old proof facade, old feature names, old backend names, or verifier proof-generation helpers remain in crates/Cargo/README. |
