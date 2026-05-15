# Phase 4B: Real zkVM Verifiers

Date: 2026-05-11

Status: implementation closure note after Gate E and final multi-lens review.
Phase 4A and Phase 4R are complete. Phase 4B has replaced the fail-closed
SP1/RISC Zero skeleton behavior with real cryptographic verifier adapters while
keeping validator builds free of prover SDKs and private witness code.

Primary references:

- [`../implementation-master-plan.md`](../implementation-master-plan.md)
- [`phase-4-proof-backends.md`](./phase-4-proof-backends.md)
- [`phase-4r-proof-verifier-prover-boundary.md`](./phase-4r-proof-verifier-prover-boundary.md)
- [`phase-4b-sp1-risc0-research.md`](./phase-4b-sp1-risc0-research.md)
- [`../protocol-spec.md`](../protocol-spec.md)
- [`../rust-architecture.md`](../rust-architecture.md)

## Goal

Make SP1 and RISC Zero real verifier backends for GhostPool admission.

Phase 4B leaves the repository with:

- shared SDK-free journal/public-output encoding used by both backends;
- real SP1 Groth16/PLONK verifier wiring;
- real RISC Zero receipt verifier wiring;
- admission-eligible manifests only for real verifier paths;
- fail-closed behavior for unsupported/dev paths;
- cheap public admission checks that can reject obvious invalid envelopes before
  proof verification.

The phase does not produce a full client/prover workflow. The verifier adapters
now parse backend-specific envelopes, bind them to shared GhostPool journals,
and call the real verifier SDKs. Positive checked-in SP1/RISC Zero proof
fixtures remain an evidence gap because local prover tooling was unavailable or
version-mismatched during closure; that gap is recorded below and must be closed
before paper/evaluation claims use those fixtures as evidence.

## Non-Goals

Phase 4B does not implement:

- client-side witness fetching;
- local or remote prover UX;
- persistent prover services;
- full SP1/RISC Zero prover backend crates;
- opening lifecycle;
- txpool or payload-builder handoff;
- benchmark harnesses beyond verifier smoke and fixture tests;
- custom Plonky3/STARK circuits.

Those belong to Phase 5, Phase 6, Phase 7, or later custom-circuit work.

## Closure Status

Implemented:

- `ghostpool-proof-types::journal` owns the shared SDK-free SP1/RISC Zero
  journal encoder and checker.
- `ghostpool-proof-types::proof_data` owns bounded SP1 proof and RISC Zero
  receipt envelopes for `LeafProof.data`.
- SP1 manifests pin backend kind, proof mode, SP1 version, guest ELF hash,
  program verifying-key hash, circuit verifier-key hash for SNARK modes,
  proof serialization ID, statement-limits hash, statement/public-input
  encoding, fork rules, and admission domain.
- RISC Zero manifests pin backend kind, proof mode, compiled `risc0-zkvm`
  version, guest image ID, guest ELF hash, journal schema hash, verifier
  parameter digest where required, proof serialization ID, statement-limits hash,
  statement/public-input encoding, fork rules, and admission domain.
- `ghostpool-verifier-backends/sp1` calls `sp1-verifier` for Groth16, PLONK,
  and compressed proofs after checking envelope mode, SP1 version,
  public-values journal, and manifest-pinned verifier-key data. SP1 compressed
  remains non-admission-eligible and non-ZK; SP1 core remains fail-closed.
- `ghostpool-verifier-backends/risc0` parses bounded MessagePack receipts,
  rejects fake/dev and wrong receipt kinds, verifies with a production
  `VerifierContext`, checks optional verifier-parameter digests, and compares
  the receipt journal to the shared GhostPool journal. RISC Zero composite is
  wired but non-admission-eligible; succinct and Groth16 are the production
  shaped modes.
- Admission now rejects public gas/fee/base-fee failures and public max-cost
  overflow before proof verification.

Open evidence gap:

- Positive checked-in SP1 and RISC Zero proof/receipt fixtures were attempted
  but not landed. The installed SP1 prover/template path was not aligned with
  the pinned `sp1-verifier = 6.1.0` verifier dependency. The RISC Zero probe
  progressed after pinning the generated guest's `ruint` dependency but then
  required either Docker, the macOS Metal toolchain, or locally built CPU
  kernels for native proving. Do not treat the current invalid-proof SDK smoke
  tests as positive proof fixtures.

## Target Crate Shape

No new crate is required for Phase 4B unless SDK constraints force it.

Target changes:

```text
ghostpool-proof-types
  -> add journal/public-output encoding module
  -> add bounded backend proof-envelope codecs if they remain SDK-free

ghostpool-verifier-backends
  -> feature sp1 uses verifier-only SP1 dependency
  -> feature risc0 uses verifier-only RISC Zero dependency
  -> no prover SDK, guest build, remote prover, or witness-fetching dependency

tools or fixture generators
  -> may depend on SP1/RISC Zero prover/build SDKs
  -> must stay outside validator and mempool builds
```

If guest `no_std` constraints later make `ghostpool-proof-types` too heavy, the
journal module may be split into a small `ghostpool-proof-codec` crate. Do not
split it preemptively in Phase 4B.

Forbidden dependencies remain:

- `mempool -> verifier-backends`;
- `validator -> prover`;
- `validator -> prover-backends`;
- `proof-types -> verifier`, `verifier-backends`, `prover`, `statement`,
  `crypto`, or backend SDKs;
- prover SDK types in `LeafVerifier`, `ProofBackendManifest`, `LeafProof`, or
  `LeafPublicInputs`.

## Target API

### Shared Journal Encoding

Add an SDK-free module:

```rust
pub mod journal {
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
}
```

The canonical journal payload is:

```text
domain ||
EncodeBytes(statement_id) ||
EncodeB256(public_input_encoding_hash) ||
EncodeB256(leaf_public_inputs.hash()) ||
EncodeB256(manifest.protocol_hash())
```

Verifier adapters must call this shared module. Backend-local journal encoders
should be removed or reduced to re-exports.

### SP1 Proof Envelope

Define a GhostPool-owned envelope for `LeafProof.data`:

```text
proof_serialization_id = "ghostpool/sp1-proof-envelope/v1"
mode
sp1_version
proof_bytes
public_values
optional_fixture_metadata
```

The manifest remains authoritative. The envelope's mode/version are checked for
consistency but must not override manifest policy.

Phase 4B supports:

- `Sp1Groth16`: real verification;
- `Sp1Plonk`: real verification;
- `Sp1Compressed`: real off-chain verification, non-admission-eligible, and
  not a zero-knowledge privacy claim.

Phase 4B keeps these fail-closed:

- `Sp1Core`.

### RISC Zero Receipt Envelope

Define one bounded serialization ID before admission use:

```text
proof_serialization_id = "ghostpool/risc0-receipt/rmp-serde/v1"
```

or update `ghostpool/risc0-receipt/v1` to explicitly mean one bounded codec.
Receipt bytes are attacker-controlled, so the verifier must size-check before
deserializing.

Phase 4B production-shaped support:

- `Risc0Succinct` as the preferred first real fixture;
- optionally `Risc0Groth16` if trusted setup and verifier-parameter digests are
  recorded.

`Risc0Composite` verification may exist for non-admission experiments, but it
remains non-admission-eligible unless a future phase explicitly reopens the
proof-size and privacy review.

Phase 4B always rejects:

- `Risc0DevFake`;
- fake receipts;
- receipt kinds that do not match the manifest.

### Manifest Construction

SP1/RISC Zero manifest constructors must accept deployment-specific:

- admission-domain ID;
- fork ruleset ID;
- statement ID and public-input encoding if non-defaults are ever needed.

Default-domain convenience constructors may remain only in tests or fixtures.

Admission-eligible manifests must pin:

- backend kind and proof mode;
- SDK/backend version;
- program or image identity;
- public-input encoding hash;
- manifest-derived protocol hash;
- proof serialization ID;
- trusted setup class;
- zero-knowledge status;
- dev/fake disabled status;
- remote prover witness-disclosure profile.

## Data Flow

### SP1

```text
TxEnvelope
  -> LeafPublicInputs
  -> expected_journal = encode_sp1_journal(manifest, inputs)
  -> parse GhostPool SP1 proof envelope from LeafProof.data
  -> check envelope mode/version/public_values against manifest and journal
  -> sp1-verifier Groth16/PLONK verification
  -> ProofReport
```

### RISC Zero

```text
TxEnvelope
  -> LeafPublicInputs
  -> expected_journal = encode_risc0_journal(manifest, inputs)
  -> size-check and parse GhostPool RISC Zero receipt envelope
  -> reject fake/dev or wrong receipt kind
  -> receipt.verify(manifest guest_image_id)
  -> check receipt.journal.bytes == expected_journal
  -> ProofReport
```

### Admission

Admission remains:

```text
cheap envelope checks
  -> public commitment checks
  -> pending/confirmed nullifier precheck
  -> public anchor checks
  -> cheap public fee/gas/base-fee checks
  -> LeafVerifier::verify
  -> ProofReport consistency checks
  -> pool insert or replacement
```

Phase 5 will add atomic final insertion and current-head/base-fee revalidation
before opened payload release. Phase 4B should only move checks that are already
public and cheap into the pre-proof path.

## Error Model

Keep verifier errors distinct from admission policy errors:

- malformed proof envelope;
- unsupported proof mode;
- backend feature unavailable;
- manifest mismatch;
- protocol hash mismatch;
- public journal mismatch;
- cryptographic verification failure;
- backend SDK error;
- dev/fake proof rejected;
- proof size or deserialization limit exceeded.

Admission policy errors should continue to cover:

- invalid chain ID or protocol version;
- invalid commitments;
- stale or non-canonical anchor;
- confirmed nullifier;
- insufficient replacement bump;
- public fee/gas/base-fee policy failure.

## Migration Steps

1. Move SP1/RISC Zero journal encoding into `ghostpool-proof-types::journal`.
2. Add golden-vector tests for both journal encodings.
3. Update verifier adapters to use the shared journal module.
4. Parameterize SP1/RISC Zero manifest constructors by admission domain and fork
   rules.
5. Define bounded SP1 proof envelope parsing and tests.
6. Define bounded RISC Zero receipt parsing and tests.
7. Add verifier-only SP1 dependency behind the `sp1` feature.
8. Wire SP1 Groth16 and PLONK verification.
9. Wire SP1 compressed as a non-admission, non-ZK off-chain verification mode;
   keep SP1 core fail-closed.
10. Add verifier-only RISC Zero dependency behind the `risc0` feature.
11. Wire RISC Zero receipt verification and journal comparison.
12. Reject RISC Zero fake/dev receipts and wrong receipt kinds.
13. Add minimal real proof/receipt fixtures generated outside validator builds.
    This was not satisfied in Phase 4B because local prover/tooling was blocked;
    it is carried to Phase 6 and must be complete before Phase 7 or paper
    evidence uses valid zkVM artifacts.
14. Add cheap public fee/gas/base-fee pre-proof checks where possible.
15. Run the Phase 4B test matrix and Gate E review.

## Execution Workflow

Phase 4B should run as repeated plan, implementation, and review cycles. Do not
batch the whole phase into one large patch.

Default cycle:

```text
plan slice
  -> implement slice
  -> run focused tests
  -> agent-assisted review
  -> fix or explicitly assign findings
  -> continue to next slice
```

Use GPT-5.5 high for normal slice reviews. Use GPT-5.5 xhigh for cryptographic
verifier wiring, proof/receipt parsing, manifest security policy, and the final
multi-lens review.

Recommended slices:

1. **Shared Journal Plan**
   - Plan the `ghostpool-proof-types::journal` API and golden-vector tests.
   - Implement the shared encoder and migrate SP1/RISC Zero adapters.
   - Review for encoding drift, dependency direction, and guest/prover reuse.

2. **Manifest and Envelope Plan**
   - Plan manifest parameterization and bounded proof/receipt envelope codecs.
   - Implement domain/fork-parameterized constructors and envelope parsers.
   - Review for admission-domain binding, proof-size limits, and SDK-free
     `proof-types`.

3. **SP1 Verifier Plan**
   - Plan SP1 dependency, supported modes, fixture format, and failure modes.
   - Implement Groth16/PLONK verifier wiring, compressed off-chain verifier
     wiring, and keep core fail-closed.
   - Review with a focused SP1/manifest/security agent before proceeding.

4. **RISC Zero Verifier Plan**
   - Plan RISC Zero dependency, receipt codec, supported modes, and fake/dev
     rejection.
   - Implement receipt verification, image ID binding, receipt-kind checks, and
     journal comparison.
   - Review with a focused RISC Zero/parsing/security agent before proceeding.

5. **Admission Hardening Plan**
   - Plan cheap public fee/gas/base-fee checks that can run before proof
     verification.
   - Implement the checks and prove with tests that proof verification is not
     called for those failures.
   - Review for DoS-ordering correctness and error taxonomy.

6. **Fixture and Final Review Plan**
   - Attempt minimal real proof/receipt fixtures generated outside validator
     builds, and record exact blockers if local tooling cannot produce them.
   - Run the full Phase 4B test matrix.
   - Run final multi-lens review covering code quality, architecture,
     verifier security, feature/dependency boundaries, docs, and future phase
     alignment.

Every review finding must be handled in one of three ways before the next
slice:

- fix it in the current slice;
- move it to a later Phase 4B slice with an owner;
- assign it explicitly to Phase 5, Phase 6, Phase 7, or later custom-circuit
  work.

## Test Plan

### Shared Journal

- SP1 journal golden vector.
- RISC Zero journal golden vector.
- Journal changes when public inputs change.
- Journal changes when manifest protocol binding changes.
- Encoding rejects if `inputs.protocol_hash != manifest.protocol_hash()`.
- Verifier backends no longer have divergent encoder copies.

### Manifest

- SP1 manifest changes when admission domain changes.
- SP1 manifest changes when fork ruleset changes.
- RISC Zero manifest changes when admission domain changes.
- RISC Zero manifest changes when fork ruleset changes.
- SP1 Groth16/PLONK admission-eligible manifests require real verifier identity
  and SNARK verifier-key hash.
- SP1 core/compressed manifests remain non-admission-eligible; compressed may
  verify off-chain but is not a ZK privacy claim.
- RISC Zero fake/dev manifests remain non-admission-eligible.
- RISC Zero Groth16 manifests require verifier-parameter/control-root digest.

### SP1

- malformed proof envelope rejects before SDK verification.
- wrong proof mode rejects.
- wrong public values reject.
- wrong program verifying-key hash rejects.
- valid Groth16 fixture verifies. Not satisfied in Phase 4B; carried to Phase 6
  before Phase 7/paper evidence.
- valid PLONK fixture verifies if fixture generation is available. Not
  satisfied in Phase 4B; carried to Phase 6 before Phase 7/paper evidence.
- core mode fails closed; compressed mode verifies only with non-admission,
  non-ZK reporting.
- SDK errors map to `VerifyError` without panics.

### RISC Zero

- proof bytes over the configured size limit reject before parsing.
- malformed receipt rejects.
- fake/dev receipt rejects.
- wrong receipt kind rejects.
- wrong image ID rejects.
- wrong journal rejects.
- valid succinct receipt fixture verifies. Not satisfied in Phase 4B; carried
  to Phase 6 before Phase 7/paper evidence.
- optional composite/Groth16 fixtures verify only when enabled and documented.

### Admission

- public fee/gas/base-fee failures reject before proof verification.
- proof verifier is not called for those cheap public failures.
- real SP1/RISC Zero reports are consistent with manifest and public inputs.
- production admission cannot accept fixture, fake, dev, or unsupported proofs.

### Build Matrix

- `cargo check -p ghostpool-verifier-backends --features sp1 --all-targets`
- `cargo check -p ghostpool-verifier-backends --features risc0 --all-targets`
- `cargo check -p ghostpool-verifier-backends --features sp1,risc0 --all-targets`
- `cargo test -p ghostpool-proof-types --lib`
- `cargo test -p ghostpool-verifier-backends --features sp1,risc0 --lib`
- `cargo check -p ghostpool-validator --no-default-features --features reth,verifier-sp1 --bin ghostpool`
- `cargo check -p ghostpool-validator --no-default-features --features reth,verifier-risc0 --bin ghostpool`
- workspace check/test commands from the master plan.

## Review Questions

Gate E:

- Are SP1/RISC Zero verifier paths cryptographic, not skeleton wrappers?
- Can any production admission path accept fixture, fake, dev, or unsupported
  proofs?
- Do verifier adapters compare backend public output to the shared GhostPool
  journal bytes?
- Do manifests bind backend identity, public-input encoding, admission domain,
  fork rules, and trusted setup assumptions?
- Are prover SDKs absent from validator and mempool builds?
- Are proof/receipt parsers bounded before handling untrusted bytes?
- Are proof errors distinct from admission policy errors?
- Are the remaining prover/client/opening/evaluation tasks assigned to later
  phases instead of leaking into Phase 4B?

Architecture review:

- Does `ghostpool-mempool` still depend only on `ghostpool-verifier`, not
  verifier backends or SDKs?
- Does `ghostpool-validator` depend on verifier backends but not prover crates?
- Does `ghostpool-proof-types` remain SDK-free?
- Would a future Plonky3/custom STARK backend fit through the same
  `ProofBackendManifest` and `LeafVerifier` boundary?

## Exit Criteria

Phase 4B closure requires:

- SP1 Groth16 and/or PLONK real verifier tests pass against real fixtures, or
  the absence of fixtures is recorded as an explicit evidence blocker;
- RISC Zero real receipt verifier tests pass against real fixtures, or the
  absence of fixtures is recorded as an explicit evidence blocker;
- unsupported/dev/fake modes fail closed;
- shared journal encoding is the only public-output encoder used by verifier
  adapters;
- admission-eligible manifests are possible only for real verifier paths;
- validator and mempool builds do not include prover SDKs or witness-fetching
  dependencies;
- cheap public pre-proof checks are covered by tests;
- Gate E and final multi-lens Phase 4B review are recorded;
- unresolved items are assigned to Phase 5, Phase 6, Phase 7, or later
  custom-circuit work.

Current closure status: code-complete verifier wiring is present, but the
positive checked-in fixture evidence is not present. Phase 5 may proceed for
opening/lifecycle work because validator-side verifier boundaries are no longer
stubs, but Phase 7 paper evidence must not claim SP1/RISC Zero positive
fixture coverage until fixture generation is repaired.

## Final Multi-Lens Review

Recorded on 2026-05-11:

- Security/trust review found that admission-eligible SP1/RISC Zero manifests
  were binding a zero `statement_limits_hash`. Fixed by adding a shared
  statement-limits hash in `ghostpool-verifier-backends`, using it in SP1/RISC
  Zero manifest constructors, and rejecting admission-eligible manifests whose
  `statement_limits_hash` is zero.
- Architecture/dependency review found that `sp1-verifier = "6.1.0"` could drift
  under semver-compatible updates while manifests still claimed `6.1.0`. Fixed
  by pinning `sp1-verifier` exactly to `=6.1.0`.
- Documentation/roadmap review found stale closure wording, ambiguous
  `Risc0Composite` policy, and fixture checklist wording that looked satisfied.
  Fixed by recording this review, keeping composite non-admission-eligible, and
  assigning valid fixture generation to Phase 6 before Phase 7/paper evidence.
- Residual risk: positive checked-in SP1/RISC Zero proof fixtures are still
  absent. This does not reopen validator-side admission architecture, but it
  blocks evaluation claims that require successful zkVM proof artifacts.

## Open Risks

- Real SP1/RISC Zero SDK dependencies may force small API or feature changes;
  preserve the validator/prover dependency boundary even if exact crate features
  differ from the research recommendation.
- Checked-in fixtures can become stale when SDK versions, guest build flags,
  manifest schema, or journal encoding changes. Fixture metadata must record
  generator commands and versions.
- Minimal fixture guests prove verifier integration, not full statement
  proving. Phase 6 must add real prover workflow before proof-generation
  benchmarks.
- RISC Zero receipt deserialization must remain bounded; do not accept an
  unbounded serde path for network-submitted proof bytes.
- SP1 core/compressed and RISC Zero composite modes need separate privacy and
  performance review before being used as paper evidence.
- Custom STARK aggregation remains a later optimization path. Phase 4B should
  preserve backend pluggability but not implement Plonky3.
