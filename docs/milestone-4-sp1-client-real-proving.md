# Milestone 4: SP1 Client and Real Proving

Date: 2026-05-13

Status: implementation closure record for the compressed-SP1 path. This is the
normative scope document for Milestone 4. It supersedes the older broad
"Client, Witness, And Real Proving" wording in the forward plan for this
milestone.

Decision update, 2026-05-14: `Sp1Plonk` finalization is no longer a Milestone 4
blocker. PLONK/GNARK wrapping is too slow and has local finalization failures;
the production ZK/admission proof path is deferred to a future custom
Plonky3-style circuit milestone. Milestone 4 closes on `Sp1Compressed` as the
real SP1 zkVM integration artifact, while keeping compressed proofs explicitly
non-admission-eligible and not claimed zero-knowledge.

Current implementation status: `ghostpool-client` has the user-side
configuration, exact-block witness boundary, encryption, proving, reporting, and
envelope preparation pipeline. `ghostpool-prover-backends` and
`crates/prover-backends/guests/sp1-leaf` contain the SP1 host/guest path. The
SP1 guest builds to an ELF, and the compressed production fixture generates a
real SP1 proof that verifies through `Sp1Verifier`. PLONK finalization remains
available as an ignored experiment, but it is no longer completion evidence for
this milestone.

The native reference relation already includes encrypted-envelope binding.
Production encryption binding suites are fail-closed; only the explicit
fixture/test binding is accepted behind a local test gate. Milestone 4 is
complete when the production encrypted-envelope binding is used by the client,
native checker, SP1 guest, proof manifest, and compressed SP1 proof verifier
path. Fixture/local bindings may be used only as development scaffolding; they
are not completion evidence. Admission-eligible ZK proof evidence is deferred
to the future custom-circuit milestone.

## Goal

Milestone 4 closes the first real proving claim for GhostPool:

```text
A user-side GhostPool client can take a signed EIP-1559 transaction and an
exact-block account witness, prepare an encrypted GhostPool envelope, and
generate a real compressed SP1 proof for the GhostPool leaf statement without
fixture, native-reference, mock, or insecure test proof backends.
```

The milestone is SP1-only. RISC Zero integration is intentionally deferred
until the SP1 path has frozen the witness schema, public-output journal, proof
artifact layout, client API, and validator e2e flow.

## Paper Claim

When this milestone is complete, the paper may claim:

- GhostPool's leaf statement has a real SP1 zkVM implementation.
- A local user-side client can prepare a proof-backed encrypted admission
  envelope from a signed EIP-1559 transaction and exact-block witness.
- The encrypted-envelope binding suite used by that path is production
  admission-supported, not fixture/local/test-only.
- Validator and mempool admission receive only public inputs and a serialized
  proof, not the private account witness.
- The SP1 verifier accepts a reproducibly generated valid compressed SP1 proof
  artifact for the same GhostPool leaf public inputs.

The paper must still not claim:

- production-admission ZK proof completion from SP1 compressed mode;
- `Sp1Compressed` zero-knowledge privacy;
- `Sp1Plonk`/GNARK wrapping completion;
- RISC Zero proving support;
- benchmark-backed proving or verification performance;
- live Reth txpool or payload-builder integration;
- live Reth confirmed-nullifier extraction;
- remote prover privacy;
- private or anonymity-preserving witness fetching;
- production completion from fixture/local/test encryption adapters or binding
  suites;
- Poseidon2 or zk-native ablation support.

## Scope

### In Scope

- `ghostpool-client` as a user-side client/prover crate.
- A long-lived `GhostPoolClient` object with per-transaction preparation
  requests.
- Exact-block private witness fetching through a `PrivateWitnessProvider`
  boundary.
- A JSON-RPC witness provider for EIP-1186 `eth_getProof` with EIP-1898
  block-hash anchoring, behind an explicit feature.
- A deterministic mock witness provider for tests and local fixtures.
- Witness provider privacy/disclosure reports.
- Client-side envelope preparation from:
  - signed EIP-1559 transaction bytes;
  - exact `ChainAnchor`;
  - account proof witness;
  - local account secret or `SigningScalar` witness handled inside the
    user-side client/prover trust boundary;
  - commitment suite;
  - nullifier H2C suite;
  - production encryption adapter and production-admission-supported encryption
    binding suite;
  - SP1 prover.
- Encryption binding witness flow matching the native reference relation.
- Production encrypted-envelope binding implementation in the native checker
  and SP1 guest.
- Fail-closed unsupported encryption binding behavior in client, prover, guest,
  and verifier tests.
- SP1 guest input and witness codec.
- SP1 guest program proving the same relation as `ghostpool-statement`.
- `ghostpool-prover-backends` as the concrete SP1 prover host crate.
- A valid compressed SP1 proof artifact or one documented deterministic command
  that generates it.
- Positive verifier test over valid compressed SP1 proof data.
- Negative verifier tests for wrong journal, wrong public input hash, wrong
  manifest identity, and unsupported proof mode.
- Runtime policy tests showing compressed mode remains non-admission and cannot
  be mistaken for the future production ZK admission path.
- Evidence contract, architecture, and paper-scope documentation updates.

### Out of Scope

- RISC Zero guest, prover host, and valid receipt artifact.
- Benchmark-grade evaluation.
- Real Reth block-body nullifier extraction.
- Txpool or payload-builder integration.
- Private witness provider protocols such as PIR, mixnets, TEEs, or private
  relays.
- Remote prover protocol implementation.
- Poseidon2 commitment suite.
- zk-native ablation branch.
- Full future-transaction semantics.
- Fee/gas privacy.

## Terminology

`GhostPoolClient` is the long-lived user-side object. It owns stable client
configuration and adapters:

- chain ID and admission domain;
- commitment suite ID;
- nullifier H2C suite ID;
- encryption binding suite ID;
- proof backend manifest;
- witness provider;
- local account secret provider or signer-witness provider;
- encryption adapter;
- SP1 prover;
- optional validator submitter.

`PrepareEncryptedTransactionRequest` is one per-transaction request. It carries
the values that change per transaction:

- signed EIP-1559 transaction bytes;
- exact `ChainAnchor`;
- encryption context or recipient;
- optional submit policy or labels.

`PreparedEncryptedTransaction` is the prepared output:

- `TxEnvelope`;
- `LeafPublicInputs`;
- `ProverReport`;
- `WitnessProviderReport`;
- `ClientPrivacyReport`;
- artifact/provenance metadata needed by the evidence contract.

The API may choose shorter names during implementation, but it must preserve
this conceptual split:

```text
long-lived client object
per-transaction preparation request
prepared envelope/proof/report output
optional submission call
```

## Crate Boundaries

### `ghostpool-client`

Owns:

- user-side transaction preparation;
- private witness fetching boundary;
- exact-block witness provider implementations;
- public metadata extraction from signed transactions;
- account proof local precheck before proving;
- envelope assembly;
- local privacy/disclosure reports;
- optional validator submission helper;
- test-vector generation helpers behind `test-utils`.

Must not own:

- mempool admission policy;
- validator node lifecycle;
- confirmed-nullifier storage;
- verifier backend policy;
- concrete prover SDKs if those can live in `ghostpool-prover-backends`;
- private witness fetching for validator-side code.

### `ghostpool-prover`

Owns generic prover ports and reports only:

- `LeafProver<Witness>`;
- `LeafProvingRequest<Witness>`;
- `LeafProvingOutput`;
- `ProverReport`;
- `ProverPrivacyProfile`.

It must remain SDK-neutral.

### `ghostpool-prover-backends`

Owns concrete proving hosts:

- SP1 prover host;
- SP1 guest build metadata helpers;
- SP1 proof envelope construction;
- backend-specific local proving commands;
- future RISC Zero host later, not in this milestone.

It must not be a dependency of `ghostpool-validator` or `ghostpool-mempool`.

### `crates/prover-backends/guests/sp1-leaf`

Owns the SP1 guest program. The exact path can be chosen during implementation,
but it should be separate from validator and mempool crates.

The guest must:

- consume the frozen guest input encoding;
- check the same relation as `ghostpool-statement`;
- commit the existing SP1 journal/public-values schema;
- avoid host-only shortcuts that bypass statement checks.

### Existing Crates

- `ghostpool-primitives`: protocol wire types, public inputs, envelope,
  commitments/newtypes, canonical encoding.
- `ghostpool-commitments`: commitment suite operations.
- `ghostpool-crypto`: nullifier H2C, Gamma derivation, DLEQ primitives,
  secp256k1 utilities.
- `ghostpool-statement`: native reference relation and witness model.
- `ghostpool-proof-types`: manifest, proof envelope, and journal schemas.
- `ghostpool-verifier`: verifier trait and reports.
- `ghostpool-verifier-backends`: SP1 verifier adapter only, not proving.
- `ghostpool-validator`: assembly and RPC; may depend on verifier backends,
  never on client or prover backends.
- `ghostpool-mempool`: admission policy; never depends on client, prover, or
  witness providers.

## Feature Policy

Recommended features:

```text
ghostpool-client:
  default = []
  json-rpc = ["reqwest"]
  test-utils = []

ghostpool-prover-backends:
  default = []
  sp1 = ["sp1-sdk-or-host-deps"]
  test-utils = []

ghostpool-validator:
  verifier-sp1 = ["ghostpool-verifier-backends/sp1"]
```

Feature flags make code available. Runtime manifest policy still decides
whether a backend is admission-eligible.

`sp1` proving host dependencies must not be pulled into validator or mempool
builds.

## Security and Privacy Invariants

Milestone 4 treats the local user machine as the trusted proving boundary.
Local client/prover code may handle account secret material to generate the
nullifier witness and SP1 proof, but that material must not leave the local
machine boundary.

- Validator and mempool never receive `LeafWitness`, account proof witness,
  signing scalar, or guest input witness bytes.
- JSON-RPC witness providers are allowed in this milestone, but reports must
  state that the RPC provider sees the queried address.
- Private/anonymity-preserving witness fetching is future work.
- Local proving is the only privacy-preserving prover mode in this milestone.
- Remote prover implementation is out of scope. Remote prover report types may
  exist, but they must not imply privacy.
- The normal user path may use local signing secret material, but it must flow
  through an explicit local account-secret or signer-witness provider type with
  zeroization and privacy reporting. It must not be written to proof artifacts,
  logs, RPC submission payloads, validator state, mempool state, or remote
  services.
- Latest-only witness providers must fail closed.
- Exact-block account proof queries must bind to the requested block hash and
  verify against the `ChainAnchor.state_root` used in public inputs.
- Fixture proofs, native reference proofs, execute-only runs, SP1 mock/dev
  runs, and fixture/local encryption binding runs are not Milestone 4 completion
  evidence.
- Fixture/test encryption binding may be used only as development smoke
  evidence and must be explicitly labeled. Milestone 4 completion requires a
  supported production encryption binding suite.
- The SP1 guest must enforce the same encrypted-envelope binding relation as
  the native checker. Host-computed ciphertext commitments alone are not enough
  to satisfy the statement.

## Evidence Gate

Milestone 4 is complete for the compressed-SP1 integration scope when all of
the following are true:

1. A local user-side client can prepare a `TxEnvelope` from a signed EIP-1559
   transaction and exact-block account proof witness.
2. The prepared envelope uses a production-admission-supported encryption
   adapter and encryption binding suite.
3. The prepared envelope's `LeafPublicInputs` are accepted by the native
   checker for the same witness with fixture/local encryption binding disabled.
4. The SP1 guest proves the same public inputs and enforces the same production
   encrypted-envelope binding relation.
5. The compressed SP1 proof is encoded in the existing GhostPool SP1 proof
   envelope.
6. The SP1 verifier accepts the valid compressed proof artifact.
7. Runtime policy keeps compressed proofs non-admission and non-ZK, so this
   milestone cannot be misread as the final production privacy proof.
8. Wrong journal, wrong public input hash, wrong manifest identity, and
   unsupported proof mode are rejected.
9. Evidence artifacts carry the required metadata from
   `docs/evidence-contract.md`.
10. The compressed SP1 proof manifest binds the production encryption binding
    suite, remains non-admission-eligible, and emits explicit non-ZK reporting.
11. Documentation labels RISC Zero, benchmarks, Reth integration, remote prover
    privacy, and private witness fetching as future work.
12. Unsupported encryption binding suites fail closed in the native and SP1
    paths.

If a real compressed SP1 proof cannot be generated and verified, the milestone
remains open. If only fixture/local encryption binding works, the milestone
remains open. Fail-closed verifier behavior or invalid-proof rejection is not
enough. Admission-eligible ZK production proof evidence is intentionally moved
out of Milestone 4 and must be satisfied by the future custom-circuit milestone.

## Implementation Workflow

Every slice follows this loop:

```text
Plan -> Implement -> Review -> Fix or close
```

For each slice:

- write or update a short local checklist before coding;
- keep code changes scoped to the slice;
- add focused tests in the same slice;
- run the slice's targeted verification commands;
- perform a review pass before moving to the next slice;
- update this document or the evidence contract if scope changes.

Use midpoint and final multi-lens reviews as explicit gates. When available,
run multiple independent reviewer agents with GPT-5.5 high or xhigh reasoning.

## Execution Slices

### Slice 1: Scope Lock and Dependency Boundary

Goal: make the repository agree on the SP1-only Milestone 4 scope before
implementation expands.

Plan:

- Update `forward-implementation-plan.md` to point here.
- Ensure RISC Zero is explicitly deferred.
- Use `Sp1Compressed` as the target Milestone 4 real-SP1 proof mode.
  `Sp1Plonk`/`Sp1Groth16` remain available as optional experiments, but they are
  no longer blockers for this milestone. `Sp1Compressed` is a fast real-SP1
  off-chain integration and benchmark mode; its manifest must remain
  non-admission-eligible and must not claim zero-knowledge. `Sp1Core` remains
  fail-closed.
- Confirm the chosen proof mode can be generated by the intended local command
  and verified by `ghostpool-verifier-backends::Sp1Verifier` before client work
  expands.
- Confirm crate graph rules for `client`, `prover`, `prover-backends`, and
  validator.
- Use
  `ghostpool/encryption-binding/secp256k1-ecies-chacha20poly1305-sha256/v1`
  as the target production encryption binding suite. The relation proves that
  the public ciphertext is the ChaCha20-Poly1305 encryption of the hidden signed
  EIP-1559 payload under a secp256k1 ephemeral ECDH key, HKDF-SHA256 key
  derivation, and canonical GhostPool admission associated data. A
  local/test-only suite cannot satisfy Milestone 4 completion.
- Confirm evidence contract labels before code changes.

Implement:

- Add or update documentation links.
- Add the production binding suite identifier and admission policy gates.
- Add workspace placeholders only if needed for dependency planning.

Review:

- Architecture reviewer checks dependency direction.
- Evidence reviewer checks that paper claims remain conservative.

Exit criteria:

- Milestone 4 scope is SP1-only.
- No document implies RISC Zero proof generation is part of this milestone.
- SP1 proof-mode preflight is complete: `Sp1Compressed`, `sp1-verifier = 6.2.0`,
  SP1 circuit/proof artifact version `v6.1.0`, guest ELF generation through
  `cargo prove build --locked -p ghostpool-sp1-leaf-guest --elf-name
  ghostpool-sp1-leaf --output-directory target/sp1
  --rustflags=-Cjump-tables=no` plus the matching SP1 SDK prover command,
  verifier compatibility through
  `ghostpool-verifier-backends::Sp1Verifier`, and expected artifact
  size/runtime are documented. `Sp1Plonk` was the initial planning baseline for
  a ZK SNARK-wrapped artifact, but PLONK wrapping is no longer a milestone
  blocker; the ZK production proof target moves to the future custom-circuit
  milestone.
- Production binding preflight is complete: selected suite identifier, native
  checker behavior, SP1 guest target behavior, and runtime policy are
  documented. Compressed SP1 manifests bind the production suite but remain
  non-admission-eligible until the future ZK proof backend replaces them.

### Slice 2: Client Crate and Public API Skeleton

Goal: introduce the user-side client boundary without implementing real proving
yet.

Plan:

- Define `GhostPoolClient` as a long-lived user-side object.
- Define per-transaction preparation request/output types.
- Define `ClientConfig`, `ClientError`, and `ClientResult`.
- Keep submit helper optional.

Implement:

- Extend `crates/client`.
- Add typed errors using `thiserror`.
- Add no default heavy network/prover dependencies.
- Add feature-gated test utilities.

Review:

- API reviewer checks that per-transaction request state is not confused with
  client configuration.
- Boundary reviewer checks validator/mempool do not depend on client.

Exit criteria:

- `cargo check -p ghostpool-client --all-targets` passes.
- Workspace check passes.

### Slice 3: Witness Provider Boundary

Goal: implement exact-block witness fetching semantics and disclosure reports.

Plan:

- Define `PrivateWitnessProvider`.
- Define `AccountProofRequest`.
- Define `WitnessProviderReport`.
- Decide how JSON-RPC EIP-1898 block-hash requests are represented.

Implement:

- Add mock witness provider behind `test-utils`.
- Add JSON-RPC provider behind `json-rpc`.
- Reject missing block hash, latest-only providers, chain ID mismatch, and
  state-root mismatch.
- Convert RPC proof response into `ghostpool-statement::AccountProofWitness`.

Review:

- Privacy reviewer checks report wording and address disclosure flags.
- Ethereum reviewer checks EIP-1898 and EIP-1186 semantics.

Exit criteria:

- Exact-block mock tests pass.
- JSON-RPC request construction tests prove no `latest` fallback exists.
- Account proof witness can be fed to the native checker.

### Slice 4: Envelope Preparation Pipeline

Goal: make the client prepare a complete GhostPool envelope using the target
production encryption adapter and binding suite, with fixture/native checks used
only as development aids before SP1 host work starts.

Plan:

- Decode signed EIP-1559 transaction.
- Recover sender.
- Extract public metadata.
- Fetch exact account witness.
- Prepare local nullifier/signing witness through explicit local secret APIs
  inside the trusted local-machine boundary.
- Encrypt payload through the selected production adapter and build the required
  `EncryptionBindingWitness`.
- Compute all commitments and `LeafPublicInputs`.
- Assemble `TxEnvelope`.

Implement:

- Add preparation pipeline in `ghostpool-client`.
- Add local account-secret or signer-witness provider type with clear privacy
  labels.
- Add tests comparing prepared public inputs to native checker acceptance.
- Add tests proving fixture/local binding is not accepted as Milestone 4
  completion evidence.
- Add tests for wrong anchor, wrong state root, wrong chain ID, and malformed
  transaction.

Review:

- Crypto reviewer checks nullifier derivation and signing-secret handling.
- Statement reviewer checks native relation parity.
- API reviewer checks that raw scalar export is not a casual public path.
- Privacy reviewer checks that local secret material does not appear in logs,
  artifacts, RPC submit payloads, validator state, or mempool state.

Exit criteria:

- Client can prepare an envelope whose public inputs pass native checking with
  fixture/local encryption binding disabled.
- Validator/mempool still have no client or witness dependencies.

### Midpoint Review

Run after Slice 4 and before SP1 guest/prover implementation.

Purpose: stop before expensive proving work if the input schema, witness
boundary, or client API is wrong.

Recommended reviewer lenses:

- **Architecture and crate graph:** dependency direction, feature gating,
  public API shape.
- **Cryptography and privacy:** signing-secret flow, nullifier relation,
  witness disclosure.
- **Ethereum correctness:** EIP-1559 decoding, EIP-1898/EIP-1186 exact-block
  semantics, account proof root binding.
- **Statement parity:** native checker agreement and coverage of negative
  cases.
- **Paper evidence:** whether the completed half supports only the intended
  claims.

Exit criteria:

- No high-severity architecture or protocol blockers.
- Guest input schema is frozen enough to implement SP1.
- Any unresolved issue is documented as blocker or explicit non-goal.

### Slice 5: SP1 Guest Input and Witness Codec

Goal: freeze the guest input format and keep native and SP1 paths in sync.

Plan:

- Decide the canonical guest input encoding.
- Decide whether to reuse `LeafWitness` directly or introduce an SDK-neutral
  `LeafGuestInput`.
- Ensure the guest input carries exactly the private witness needed by the
  statement and no validator-only data.
- Ensure the guest input carries the encrypted-envelope binding witness and no
  legacy `PayloadOpening` shape.
- Add deterministic vectors.

Implement:

- Add witness/guest input codec in the appropriate SDK-neutral crate or module.
- Add round-trip tests.
- Add native checker conformance tests over decoded inputs.
- Add artifact metadata hooks for witness-disclosure reports.

Review:

- Prover/backend reviewer checks that the codec is usable by SP1 host and
  guest.
- Privacy reviewer checks that the encoded witness is never accepted by
  validator or mempool APIs.

Exit criteria:

- Guest input encoding is deterministic and tested.
- Native checker accepts the decoded witness and expected public inputs.

### Slice 6: SP1 Guest Program

Goal: implement the GhostPool leaf statement in SP1.

Plan:

- Create the SP1 guest crate/path.
- Reuse or mirror statement logic without host-only shortcuts.
- Check signed-transaction payload commitment derivation and encrypted-envelope
  binding inside the guest.
- Commit the existing SP1 journal/public-values schema.
- Record statement limits hash and guest identity inputs.

Implement:

- Add SP1 guest.
- Add guest build instructions.
- Add execute-mode smoke tests only as development checks, not evidence.
- Ensure the guest emits exactly the journal expected by
  `ghostpool-proof-types::journal`.

Review:

- zkVM reviewer checks that the guest actually proves the relation and does not
  trust host-computed outputs.
- Statement reviewer checks native/SP1 parity.

Exit criteria:

- Guest executes on a known witness and emits the expected journal.
- Execute-mode success is documented as a development check, not proof
  evidence.

### Slice 7: SP1 Prover Host and Valid Compressed Artifact

Goal: generate real compressed SP1 proof data accepted by the existing SP1
verifier adapter.

Plan:

- Add SP1 prover host behind a prover feature.
- Use the SP1 proof mode selected during Slice 1 preflight.
- Build `Sp1ProofEnvelope` using the shared proof-data schema.
- Produce a small checked-in artifact or one deterministic command that
  regenerates it.
- Record the production encryption binding suite ID in the proof artifact
  metadata.

Implement:

- Add concrete SP1 prover host.
- Add manifest construction for the SP1 guest identity.
- Add artifact writer or deterministic command with evidence metadata.
- Add positive verifier test over valid compressed proof data.
- Add negative tests for wrong journal, public input hash, manifest identity,
  proof mode, and proof serialization ID.

Review:

- Proof reviewer checks manifest binding, vkey/program identity, SDK version,
  and proof envelope construction.
- Evidence reviewer checks artifact metadata completeness.

Exit criteria:

- A real compressed SP1 proof verifies through
  `ghostpool-verifier-backends::Sp1Verifier`.
- Invalid-proof rejection is not the only tested path.
- Current implementation status: the real guest ELF builds with
  `--rustflags=-Cjump-tables=no`; the ignored compressed production e2e passes
  and verified a real compressed SP1 proof in 173.94s on the current host.
  PLONK remains an ignored experiment and is not a blocker.

### Slice 8: Runtime Policy with SP1

Goal: prove that compressed SP1 cannot be confused with the future
admission-eligible ZK proof path.

Plan:

- Configure runtime policy with SP1 verifier manifests.
- Keep fixture/native verifier paths disabled for production policy tests.
- Disable insecure test backend admission policy.
- Confirm admission-eligible PLONK-shaped manifests remain policy shapes only.
- Confirm compressed manifests remain non-admission and non-ZK.

Implement:

- Add policy tests and reproducible compressed proof command.
- Add fail-closed tests for missing SP1 feature or wrong manifest.
- Keep prover host out of validator dependencies.

Review:

- Integration reviewer checks that the test is not secretly using fixture or
  native proof paths.
- Runtime-policy reviewer checks manifest/feature fail-closed behavior.

Exit criteria:

- Runtime policy rejects compressed manifests for production admission.
- Runtime policy rejects fixture/native/dev proof modes unless explicitly
  configured for local tests outside production policy.
- Compressed positive proof evidence is not represented as production
  admission evidence.
- Current implementation status: validator and mempool policy tests accept
  synthetic `sp1_production_admission_manifest_for_domain` shapes only for
  manifest/config coverage. They are not valid-proof evidence. The real
  compressed SP1 proof evidence is provided by the prover-backends ignored
  production fixture test.

### Slice 9: Documentation and Evidence Closure

Goal: update claims and limitations precisely.

Plan:

- Update `evidence-contract.md`.
- Update `rust-architecture.md`.
- Update `protocol-spec.md` only if the implemented artifact format changes.
- Add a closure record for Milestone 4.

Implement:

- Mark compressed SP1 proof generation and SP1 verifier adapter as
  implemented/tested after the valid compressed proof command passes.
- Mark production-admission ZK proof evidence as deferred to the future
  custom-circuit milestone.
- Keep RISC Zero scaffolded/future.
- Keep benchmark claims open until Milestone 5.
- Record witness provider privacy limitations.

Review:

- Paper/evidence reviewer checks that every promoted claim maps to a test,
  proof artifact, manifest, command, or limitation.

Exit criteria:

- Documentation does not overclaim.
- Evidence contract matches implementation reality.

## Final Multi-Lens Review

Run after all implementation slices and before declaring the milestone closed.

Use multiple independent reviewers where possible. Recommended lenses:

1. **Cryptography and protocol soundness**
   - Nullifier derivation;
   - account secret handling;
   - signature/address binding;
   - account proof root binding;
   - public-input consistency.

2. **zkVM and proof backend**
   - SP1 guest relation completeness;
   - manifest identity binding;
   - proof mode and proof envelope correctness;
   - positive proof evidence;
   - fail-closed behavior.

3. **Client privacy**
   - validator/mempool witness isolation;
   - JSON-RPC witness provider disclosure;
   - local versus remote prover reporting;
   - signing scalar or local account secret exposure.

4. **Rust architecture**
   - crate graph;
   - feature gating;
   - typed errors;
   - no prover/client dependencies in validator or mempool;
   - no SDK types leaking into SDK-neutral crates.

5. **Integration and operations**
   - validator e2e path;
   - reproducible artifact command;
   - local test reliability;
   - feature combinations.

6. **Paper evidence**
   - claim-to-evidence mapping;
   - no benchmark overclaim;
   - RISC Zero and remote prover limitations;
   - clear real versus emulated labels.

The milestone is not closed until high-severity findings are fixed or the
scope is explicitly revised.

## Verification Commands

The exact command set may evolve, but closure should include at least:

```bash
cargo fmt --check
cargo check --workspace --all-targets
cargo check -p ghostpool-client --all-targets
cargo check -p ghostpool-prover-backends --features sp1 --all-targets
cargo test -p ghostpool-client --all-targets
cargo test -p ghostpool-client --features json-rpc,test-utils --all-targets
cargo test -p ghostpool-statement --all-targets
cargo test -p ghostpool-prover-backends --features sp1 --all-targets
cargo test -p ghostpool-verifier-backends --features sp1 --all-targets
cargo test -p ghostpool-validator --features verifier-sp1 --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p ghostpool-prover-backends --features sp1 --all-targets -- -D warnings
git diff --check
```

If SP1 guest build commands are not normal Cargo workspace commands, document
the exact command and include it in the closure record.

## Completion Checklist

- [x] `ghostpool-client` exists and is user-side only.
- [x] Client API separates long-lived configuration from per-transaction
      preparation.
- [x] Exact-block witness provider boundary exists.
- [x] JSON-RPC witness provider has no `latest` fallback.
- [x] Witness disclosure report is emitted.
- [x] Client prepares an envelope accepted by the native checker.
- [x] Guest input/witness codec is deterministic and tested.
- [x] SP1 guest implements the GhostPool leaf statement and builds to a real
      ELF.
- [x] Compressed SP1 proof artifact is real and reproducible by command.
- [x] SP1 verifier accepts the valid compressed proof artifact.
- [x] Production encryption binding suite is implemented and admission-supported.
- [x] Compressed SP1 manifest binds the production suite but remains
      non-admission and non-ZK.
- [x] Runtime policy keeps compressed mode from becoming production admission
      evidence.
- [x] Fixture/native paths are not used as positive Milestone 4 evidence.
- [x] Fixture/local encryption binding is not used as positive Milestone 4
      evidence.
- [x] Unsupported encryption binding suites fail closed in native and SP1 paths.
- [x] RISC Zero remains documented as deferred.
- [x] Remote prover privacy remains documented as out of scope.
- [x] Evidence contract and paper-scope docs are updated.
- [x] Midpoint review completed.
- [x] Final multi-lens review completed.

Final review status:

- A final verifier review requested changes on 2026-05-13 because earlier
  policy tests could be misread as positive production SP1 evidence despite
  using synthetic manifest hashes and a mock verifier. The code now routes the
  mempool production-SP1 admission test through the real `Sp1Verifier` and
  expects an invalid proof to be rejected. Synthetic manifest tests are labeled
  as policy/shape coverage only.
- A focused re-review passed after those fixes. The remaining PLONK/GNARK
  artifact work is no longer a Milestone 4 blocker and is deferred to the
  future custom-circuit/ZK production proof milestone.

Closure evidence:

- Build the SP1 guest:
  `cargo prove build --locked -p ghostpool-sp1-leaf-guest --elf-name
  ghostpool-sp1-leaf --output-directory target/sp1 --rustflags=-Cjump-tables=no`.
- Run the compressed proof fixture:
  `cargo test -p ghostpool-prover-backends --features sp1 --test
  sp1_production sp1_compressed_proof_verifies_against_production_fixture --
  --ignored --nocapture`.
- Current host result: the compressed production fixture passed and verified a
  real compressed SP1 proof in 173.94s.
