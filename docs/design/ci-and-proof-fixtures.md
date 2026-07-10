# CI and Stored Proof Fixtures

Status: design. Target: artifact-evaluation readiness for the USENIX Security
submission.

## Problem

The repository has no CI. The five tests that carry the paper's headline
proving claims are `#[ignore]`d and therefore never run automatically
(`crates/prover-backends/tests/sp1_production.rs`):

- a real SP1 compressed proof verifies against the production fixture,
- a real SP1 Groth16 proof verifies against the *admission* manifest,
- the guest cycle report,
- the core-mode prove-time ablation,
- a real SP1 PLONK proof (never yet succeeded).

## The constraint that decides the design

Real SP1 proving is far outside a hosted CI runner:

| | prove | peak RSS | extra requirement |
|---|---:|---:|---|
| compressed | ~154 s | **39.5 GB** | — |
| Groth16 | ~272 s | 39.5 GB + wrap | Docker (`sp1-gnark`) |

GitHub-hosted `ubuntu-latest` is 4 vCPU / 16 GB. Proof **generation** cannot run
there.

But proof **verification** is cheap and self-contained. `Sp1Verifier` holds only
a `ProofBackendManifest` (`crates/verifier-backends/src/sp1.rs`). Verification
consumes exactly:

- the encoded `Sp1ProofEnvelope` (proof bytes + public values),
- `program_vkey_hash`, from the manifest,
- the circuit verifying key, a compile-time constant in `sp1-verifier`
  (`GROTH16_VK_BYTES`; compressed needs only the vkey hash).

No guest ELF, no proving key, no Docker. Verification measured at 237 ms
(Groth16) and 38 ms (compressed), with ordinary memory.

## Design: separate generation from verification

**Generation** stays expensive, manual, and local. It emits committed
artifacts. **Verification and tamper-rejection** become cheap tests that run in
CI on every push, turning the soundness claims into regressions with teeth.

### Tier 0 — `.github/workflows/ci.yml` (every push / PR)

`ubuntu-latest`, `Swatinem/rust-cache` for registry + target.

| job | command |
|---|---|
| `lint` | `cargo fmt --check`; `cargo clippy --workspace --all-targets -- -D warnings` |
| `test` | `cargo test --workspace --all-targets` |
| `features` | `cargo check` matrix over the feature combinations below |
| `fixtures` | `cargo test -p ghostpool-verifier-backends --features sp1 --test proof_fixtures` |

Feature matrix (check only, to stay fast): workspace default;
`ghostpool-verifier-backends` with `sp1`, with `risc0`, with `native-reference`;
`ghostpool-validator` with `mock,verifier-sp1`; `ghostpool-client` with
`json-rpc`.

### Tier 1 — stored proof fixtures (new)

Location: `crates/verifier-backends/tests/fixtures/`.

Per proof mode:

```
<mode>.envelope.bin        encoded Sp1ProofEnvelope (= LeafProof.data)
<mode>.public_inputs.json  LeafPublicInputs
<mode>.manifest.json       ProofBackendManifest (pins program vkey hash, ELF hash,
                           statement-limits hash, suites, admission domain)
<mode>.meta.json           provenance: git commit, guest ELF sha256, SP1 version,
                           generation timestamp, host
```

Sizes: Groth16 proof 614 B, public inputs 96 B, manifests a few KB — negligible.
Compressed proof is 1.27 MB (see open question O1).

New test file `crates/verifier-backends/tests/proof_fixtures.rs`:

1. `groth16_fixture_verifies` — the admission-grade ZK claim, regression-locked.
2. `groth16_fixture_proof_bytes_tampered_rejected` → `InvalidProof`.
3. `groth16_fixture_journal_tampered_rejected` → `PublicInputMismatch`.
4. `groth16_fixture_public_inputs_mutated_rejected` (swap the nullifier) →
   `PublicInputMismatch`.
5. `groth16_fixture_mode_relabeled_rejected` → `UnsupportedProofFormat`, now
   exercised against a *real* proof rather than a placeholder.
6. `groth16_fixture_wrong_vkey_hash_rejected` (mutate the manifest's
   `program_vkey_hash`) → `InvalidProof`.
7. `groth16_fixture_manifest_is_admission_eligible_and_zero_knowledge` — asserts
   the stored manifest is the admission manifest, not a preflight one.
8. (if O1 = yes) `compressed_fixture_verifies_but_is_not_admission_eligible`.

These are exactly the properties the paper's soundness section asserts.

### Tier 2 — regeneration (manual, gated)

`scripts/regenerate_proof_fixtures.sh`:

- refuses to run on a dirty tree;
- requires the built guest ELF, Docker for the Groth16 wrap, and ample memory;
- drives a fixture-writing path that produces the four files per mode and
  records provenance (commit, ELF sha256, SP1 version).

The five `#[ignore]`d tests remain, repurposed as generation and measurement
tools, with doc comments pointing at this script. They are not regressions.

### Staleness is a feature, not a bug

The stored manifest pins `program_vkey_hash` and `guest_elf_hash`. If the
statement relation or the guest changes, the vkey changes and
`groth16_fixture_verifies` fails. That is the intended signal: *the proven
relation changed; regenerate the fixtures and restate the claim.* The failure
message must say so explicitly.

## Accepted gaps (documented, not papered over)

- The guest crate is not compiled in CI (it needs the `riscv32im-succinct` target
  via `cargo prove`). Its logic is `NativeChecker`, which the workspace tests do
  cover; the guest wrapper is thin. A periodic `sp1up` job could close this.
- End-to-end proof *generation* is never CI-verified. The fixture provenance
  (commit + ELF sha256 + SP1 version) is the audit trail instead.
- PLONK remains unproven (ignored test, no fixture). The paper states this.

## Resolved decisions

- **O1** — commit both fixtures: Groth16 (614 B) and compressed (1.27 MB), plain
  git, no LFS. Compressed is the mode every cost number comes from, and its
  "verifies but is not admission-eligible" property is worth locking. Keeping
  both out of LFS keeps artifact reproduction to a single `git clone`.
- **O2** — `0xwonj/ghostpool` is public, so Actions minutes are unmetered. The
  full feature matrix and caching are affordable.
- **O3** — manual regeneration only. Real proving needs ~40 GB of memory, and the
  fixtures only go stale when the guest or the statement relation changes. No
  self-hosted runner.

`LeafProof`, `LeafPublicInputs`, and `ProofBackendManifest` all derive
`Serialize`/`Deserialize`, so the fixture format needs no new plumbing.

### Feature unification puts the fixtures in the main test job too

`ghostpool-mempool` has a dev-dependency on `ghostpool-verifier-backends` with
the `sp1` feature. Under resolver 2, `cargo test --workspace --all-targets`
therefore unifies `sp1` on for `verifier-backends`, and `proof_fixtures` runs as
part of the ordinary workspace test job — not only in the dedicated `fixtures`
job. This is desirable: a stale or missing fixture fails the main test gate. The
separate `fixtures` job is kept because it fails fast, names the failure, and
does not require building the whole workspace.

A consequence: the fixtures must exist for `cargo test --workspace` to pass.
They are committed, and `scripts/regenerate_proof_fixtures.sh` recreates them.

## Sequencing

1. Write `ci.yml` (needs no CPU).
2. Write the fixture-writing path and `proof_fixtures.rs` (needs no CPU to write;
   compile/verify once the machine is free).
3. Generate the fixtures locally once the measurement campaign frees the machine.
4. Verify CI green locally, then push.
