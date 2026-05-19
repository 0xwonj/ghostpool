# Plonky3 Library Security Notes for GhostPool

Date: 2026-05-19

Status: Plonky3 library/security evidence note for the prover backend master
plan. This document owns Plonky3 component, audit, advisory, allowlist, and
denylist evidence. It does not own relation design or primitive selection.

Context: [`plonky3-prover-backend-master-plan.md`](./plonky3-prover-backend-master-plan.md)
and [`plonky3-research-design-plan.md`](./plonky3-research-design-plan.md)
require that Plonky3 not be treated as zero-knowledge by default. A future
GhostPool backend must preserve the verifier boundary:
`LeafVerifier`, `ProofBackendManifest`, manifest-derived `protocol_hash`,
versioned public inputs, and `ProofReport`.

## Admission posture

Plonky3 is usable only as a research candidate until GhostPool has a pinned,
reviewed, hiding STARK configuration and a GhostPool-specific privacy analysis.
The library exposes useful zero-knowledge hooks, but the important parts are not
fully enforced by Rust types.

For GhostPool, a Plonky3 proof must remain non-admission by default. Admission
can be reconsidered only for an explicitly allowlisted configuration that uses
`p3_fri::HidingFriPcs`, hiding MMCS instances, adequate salts, a CSPRNG-backed
prover, pinned FRI/STARK parameters, pinned transcript/domain separation, and a
reviewed AIR/public-input map.

## Source-backed component inventory

| Component | Evidence | GhostPool relevance |
| --- | --- | --- |
| Plonky3 repository | The upstream README describes Plonky3 as a toolkit of primitives, including polynomial commitment schemes, for polynomial IOPs and STARK-based zkVMs: <https://github.com/Plonky3/Plonky3>. | Treat as a low-level toolkit, not a complete GhostPool proof system. |
| `p3-commit` | The crate says it implements commitment schemes "including non-hiding variants": <https://docs.rs/crate/p3-commit/latest>. The `Pcs` trait also says a PCS need not be hiding: <https://docs.rs/p3-commit/latest/p3_commit/trait.Pcs.html>. | GhostPool must identify the concrete PCS and reject non-hiding implementations. |
| `p3-fri` | The crate provides FRI LDT machinery and both `TwoAdicFriPcs` and `HidingFriPcs`: <https://docs.rs/p3-fri/latest/p3_fri/>. | `TwoAdicFriPcs` is not enough for GhostPool privacy; candidate path is `HidingFriPcs`. |
| `p3-merkle-tree` | `MerkleTreeHidingMmcs` is documented as a salted Merkle-tree vector commitment: <https://docs.rs/p3-merkle-tree/latest/p3_merkle_tree/struct.MerkleTreeHidingMmcs.html>. | Both trace and FRI MMCS layers must be hiding when used under `HidingFriPcs`. |
| `p3-uni-stark` | The crate describes itself as a minimal univariate STARK framework with `prove`, `verify`, and preprocessed-trace support: <https://docs.rs/p3-uni-stark/latest/p3_uni_stark/>. | GhostPool would still own AIR design, public inputs, parameter binding, and privacy review. |
| `p3-batch-stark` | The crate page describes a batched STARK wrapper that reuses FRI openings across instances: <https://docs.rs/crate/p3-batch-stark/latest>. | Batching is a performance/composition feature, not a privacy guarantee. Batch parameters and transcript layout must be bound. |
| `p3-air`, `p3-field`, `p3-matrix`, `p3-dft`, `p3-challenger`, `p3-symmetric`, `p3-lookup` | These appear as direct dependencies of `p3-uni-stark` and `p3-batch-stark` on docs.rs: <https://docs.rs/crate/p3-uni-stark/latest> and <https://docs.rs/crate/p3-batch-stark/latest>. | These crate versions form part of the proof-system identity, especially if lookups/permutation arguments are used. |

Version note: docs.rs shows active version churn across Plonky3 crates. For
example, `p3-commit` lists many releases from `0.1.0` through `0.4.2` and later
succinct variants, and `p3-uni-stark` lists releases through `0.5.x`:
<https://docs.rs/crate/p3-commit/latest> and
<https://docs.rs/crate/p3-uni-stark/latest>. A GhostPool backend must pin exact
crate versions or source revisions; "latest" is not an admissible identity.

## Zero-knowledge hooks in `p3-commit` and `p3-fri`

The `p3_commit::Pcs` trait has an associated constant `ZK`; its documentation
says it is set to true to activate randomization and achieve zero-knowledge:
<https://docs.rs/p3-commit/latest/p3_commit/trait.Pcs.html>. The same trait
documents that `commit` randomizes evaluations when ZK is enabled, and that
`commit_quotient` / `get_quotient_ldes` add randomization for quotient
polynomials in the ZK case. The trait also has
`commit_preprocessing` and `get_evaluations_on_domain_no_random`, both
documented as paths for preprocessed columns that do not need randomization:
<https://docs.rs/p3-commit/latest/p3_commit/trait.Pcs.html>.

`p3_fri::HidingFriPcs` is the Plonky3 FRI PCS wrapper that sets
`Pcs::ZK = true` in source. Its source comments state that both MMCSs must also
be hiding and that this is not compile-time enforced:
<https://raw.githubusercontent.com/Plonky3/Plonky3/main/fri/src/hiding_pcs.rs>.
The same source shows that the wrapper adds random codewords to trace
commitments, randomizes quotient LDEs, places random-codeword openings in the
proof, and provides `get_opt_randomization_poly_commitment`.

Important integration consequence: using `HidingFriPcs` is necessary but not
sufficient. GhostPool must also enforce hiding MMCS choices, CSPRNG choices,
nonzero/adequate random-codeword counts, quotient chunking compatible with
hiding, transcript binding, and relation-level privacy.

## Hiding MMCS, salts, and RNG requirements

`p3_merkle_tree::MerkleTreeHidingMmcs` is documented as similar to
`MerkleTreeMmcs`, but with each leaf salted by random elements to make the
Merkle tree hiding. The docs require `SALT_ELEMS * size(P::Value)` to be at
least the target security parameter, and require `R` to be an appropriately
seeded CSPRNG: <https://docs.rs/p3-merkle-tree/latest/p3_merkle_tree/struct.MerkleTreeHidingMmcs.html>.

The upstream source shows the concrete mechanism: `commit` appends a random
salt matrix to each input matrix before committing, and `open_batch` returns
the salts for opened rows as part of the MMCS proof:
<https://raw.githubusercontent.com/Plonky3/Plonky3/main/merkle-tree/src/hiding_mmcs.rs>.

GhostPool requirements:

- Salt size must be a manifest-bound parameter, not a code comment.
- Salt security must be computed against the selected field value size and the
  GhostPool target security parameter.
- The RNG type, seed source, and operational entropy assumptions must be
  documented and reviewed.
- Deterministic test RNGs, fixed seeds, `SmallRng`, replayed prover RNG state,
  and any non-CSPRNG source must be denied for admission.
- The manifest must distinguish hiding Merkle MMCS from plain `MerkleTreeMmcs`;
  the type system alone does not protect GhostPool from choosing the wrong one.

## `p3-uni-stark` and `p3-batch-stark` behavior

`p3-uni-stark` is a minimal framework; it does not define the GhostPool
relation. Its public API exposes `prove`, `verify`, preprocessed setup, symbolic
constraint utilities, and verifier constraint checks:
<https://docs.rs/p3-uni-stark/latest/p3_uni_stark/>. GhostPool would still need
to design and audit the AIR for transaction parsing, signature recovery,
account proof verification, nullifier derivation, encrypted-envelope binding,
and public metadata checks.

`p3-batch-stark` batches multiple STARK instances and reuses FRI openings:
<https://docs.rs/crate/p3-batch-stark/latest>. Upstream source shows each
`StarkInstance` carries an AIR, trace, and `public_values`; the prover pipeline
commits traces, handles lookup permutation traces when present, computes
quotient polynomials, commits quotient chunks, and opens commitments at a
random out-of-domain point:
<https://github.com/Plonky3/Plonky3/blob/main/batch-stark/src/prover.rs>.

GhostPool implications:

- Public values are intentionally public. The GhostPool public-input map must
  prove exactly the versioned public instance selected by the Plonky3 relation:
  nullifier, payload commitment, ciphertext commitment, public metadata
  commitment, transaction commitment, anchor, chain ID, protocol hash, protocol
  version, and any manifest-bound schema fields.
- Batching multiple GhostPool leaves must not introduce cross-instance leakage
  through shared transcript state, lookup/permutation arguments, proof shape,
  trace dimensions, or public-value ordering.
- A batch proof cannot be accepted unless the batch layout and all instance
  public-input hashes are included in the proof envelope and manifest binding.
- Lookup/permutation arguments need their own leakage analysis; the STARK ZK
  paper explicitly calls out permutation arguments as a separate topic:
  <https://eprint.iacr.org/2024/1037>.

## Audits, known issues, and what the audit does not prove

Least Authority published a Plonky3 audit note and final report:
<https://leastauthority.com/blog/audit-of-plonky3/> and
<https://leastauthority.com/polygon-plonky3-final-audit-report/>.

The audit is useful but not sufficient for GhostPool admission:

- The audit describes the reviewed Plonky3 code as an implementation of a
  non-hiding STARK protocol and says the team did not reason about
  zero-knowledge security because the code was non-hiding at the time:
  <https://leastauthority.com/polygon-plonky3-final-audit-report/>.
- Initial review revision and verification revision were specific Git commits
  (`2edbd19...` and `7bb6db...`), so newer hiding APIs or crate releases are not
  automatically covered by the audit.
- The report lists Issue A through Issue G. Resolved items include the
  Uni-Stark proof-parameter issue, FRI final-poly Fiat-Shamir absorption, and
  the challenger exposed-capacity issue. Partially resolved items include
  Fiat-Shamir initialization, missing input checks, FRI verifier boundary
  checks, panic/assertion DoS concerns, and soundness computation. Suggestion 2
  on `PolynomialSpace` point-at-infinity handling and Suggestion 6 on the
  Multi-FRI paper/spec mismatch remained unresolved in the report:
  <https://leastauthority.com/polygon-plonky3-final-audit-report/>.
- The report recommends a follow-up audit after adding recursion, hiding
  properties, and completing circle-FRI:
  <https://leastauthority.com/polygon-plonky3-final-audit-report/>.

Admission blocker: GhostPool cannot cite the 2024 Least Authority report as a
proof that a modern Plonky3 hiding configuration is zero-knowledge. It can cite
the report as background evidence and as a source of known issues to re-check.

## What the types enforce and do not enforce

Enforced or partly visible in types:

- `HidingFriPcs` sets `Pcs::ZK = true` in its implementation.
- `MerkleTreeHidingMmcs` is a distinct type from `MerkleTreeMmcs`.
- `SALT_ELEMS` is a const generic on `MerkleTreeHidingMmcs`.
- `HidingFriPcs` takes an RNG value and random-codeword count at construction.
- `ProofBackendManifest` already has `security.zero_knowledge`,
  `security.private_witness_to_validator`, `security.admission_eligible`,
  `statement_limits_hash`, `ProgramIdentity::Custom`, verifier identity, and
  manifest-derived `protocol_hash` fields.

Not enforced by Plonky3 types:

- `HidingFriPcs` does not statically require its trace MMCS or FRI MMCS to be
  hiding; upstream documentation places that responsibility on the user.
- The RNG generic is constrained as an RNG, not as a verified CSPRNG with a
  reviewed entropy source.
- Adequate `SALT_ELEMS` is documented, not type-checked against a GhostPool
  security parameter.
- The random-codeword count is not type-checked against a GhostPool privacy
  target.
- The quotient chunk count can be privacy-critical; source comments in
  `HidingFriPcs` say quotient hiding is not obtained for one chunk.
- Preprocessed columns are deliberately not randomized, so GhostPool must prove
  that all preprocessed columns are public and witness-independent.
- Public values are ordinary API inputs; the library does not know GhostPool's
  public/private boundary.
- Fiat-Shamir domain separation, protocol hash binding, proof envelope identity,
  and admission policy are integrator responsibilities.

Not enforced by current GhostPool manifest shape:

- `ProgramIdentity::Custom` has `proof_system_id`, `circuit_id`,
  `constraint_system_hash`, `public_input_map_hash`, and `curve_or_field_id`,
  but no structured fields for Plonky3 crate versions, FRI parameters, PCS type,
  MMCS type, salt size, RNG profile, random-codeword count, challenger/hash
  configuration, lookup/permutation configuration, or audit references.
- Until the manifest schema records those fields or binds a canonical
  Plonky3-configuration hash, admission policy cannot inspect them directly.

## GhostPool allowlist requirements

A future Plonky3 manifest may be considered for admission review only if all of
the following are true:

- `backend_kind` / `proof_mode` identify a custom Plonky3 backend, not a
  fixture, native checker, SP1 compressed mode, RISC Zero composite mode, or
  generic custom backend with opaque parameters.
- `ProgramIdentity::Custom.proof_system_id` names Plonky3 plus an exact source
  revision or crate-version set.
- `constraint_system_hash` binds the AIR source, generated constraints, lookup
  tables, preprocessed columns, statement limits, and any build-time constants.
- `public_input_map_hash` binds the exact encoding and order of the versioned
  Plonky3 public input schema.
- `proof_binding_hash` / protocol manifest binding includes the Plonky3 config:
  field, extension/challenge field, DFT, PCS, trace MMCS, FRI MMCS, hashers,
  challenger, FRI parameters, query count, proof-of-work/grinding settings if
  any, random-codeword count, quotient chunking, salt size, cap height, lookup
  arguments, and serialization format.
- PCS is `HidingFriPcs` or a reviewed equivalent with `Pcs::ZK = true`.
- All MMCS layers that commit witness-dependent data are hiding MMCS instances.
- `SALT_ELEMS * size(P::Value)` meets or exceeds GhostPool's target security
  parameter.
- Prover randomness uses an approved CSPRNG and approved entropy source; test
  RNGs are impossible in admission builds.
- Preprocessed columns are documented as public, deterministic, and
  witness-independent.
- The verifier checks `inputs.protocol_hash == manifest.protocol_hash()` and
  returns a `ProofReport` whose privacy profile remains consistent with the
  manifest.
- `security.admission_eligible = true` only after independent GhostPool-specific
  proof-system and relation-level privacy review.

## GhostPool denylist requirements

The following must be rejected for admission:

- Plain `TwoAdicFriPcs` or any PCS with `Pcs::ZK = false`.
- `HidingFriPcs` backed by any non-hiding trace MMCS or non-hiding FRI MMCS.
- Plain `MerkleTreeMmcs` for witness-dependent trace, quotient, permutation, or
  FRI commitments.
- `SALT_ELEMS = 0`, undocumented salt size, or salt size below the GhostPool
  security target.
- `SmallRng`, fixed-seed RNGs, deterministic fixture RNGs, replayed RNG state,
  or RNGs without an auditable entropy source.
- `num_random_codewords = 0`, undocumented random-codeword count, or a count
  not justified by the ZK analysis.
- Quotient chunking with one chunk in a hiding PCS path, unless a later audited
  Plonky3 version proves this no longer applies and GhostPool updates this note.
- Any public input map that exposes sender, nonce, signing scalar, transaction
  plaintext, account proof witness, account opening path, encryption witness, or
  witness-derived intermediate values.
- Preprocessed columns derived from private witness material.
- Remote proving represented as private while the remote prover receives
  `LeafWitness`; for GhostPool privacy, remote proving is witness disclosure
  unless a specific remote-private model proves otherwise.
- Manifests that set `admission_eligible = true` while relying only on the 2024
  non-hiding Plonky3 audit.
- Any configuration whose security relies on "latest Plonky3" rather than a
  pinned and reviewed version/revision.

## Open questions

| Topic | Question | Admission impact |
| --- | --- | --- |
| ZK parameter target | What statistical/computational ZK target does GhostPool require, and how does it map to random-codeword count, salt size, field size, FRI queries, extension degree, and quotient chunking? | Blocks admission. |
| Hiding PCS proof | Does the exact chosen `HidingFriPcs` configuration satisfy GhostPool's simulator-oriented privacy target after Fiat-Shamir? | Blocks admission. |
| MMCS security | What concrete salt size and Merkle hash/compression choices meet GhostPool's target, and are they covered by audit? | Blocks admission. |
| RNG operations | Which CSPRNG and entropy source are allowed for local proving, and how is RNG state protected from reuse or logging? | Blocks admission. |
| AIR leakage | Do trace dimensions, lookup/permutation traces, quotient chunks, proof length, and failure modes leak sender, nonce, transaction shape, account proof shape, or encrypted payload properties beyond allowed leakage? | Blocks admission. |
| Preprocessed columns | Which columns are preprocessed, and can each be proven public and witness-independent? | Blocks admission. |
| Batch leakage | Does batching multiple leaves leak cross-instance relationships through shared openings, transcript order, lookup arguments, or proof shape? | Blocks admission for batch mode. |
| Audit coverage | Which Plonky3 revision and hiding configuration will receive independent review, and how are 2024 audit findings rechecked? | Blocks admission. |
| Manifest schema | Should GhostPool extend `ProgramIdentity::Custom` or add a Plonky3-specific manifest section instead of packing everything into hashes? | Blocks inspectable admission policy; may allow research spike only. |
| Soundness script | What script/formula computes soundness as a function of all selected FRI/STARK parameters? | Blocks admission. |

## Admission blockers

Plonky3 must remain non-admission until these are resolved:

1. A backend-independent GhostPool leaf proof spec and privacy spec exist.
2. The Plonky3 AIR for the leaf relation is specified and reviewed.
3. The public-input map is frozen and hashed.
4. A concrete hiding PCS/MMCS/FRI/challenger configuration is pinned.
5. RNG, salt, and random-codeword requirements are specified and testably
   enforced.
6. The 2024 audit findings are rechecked against the selected revision, and
   hiding-specific behavior receives review.
7. Relation-level leakage is analyzed separately from proof-system ZK.
8. The manifest/protocol hash binds every security-critical Plonky3 parameter.
9. The verifier fails closed for unknown, non-hiding, unaudited, or partially
   specified Plonky3 configurations.

Until then, the only correct GhostPool status for Plonky3 is
`admission_eligible = false`.
