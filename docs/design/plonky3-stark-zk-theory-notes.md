# Plonky3 STARK Zero-Knowledge Theory Notes

Date: 2026-05-19

Status: STARK/FRI zero-knowledge theory note for the Plonky3 prover backend
master plan. This document owns proof-system ZK obligations. It does not own
GhostPool-specific architecture or primitive selection.

Primary local context:

- [`plonky3-prover-backend-master-plan.md`](./plonky3-prover-backend-master-plan.md)
- [`plonky3-research-design-plan.md`](./plonky3-research-design-plan.md)
- [`phase-4-proof-backends.md`](./phase-4-proof-backends.md)
- [`phase-4r-proof-verifier-prover-boundary.md`](./phase-4r-proof-verifier-prover-boundary.md)
- [`phase-3-crypto-statement.md`](./phase-3-crypto-statement.md)

## Scope

GhostPool's custom STARK-family backend needs more than a validity proof. It
needs a proof-system configuration whose verifier view can be simulated without
the sender, nonce, signing scalar, transaction payload, account proof witness,
encryption witness, or witness-derived intermediate values.

This note focuses on the zero-knowledge theory needed before any Plonky3
admission-grade claim:

- formal zero-knowledge notions and what GhostPool should claim;
- hiding polynomial/vector commitments;
- FRI and DEEP query leakage;
- quotient decomposition and batching;
- Fiat-Shamir transcript obligations;
- statistical versus perfect zero-knowledge;
- permutation, lookup, and grand-product leakage;
- simulator obligations;
- pitfalls from primary and academic sources.

## Source Baseline

The main sources are:

- Goldwasser, Micali, and Rackoff's original formalization of zero knowledge,
  where a proof should convey no additional knowledge beyond statement truth
  ([SIAM J. Comput.](https://epubs.siam.org/doi/10.1137/0218012)).
- The original STARK paper, which separates the clean IOP/STIK model from
  interactive and non-interactive STARK realizations; it states that perfect ZK
  in the IOP model becomes computational ZK after Merkle/hash or random-oracle
  realization ([STARK paper](https://starkware.co/wp-content/uploads/2022/05/STARK-paper.pdf)).
- The FRI paper, which defines the Reed-Solomon proximity test used by STARKs
  ([FRI](https://drops.dagstuhl.de/storage/00lipics/lipics-vol107-icalp2018/LIPIcs.ICALP.2018.14/LIPIcs.ICALP.2018.14.pdf)).
- DEEP-FRI, which improves FRI soundness by asking for polynomial values
  outside the Reed-Solomon evaluation domain ([DEEP-FRI](https://arxiv.org/abs/1903.12243)).
- Haboeck and Al Kindi's note on adding zero knowledge to STARKs, which is the
  most directly relevant warning source for FRI-based STARK ZK; it identifies
  quotient decomposition and FRI-query handling as common sources of mistakes
  ([ePrint 2024/1037](https://eprint.iacr.org/2024/1037.pdf)).
- Plonky3 documentation for PCS, FRI, and hiding MMCS behavior
  ([`Pcs`](https://docs.rs/p3-commit/latest/src/p3_commit/pcs.rs.html),
  [`p3-fri`](https://docs.rs/p3-fri/latest/p3_fri/),
  [`FriParameters`](https://docs.rs/p3-fri/latest/p3_fri/struct.FriParameters.html),
  [`MerkleTreeHidingMmcs`](https://docs.rs/p3-merkle-tree/latest/p3_merkle_tree/struct.MerkleTreeHidingMmcs.html)).
- Least Authority's Plonky3 audit, which explicitly scopes Plonky3 as a toolkit,
  notes non-hiding STARK usage, and calls out parameter, Fiat-Shamir, and
  soundness-calculation issues relevant to any GhostPool security claim
  ([Plonky3 audit](https://leastauthority.com/polygon-plonky3-final-audit-report/)).
- Canetti, Goldreich, and Halevi's random-oracle critique, which is relevant to
  any Fiat-Shamir-based non-interactive claim
  ([Random Oracle Methodology, Revisited](https://arxiv.org/abs/cs/0010019)).

## Formal ZK Target

Let `R(x, w)` be the GhostPool leaf relation:

- `x` is the versioned public input instance plus backend identity, statement
  limits, public-input encoding, and manifest-derived `protocol_hash`;
- `w` is the private leaf witness: sender, nonce, signing scalar, signed
  transaction payload, account proof material, account opening values,
  encryption witness, and all private intermediate traces;
- `pi` is the serialized proof and all verifier-observable metadata;
- `L(x)` is the explicitly allowed leakage, not an informal afterthought.

The zero-knowledge target should be stated as:

```text
For every acceptable public instance x with some witness w such that R(x, w),
there exists a simulator S that, given only x and allowed leakage L(x), outputs
a proof-view distribution indistinguishable from the real prover/verifier view.
```

The verifier view must include:

- serialized proof bytes;
- all commitment roots;
- all opened values;
- all Merkle authentication paths and salts;
- FRI layers and query openings;
- DEEP evaluation values;
- final polynomial data;
- Fiat-Shamir challenges and proof-of-work counters;
- proof size, shape, number of columns, number of rows, and error behavior if
  those are externally observable;
- `ProofReport` fields and timing/logging artifacts if admission exposes them.

### Perfect, Statistical, and Computational ZK

Use these claims precisely:

- **Perfect honest-verifier zero knowledge**: the simulator's transcript
  distribution is identical to the honest prover/verifier transcript. Haboeck and
  Al Kindi prove this for specific FRI/STARK toy and AIR protocols under
  explicit randomization, DEEP-query, FRI-query, and quotient-decomposition
  bounds ([ePrint 2024/1037](https://eprint.iacr.org/2024/1037.pdf)).
- **Statistical zero knowledge**: the two distributions differ by at most a
  negligible statistical distance, for example `2^-lambda_zk`. This may be the
  most realistic admission-grade target if some commitments or sampling choices
  are only statistically hiding.
- **Computational zero knowledge**: indistinguishability relies on bounded
  adversaries and cryptographic assumptions. The STARK paper says Merkle/hash
  realization of a perfect-ZK IOP gives computational ZK, and the non-interactive
  random-oracle realization also gives computational ZK under stronger
  assumptions ([STARK paper](https://starkware.co/wp-content/uploads/2022/05/STARK-paper.pdf)).

GhostPool should not claim "perfect ZK" for the deployed proof unless the claim
covers the whole deployed object: commitments, transcript transform,
serialization, public metadata, implementation parameters, and operational
surface. A safer likely target is:

```text
Computational non-interactive zero knowledge in the random-oracle model, with an
explicit statistical hiding margin for FRI/opening leakage, assuming CSPRNG
quality, hiding MMCS salts, collision-resistant hashes, and a simulator for the
exact manifest-pinned protocol.
```

## Relation-Level Leakage Versus Proof-System Leakage

A proof system can be zero knowledge while the relation still intentionally
reveals information through public inputs. GhostPool must separately classify:

- public nullifier or nullifier index;
- anchor/root and chain ID;
- protocol version and backend `protocol_hash`;
- public metadata commitment;
- proof mode, statement limits, public-input encoding hash;
- proof length and trace-shape commitments if not fixed by the manifest;
- admission success/failure and replacement behavior.

Allowed leakage must be reproducible from `x` alone. If a value depends on the
witness but is exposed as a public input, ZK does not hide it.

## Hiding PCS and MMCS Requirements

FRI-based STARKs commit to polynomial evaluations. In Plonky3, the generic
`Pcs` trait explicitly says a PCS does not necessarily have to be hiding, though
some implementations may be; it also exposes a `ZK` constant that activates
randomization in implementations that support it
([`Pcs`](https://docs.rs/p3-commit/latest/src/p3_commit/pcs.rs.html)).

Plonky3's FRI docs list both `TwoAdicFriPcs` and `HidingFriPcs`. The
documentation for `HidingFriPcs` says both MMCSs must also be hiding and that
this is the user's responsibility, not enforced at compile time
([`p3-fri`](https://docs.rs/p3-fri/latest/p3_fri/)). This is a hard architectural
fact for GhostPool: Rust type-checking alone will not prove that a backend is
hiding.

The Plonky3 hiding Merkle MMCS salts each leaf with random field elements. Its
docs state that `SALT_ELEMS * sizeof(P::Value)` should meet the target security
parameter and that the RNG should be an appropriately seeded CSPRNG
([`MerkleTreeHidingMmcs`](https://docs.rs/p3-merkle-tree/latest/p3_merkle_tree/struct.MerkleTreeHidingMmcs.html)).

Implications:

- Non-hiding PCS/MMCS configurations must be manifest-rejected.
- Hiding must be pinned as concrete component identity, not a prose claim.
- Salt size, digest size, hash, compression function, RNG, and field element
  width must be part of the backend security profile.
- Merkle salts are opened at queried leaves. The simulator must simulate both
  salts and authentication paths consistently with commitments.
- If proof rows/columns vary with witness shape, commitments may hide contents
  but still leak size and structure.

## FRI Query Leakage

FRI is an interactive oracle proof of proximity for Reed-Solomon codes. The FRI
paper emphasizes low verifier complexity and query-based checking, not automatic
zero knowledge for arbitrary committed oracles
([FRI](https://drops.dagstuhl.de/storage/00lipics/lipics-vol107-icalp2018/LIPIcs.ICALP.2018.14/LIPIcs.ICALP.2018.14.pdf)).

In a STARK, verifier queries reveal selected evaluations of committed trace,
quotient, and FRI-folded oracles. Zero knowledge is obtained by proving that the
joint distribution of those opened values is independent of the witness.

Haboeck and Al Kindi model randomized witness polynomials as:

```text
hat_w_i(X) = w_i(X) + v_H(X) * r_i(X)
```

where `r_i` is sampled randomly and `v_H` vanishes on the trace domain. Their
simple protocol requires a randomness degree `h` large enough for the number of
DEEP and FRI queries; for extension-field DEEP queries, one extension query
costs multiple base-field degrees of freedom
([ePrint 2024/1037](https://eprint.iacr.org/2024/1037.pdf)).

The same note explains why a mask polynomial in the batch FRI opening protocol
is crucial: FRI folding also folds the randomizer subspace, causing entropy loss
across layers unless the batch-opening protocol masks the folded openings
([ePrint 2024/1037](https://eprint.iacr.org/2024/1037.pdf)).

GhostPool consequence:

- `num_queries`, extension degree, DEEP query count, and FRI layer count are ZK
  parameters, not just soundness parameters.
- A backend must compute a ZK hiding budget and show that all queried values can
  be simulated without the witness.
- It is not enough to randomize original trace columns if quotient columns,
  batch openings, or FRI foldings reveal witness-dependent values later.

## DEEP Queries

DEEP-FRI samples polynomial values outside the original evaluation domain to
improve soundness
([DEEP-FRI](https://arxiv.org/abs/1903.12243)). In ZK analysis, those
out-of-domain openings are also verifier-observable values that must be masked.

For small-field STARKs, out-of-domain points may live in an extension field.
Haboeck and Al Kindi explicitly account for extension degree in the randomization
bound: an extension-field query can consume several base-field degrees of
randomness ([ePrint 2024/1037](https://eprint.iacr.org/2024/1037.pdf)).

GhostPool consequence:

- Challenge field and extension degree must be manifest-bound.
- DEEP query count must be included in the ZK budget.
- Simulator obligations must include DEEP values at `z` and any shifted points
  such as `g * z` used by the AIR protocol.

## Quotient Decomposition

AIR constraints are usually combined into a quotient identity:

```text
sum_i lambda_i * P_i(trace values, selectors, shifted trace values)
    = q(X) * Z_H(X)
```

To keep degree bounds manageable, STARK implementations decompose `q(X)` into
lower-degree pieces before committing/opening. Haboeck and Al Kindi call quotient
decomposition a source of mistakes in both papers and software implementations
([ePrint 2024/1037](https://eprint.iacr.org/2024/1037.pdf)).

The FFT-style decomposition common in STARKs is especially delicate because the
component polynomials are not independently randomized in the simple way that
canonical or value/Lagrange decompositions can be. The note gives separate
simulator arguments and parameter bounds for different decompositions
([ePrint 2024/1037](https://eprint.iacr.org/2024/1037.pdf)).

GhostPool consequence:

- The exact quotient decomposition is part of the ZK proof, not a local
  implementation detail.
- The `constraint_system_hash` or equivalent backend identity must bind the
  decomposition method, degree bounds, and randomization strategy.
- A future Plonky3 backend must document whether it uses FFT, canonical,
  Lagrange/value, or another decomposition, then provide a simulator argument
  for that exact choice.

## Batching and Linear Combinations

FRI PCS openings often batch many polynomials and many opening claims using
verifier challenges. Batching reduces proof size but changes the verifier view:

- random batching challenges are transcript-derived;
- batched quotients combine trace, quotient, and claimed values;
- masking must cover the batched object, not only each original column;
- challenge order matters because a prover must be committed before seeing the
  challenge it is supposed to be unable to bias.

Haboeck and Al Kindi's batch opening protocol samples an additional mask
polynomial before the batching challenge so the batched DEEP quotients and FRI
queries remain simulatable
([ePrint 2024/1037](https://eprint.iacr.org/2024/1037.pdf)).

GhostPool consequence:

- Every batching challenge must be domain-separated and bound to prior
  commitments.
- The simulator must explain batched openings, not just individual columns.
- The manifest must include batch sizes or make them fixed by public statement
  limits.

## Fiat-Shamir Obligations

GhostPool admission will almost certainly use a non-interactive STARK. That
means the interactive verifier challenges are replaced by transcript hashes.
This is normally justified in the random-oracle model, and random-oracle
instantiation is an assumption, not a theorem about the concrete hash function
([Random Oracle Methodology, Revisited](https://arxiv.org/abs/cs/0010019)).

For GhostPool, Fiat-Shamir must bind:

- backend manifest hash and `protocol_hash`;
- public-input encoding hash;
- statement limits and AIR identity;
- PCS/MMCS identities;
- FRI parameters;
- field and extension-field identities;
- all commitments in order;
- public inputs and allowed public metadata;
- prior challenge outputs before later challenge derivation;
- final polynomial or equivalent terminal FRI data before query indices.

The Plonky3 audit found a Fiat-Shamir issue where `final_poly` needed to be
absorbed before query indices were sampled, and the remediation was to absorb it
before squeezing the query indices
([Plonky3 audit](https://leastauthority.com/polygon-plonky3-final-audit-report/)).
The audit also recommended custom global domain separators for hash functions,
noting this may be something users do by observing a domain separator in the
challenger ([Plonky3 audit](https://leastauthority.com/polygon-plonky3-final-audit-report/)).

GhostPool consequence:

- The transcript layout must be specified and test-vector pinned.
- Domain separation must include GhostPool protocol identity, chain/admission
  domain, backend kind, and proof mode.
- A Fiat-Shamir omission is both a soundness risk and a privacy-review blocker,
  because simulator and extractor arguments depend on the same challenge order.

## Statistical Versus Perfect ZK for GhostPool

The clean IOP can sometimes be perfect honest-verifier zero knowledge. The
deployed proof will likely be computational ZK because commitments and
Fiat-Shamir rely on cryptographic hashes. That does not remove the need for
statistical analysis of query leakage.

Use this split:

- **IOP layer**: prove perfect or statistical honest-verifier ZK for the
  polynomial protocol under explicit query and degree bounds.
- **Commitment layer**: prove that hiding MMCS/PCS commitments do not expose
  unqueried oracle entries beyond a computational or statistical commitment
  assumption.
- **Fiat-Shamir layer**: argue non-interactive security in the random-oracle
  model with a fully specified transcript.
- **Implementation layer**: show no logs, reports, errors, or variable proof
  shape expose witness-dependent data.

Admission-grade wording should name all four layers.

## Permutation, Lookup, and Grand-Product Leakage

GhostPool may need permutation, lookup, or memory/table arguments for:

- range checks;
- byte decomposition;
- Keccak tables;
- secp256k1 arithmetic tables;
- MPT/account proof tables;
- transaction decoding tables;
- memory consistency in a VM-like trace.

These subarguments can introduce leakage not covered by plain trace-column
randomization.

Haboeck and Al Kindi's 2025 revision explicitly calls permutation arguments a
special case: grand-product protocols are incomplete in the sense that a
successful run can reveal witness information, and perfect zero knowledge needs
careful modifications
([ePrint 2024/1037](https://eprint.iacr.org/2024/1037.pdf)). They also warn
that drawing several challenges from a small base field can increase leakage for
statistical ZK.

GhostPool consequence:

- Each lookup/permutation/grand-product construction needs its own ZK proof
  obligation.
- It is not enough to say "the main STARK is ZK" if a lookup argument reveals
  private multiplicities, table indices, running products, or failure positions.
- Public table usage must be distinguished from private table usage. Public
  fixed tables have different leakage than witness-dependent multisets.
- If private transaction bytes, account paths, or signature internals determine
  lookup multiplicities, those multiplicities must be hidden or fixed.

## Simulator Obligations

A GhostPool ZK review should require a simulator for the exact deployed
protocol, not for a nearby academic sketch.

The simulator must produce:

- manifest-bound public inputs and proof metadata;
- hiding commitments indistinguishable from real commitments;
- opened trace values at FRI/DEEP query points;
- opened quotient values;
- batch-opening masks and batched quotient values;
- Merkle salts and authentication paths;
- FRI fold commitments and openings;
- final polynomial data;
- Fiat-Shamir challenges consistent with the transcript;
- proof reports consistent with real verifier output.

The simulator must be given only:

- public inputs;
- public backend manifest;
- allowed leakage;
- the fact that a witness exists.

It must not require:

- transaction plaintext;
- sender key material;
- account proof path;
- encryption witness;
- private trace rows;
- witness-dependent table multiplicities unless they are allowed leakage.

For admission-grade claims, the simulator statement should specify whether it is
honest-verifier, malicious-verifier, random-oracle, quantum-random-oracle, or
another model. STARK deployments commonly rely on public-coin honest-verifier
IOPs plus Fiat-Shamir; GhostPool should not overclaim malicious-verifier ZK
unless separately proven.

## Pitfalls and Failure Modes

### Non-Hiding Plonky3 Configurations

Plonky3 is a toolkit. The audit describes it as building blocks for PIOPs such
as PLONK and STARKs, and references non-hiding STARK protocol usage
([Plonky3 audit](https://leastauthority.com/polygon-plonky3-final-audit-report/)).
Plonky3 does not make every configuration ZK by default.

Admission impact: any backend manifest with non-hiding PCS/MMCS, `ZK = false`,
unknown hiding status, or unreviewed `HidingFriPcs` wiring must be
`admission_eligible = false`.

### Query Count Treated Only as Soundness

FRI query count affects both soundness and leakage. More queries can consume
more randomness. DEEP extension-field openings consume more base-field
randomization budget.

Admission impact: `num_queries` and DEEP query counts must have both a soundness
calculation and a ZK leakage calculation.

### Quotient Pieces Randomized Incorrectly

Randomizing witness columns does not automatically hide decomposed quotient
pieces. FFT-style decomposition is delicate, and canonical/Lagrange
decompositions need their own randomization and simulator logic.

Admission impact: quotient decomposition without a source-backed simulator is a
hard blocker.

### Batching Mask Omitted

Batching many openings without the needed mask can expose witness-dependent
linear combinations after FRI folding.

Admission impact: batch-opening protocol details must be reviewed against
Haboeck and Al Kindi's masking argument.

### Fiat-Shamir Transcript Omission

If a commitment, public input, final polynomial, parameter, or domain separator
is missing from the challenge transcript, the proof may not match the intended
interactive protocol.

Admission impact: transcript layout requires test vectors and independent
review. The Plonky3 audit's `final_poly` finding is direct evidence that this
class is realistic in this codebase family.

### Variable Shape Leakage

Even perfectly hidden field values do not hide trace length, table sizes, proof
length, number of columns, or failure modes.

Admission impact: GhostPool statement limits should make proof shape a function
of public manifest parameters and public inputs only. If payload size, account
path length, or transaction feature use is private, it must be padded or
otherwise classified as allowed leakage.

### RNG and Salt Reuse

Hiding commitments and witness randomization rely on fresh randomness. Salt or
randomizer reuse across proofs can correlate openings and undermine hiding.

Admission impact: prover RNG requirements must be specified. Remote proving
must be treated as witness disclosure unless a separate remote-prover privacy
model is proven.

### Lookup and Grand-Product Incompleteness

Permutation and lookup arguments can leak via grand products, challenge samples,
and private multiplicities.

Admission impact: each such argument needs its own ZK analysis. This is likely
central if GhostPool uses lookup-heavy Keccak, transaction parsing, or elliptic
curve arithmetic.

## Implications for GhostPool

1. Zero knowledge must be a manifest-bound backend property, not a backend kind.
   "Plonky3 STARK" is insufficient. The manifest must bind PCS, MMCS, FRI
   parameters, hiding status, salts, RNG assumptions, transcript domain
   separation, fields, decomposition method, AIR identity, and lookup/permutation
   argument choices.

2. The future backend should fail closed for unknown or non-hiding components.
   Plonky3 docs explicitly place responsibility on the user to ensure both MMCSs
   are hiding for `HidingFriPcs` ([`p3-fri`](https://docs.rs/p3-fri/latest/p3_fri/)).

3. `ProofReport` must not expose private structure. Reports should state
   backend identity, verification success, public soundness/ZK profile IDs, and
   fixed manifest-derived limits, but not witness-derived trace sizes, table
   usage, failing row IDs, or private decoding details.

4. The public-input map must be frozen before the ZK proof is analyzed. The
   simulator receives public inputs, so every public field is allowed leakage by
   definition.

5. Padding is probably required. EIP-1559 transaction decoding, access lists,
   account proof paths, Keccak absorption lengths, and lookup multiplicities can
   create witness-dependent shape unless fixed by public limits.

6. Relation-level privacy and proof-system ZK need separate signoff. For
   example, a public nullifier intentionally leaks same-slot conflicts even if
   the proof is zero knowledge.

7. A Plonky3 backend should initially be marked research-only until the exact
   simulator and parameter analysis exist. The Least Authority audit is useful
   evidence about implementation review, but it is not a GhostPool privacy proof.

## Open Questions

| Topic | Current hypothesis | Evidence | Impact | Status |
| --- | --- | --- | --- | --- |
| ZK claim level | Computational NIZK with statistical hiding margin is the likely deployable claim. | STARK paper separates perfect-ZK IOP from hash/ROM realizations. | Defines admission wording and review target. | Open |
| Plonky3 hiding path | `HidingFriPcs` plus hiding MMCSs may be suitable if fully pinned and reviewed. | Plonky3 docs say both MMCSs must be hiding but user must configure them. | Manifest and verifier policy must reject unknown configs. | Open |
| Query budget | FRI and DEEP query counts must be analyzed for leakage, not just soundness. | Haboeck/Al Kindi bounds include DEEP and FRI queries. | Parameter selection blocker. | Open |
| Quotient decomposition | FFT-style decomposition is risky; canonical or Lagrange/value decomposition may be easier to justify. | ePrint 2024/1037 calls FFT decomposition simulator analysis delicate. | AIR/PCS architecture choice. | Open |
| Lookups/permutations | Lookup-heavy arithmetization may dominate ZK risk. | Grand-product leakage warning in ePrint 2024/1037. | Arithmetization feasibility and review. | Open |
| Proof shape | Trace and table shape may leak transaction/account details. | Relation-specific inference from GhostPool witness shape. | Requires padding or allowed-leakage decision. | Open |
| Fiat-Shamir transcript | Need a GhostPool-specific transcript spec and vectors. | Plonky3 audit found a concrete FS absorption issue. | Admission blocker. | Open |
| Soundness calculator | Proven soundness and conjectured soundness may differ. | Plonky3 docs expose conjectured soundness bits; audit recommends parameter scripts. | Security-profile blocker. | Open |

## Hard Blockers for Admission-Grade Claims

The following block `admission_eligible = true` for a custom Plonky3 backend:

- No formal public/private/allowed-leakage map for the GhostPool leaf relation.
- Any non-hiding PCS/MMCS component in the committed trace, quotient, or FRI
  opening path.
- Hiding PCS/MMCS selected by convention but not pinned in the manifest.
- No explicit salt-size, RNG, and randomizer-degree security calculation.
- No simulator argument for all verifier-visible FRI and DEEP query openings.
- No simulator argument for the exact quotient decomposition.
- Lookup, permutation, or grand-product arguments over private data without
  separate leakage analysis.
- Fiat-Shamir transcript not specified as a stable byte-level protocol with
  domain separation and test vectors.
- Proof shape, trace length, table size, or report fields vary with forbidden
  witness information.
- Plonky3 audit findings or version-specific security assumptions are used as
  a substitute for GhostPool-specific privacy proof.
- Remote proving is treated as private without a separate remote-prover privacy
  model.
- Parameter selection relies only on benchmark or test presets.
- The verifier accepts prover-supplied degree bits, FRI commitment counts,
  backend identity, or other security-critical parameters instead of manifest
  values. The Plonky3 audit found prior issues in this class
  ([Plonky3 audit](https://leastauthority.com/polygon-plonky3-final-audit-report/)).

## Minimum Next Artifacts

Before implementation, produce:

1. `ghostpool-zk-privacy-requirements.md`: allowed leakage, forbidden leakage,
   and exact ZK claim wording.
2. `ghostpool-leaf-proof-spec.md`: public/private relation map and proof-shape
   constraints.
3. `plonky3-suitability-research.md`: concrete Plonky3 crate/component inventory
   with hiding/non-hiding denylist.
4. `plonky3-backend-architecture.md`: manifest fields, transcript layout,
   verifier policy, proof envelope, and report restrictions.
5. A parameter worksheet or script design covering soundness and ZK leakage
   budgets across field size, extension degree, FRI queries, DEEP queries,
   salt size, proof-of-work bits, and quotient decomposition.
