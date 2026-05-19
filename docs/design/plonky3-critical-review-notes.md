# Plonky3 Research Plan Critical Review Notes

Date: 2026-05-19

Status: adversarial research review for the Plonky3 prover backend master plan.
This note owns failure modes and review pressure tests. It is not final design
authority.

## Review Position

The master plan is acceptable as an implementation home document, but any future
Plonky3 backend should still be easy to reject if it cannot substantiate its
zero-knowledge, soundness, manifest-binding, and suite-security claims. The
research plan correctly says that Plonky3 must not be assumed zero-knowledge by
default and that non-hiding configurations must be rejected
([plan](./plonky3-research-design-plan.md#known-necessary-items)). This review
keeps those cautions operational as implementation proceeds slice by slice.

The main risk is that a future report could say "Plonky3 STARK backend" and
"zero knowledge" while relying on a configuration, manifest, benchmark, or
remote prover workflow that leaks exactly the witness material GhostPool is
trying to hide. GhostPool's active protocol claim is narrow but strong: the
validator must not learn sender or nonce, while public leakage is explicitly
bounded ([protocol spec](../protocol-spec.md#1-scope)). That claim depends on
client-side witness generation, proof soundness, and a strict provider split
([protocol spec](../protocol-spec.md#32-provider-split)), not on proof-system
branding.

## Evidence Base

Local evidence reviewed:

- Plonky3 master plan:
  [prover backend master plan](./plonky3-prover-backend-master-plan.md).
- Plonky3 plan: [research/design plan](./plonky3-research-design-plan.md).
- Existing proof boundary: [Phase 4 proof backends](./phase-4-proof-backends.md)
  and [Phase 4B SP1/RISC Zero research](./phase-4b-sp1-risc0-research.md).
- Active privacy claim and provider split: [protocol spec](../protocol-spec.md).
- Native relation and private witness shape: [Phase 3 statement
  design](./phase-3-crypto-statement.md).
- Current manifest/report surface:
  [`manifest/types.rs`](../../crates/proof-types/src/manifest/types.rs),
  [`manifest/validation.rs`](../../crates/proof-types/src/manifest/validation.rs),
  and [`verifier/report.rs`](../../crates/verifier/src/report.rs).

External evidence reviewed:

- Plonky3 describes itself as a toolkit for polynomial IOP components, not as a
  turnkey GhostPool-compatible ZK proof system
  ([Plonky3 repository](https://github.com/Plonky3/Plonky3)).
- The Plonky3 README currently notes that a verifier may panic on some invalid
  proofs ([Plonky3 known issues](https://github.com/Plonky3/Plonky3#known-issues)).
- `p3-commit::Pcs` has a `ZK` associated constant, and its docs say a PCS is not
  necessarily hiding
  ([docs.rs](https://docs.rs/p3-commit/latest/p3_commit/trait.Pcs.html)).
- `p3-fri::HidingFriPcs` requires hiding MMCSs, but the docs say that is not
  compile-time enforced
  ([docs.rs](https://docs.rs/p3-fri/latest/p3_fri/)).
- `MerkleTreeHidingMmcs` openings include salts
  ([docs.rs](https://docs.rs/p3-merkle-tree/latest/p3_merkle_tree/struct.MerkleTreeHidingMmcs.html)).
- Least Authority characterized the audited Plonky3 code as a non-hiding STARK
  protocol and explicitly did not reason about zero-knowledge security for that
  code path
  ([audit note](https://leastauthority.com/blog/audit-of-plonky3/),
  [audit report](https://leastauthority.com/polygon-plonky3-final-audit-report/)).
- The same audit reported partially resolved issues around Fiat-Shamir
  initialization, missing input checks, FRI verifier robustness, verifier panics,
  and soundness-parameter tooling
  ([audit report](https://leastauthority.com/polygon-plonky3-final-audit-report/)).
- A 2026 advisory covers a `p3-symmetric` sponge collision issue affecting
  versions up to `0.5.2`, with no solution listed in that advisory at the time
  it was generated
  ([GHSA-3g92-f9ch-qjcm mirror](https://advisories.gitlab.com/cargo/p3-symmetric/GHSA-3g92-f9ch-qjcm/)).
- The Plonky3 recursion project describes itself as active development,
  unaudited, and not production-ready
  ([recursion book](https://plonky3.github.io/Plonky3-recursion/introduction.html)).
- Habock and Al Kindi's note on adding zero-knowledge to STARKs emphasizes that
  FRI/STARK ZK treatment is subtle and commonly oversimplified
  ([IACR ePrint 2024/1037](https://eprint.iacr.org/2024/1037.pdf)).

## Blocking Concerns

| Area | Critical concern | Recommendation | Evidence that would resolve it |
| --- | --- | --- | --- |
| Privacy claim | The plan asks for a simulator-oriented ZK statement, but does not define a concrete privacy game or adversary. "Sender and nonce hidden from admission validators" is insufficient unless it specifies adaptive submissions, repeated nullifiers, stale anchors, replacement attempts, proof replay, verifier timing, and report/log side channels. | Add a formal privacy target before Plonky3 suitability work: adversary controls validators, sees all public inputs, proof bytes, reports, timing buckets, duplicate/replacement outcomes, and may submit chosen malformed proofs. Separate validator privacy, witness-provider privacy, remote-prover privacy, and post-decryption privacy. | A written game or simulator definition with an allowed-leakage function matching [protocol spec Section 1](../protocol-spec.md#1-scope), plus negative examples showing what the claim excludes. |
| Relation-level leakage | The plan lists public nullifier and metadata as allowed leakage, but does not require a proof that `tx_commit`, `public_meta_commitment`, ciphertext length, proof length, trace shape, table use, or failure mode does not encode sender/nonce classes. | Require a leakage budget table where every public field and every non-field artifact is either deterministic from allowed public data or explicitly classified as forbidden. Include proof length and verifier error class. | A table mapping the versioned public inputs, `ProofReport`, logs, artifacts, and harness outputs to allowed leakage, with test vectors showing that private-only changes do not alter public/report fields except through the intended nullifier relation. |
| Plonky3 ZK assumption | The plan says Plonky3 is not automatically ZK, but it does not define what configuration is sufficient. Plonky3 exposes both non-hiding and hiding components; docs say hiding dependencies may be the user's responsibility rather than type-enforced. | Treat "Plonky3 backend" as meaningless unless the manifest pins the exact PCS, MMCS, FRI parameters, `ZK` mode, salt size, randomness source, challenger, field/extension field, hash/compression functions, query counts, and quotient decomposition. | A Plonky3 configuration proof showing every committed witness polynomial, quotient polynomial, lookup/permutation artifact, and opening is masked under the selected parameters, cross-checked against `p3-commit`, `p3-fri`, and `MerkleTreeHidingMmcs` APIs. |
| Audit scope | The plan cites the Least Authority audit, but that audit is evidence against blindly trusting the current path: it reviewed a non-hiding protocol and did not reason about ZK security. Several robustness and parameter issues were only partially resolved. | Make "audit supports implementation quality, not GhostPool privacy" a hard rule. Require a new review for the exact hiding configuration and GhostPool AIR before `admission_eligible = true`. | A scoped independent review of the exact GhostPool Plonky3 commit, including hiding configuration, transcript domain separation, parameter sanity, malformed proof behavior, and relation-specific leakage. |
| Manifest expressiveness | Current `ProgramIdentity::Custom` only pins `proof_system_id`, `circuit_id`, `constraint_system_hash`, `public_input_map_hash`, and `curve_or_field_id` ([types](../../crates/proof-types/src/manifest/types.rs)). That is too coarse for Plonky3 because privacy depends on subcomponent choices that are not captured. | Define a Plonky3-specific identity schema, even if represented as custom bytes initially. It must bind crate versions, git revision, feature set, PCS/MMCS identity, hiding mode, salt length, FRI params, challenge field, hash/challenger params, AIR source hash, witness encoding, and parameter-generation scripts. | Golden manifest vectors proving every privacy-relevant Plonky3 parameter changes `protocol_manifest_hash()`, plus review showing no security-critical field is only in human-readable `assumptions`. |
| Security boolean | `SecurityProfile.zero_knowledge` is a single boolean and `PrivacyProfile` collapses remote proving to a boolean ([report](../../crates/verifier/src/report.rs)). A boolean cannot distinguish proof-system ZK, relation leakage, remote witness disclosure, HVZK versus Fiat-Shamir ZK, or statistical security level. | Replace future Plonky3 report semantics with structured fields: ZK notion, security bits, hiding config ID, remote witness disclosure class, audit status, relation-leakage profile, and simulator/evidence references. Keep the boolean only as a fail-closed admission gate. | A report schema where reviewers can tell why `zero_knowledge=true` is justified and what it does not cover. |
| Remote prover | The plan says remote proving is witness disclosure unless proven otherwise, but this is not enough. The private witness includes signing scalar or equivalent nullifier witness in the native statement design ([Phase 3](./phase-3-crypto-statement.md#private-witness)). A remote prover seeing that material can deanonymize and potentially endanger keys. | For admission-grade privacy, require `RemoteProverProfile::LocalOnly` unless a separate MPC/TEE/threshold proving design is reviewed. If remote proving is allowed for public/synthetic workloads, mark artifacts non-privacy evidence. | A threat model for every prover mode showing who sees `LeafWitness`, signing scalar equivalents, transaction bytes, account proof, payload opening, and encryption witness. For production claims, evidence that real secrets never leave the client trust boundary. |
| Arithmetization feasibility | The plan lists expensive components, but it does not force an early falsification of the hardest pieces: secp256k1 scalar multiplication/recovery, Keccak/Ethereum RLP/MPT, EIP-1559 validity, and account-proof semantics. A backend can be "ZK" and still not prove the intended Ethereum statement. | Add a pre-implementation feasibility dossier that decomposes each relation component into AIR tables, non-native arithmetic, lookup/permutation arguments, and expected trace dimensions. Identify any protocol changes required to make the relation practical. | Native-to-AIR equivalence tests or formal constraints for each Phase 3 check; cost estimates for worst-case statement limits; and a proof that no cost optimization changes the public/private boundary. |
| Hash and suite boundary | Current v1 public commitments are Keccak wire commitments ([protocol spec](../protocol-spec.md#7-commitments)), but the master plan now makes GhostPool-owned commitments, nullifiers, binders, and internal protocol binding STARK-friendly production targets. The risk is accidentally keeping v1 Keccak/H2C cost where it buys no Ethereum compatibility, or accidentally replacing Ethereum-required Keccak where compatibility depends on it. | Require an explicit hash-boundary document: Ethereum-required Keccak remains; GhostPool-owned suites are selected, reviewed, manifest-bound, and STARK-friendly; v1 Keccak/H2C remains only as reference, migration, or ablation evidence. | Constraint-level evidence that Ethereum-bound digests match Ethereum semantics, while payload, ciphertext, public metadata, nullifier, `tx_commit`, and protocol/public-input binders match the selected GhostPool-owned suites exactly. |
| Transcript binding | Least Authority found Fiat-Shamir initialization and FRI challenge absorption issues in Plonky3. GhostPool's plan mentions transcript requirements but does not define transcript bytes. | Specify the exact transcript schedule and domain separation before implementation: manifest hash, statement ID, public input hash, commitments, FRI params, all oracle commitments, and all challenge points. | A transcript spec with golden challenge vectors and negative tests showing that reordered, omitted, substituted, or proof-carried parameters are rejected. |
| Verifier robustness | Plonky3's README currently warns about verifier panics on invalid proofs. Admission validators accept attacker-controlled proof bytes, so panic/DoS behavior is a consensus-adjacent security issue, not just code quality. | Require panic-free malformed-proof handling as a hard admission blocker. Wrap Plonky3 calls only after proving no reachable invalid-proof path panics under fuzzing and differential tests. | Coverage-guided fuzzing results for proof parsing and verification, panic-to-error guarantees, max allocation limits, and tests for all previously audited malformed-proof classes. |
| Dependency freshness | The plan does not require a vulnerability/advisory gate. The 2026 `p3-symmetric` advisory shows that Plonky3 component security can change under the researcher's feet. | Pin exact versions and git revisions, run `cargo audit`/advisory checks in the research evidence, and treat unresolved cryptographic advisories in selected components as blockers unless a written non-applicability proof exists. | Dependency lockfile, advisory report, affected-code reachability analysis, and a version policy for updating manifest identities when any cryptographic crate changes. |
| Recursive proof assumption | The plan may be tempted to use recursion for proof-size or aggregation, but Plonky3 recursion is explicitly active, unaudited, and not production-ready. | Keep recursion out of admission-grade claims until separately audited. If used for benchmarks, mark it as experimental and non-admission evidence. | Independent audit of the recursion stack plus manifest fields binding recursive verifier identity, public-input packing, MMCS private data handling, and aggregation soundness. |
| Comparison baseline | The plan asks whether Stwo, Winterfell, zkVM wrappers, or another backend is better, but lacks criteria. Without criteria, Plonky3 remains "leading candidate" by inertia. | Define a comparison matrix before suitability conclusion: ZK support, hiding enforcement, audit status, verifier robustness, Ethereum primitive cost, proof size, local proving cost, recursion maturity, implementation complexity, and paper-evidence credibility. | A source-backed decision matrix where Plonky3 wins or loses against at least SP1 PLONK/Groth16, RISC Zero succinct/Groth16, Stwo, Winterfell, and one custom SNARK path. |
| Paper claim risk | The plan's completion criteria could produce a decision note that sounds stronger than the evidence. GhostPool's evidence contract already warns not to claim production-admission ZK proof completion yet ([evidence contract](../evidence-contract.md)). | Add mandatory paper-claim labels: `reference correctness`, `integration proof`, `non-ZK benchmark`, `ZK proof-system evidence`, `admission-grade privacy evidence`. Do not let fixture/native/SP1 compressed/custom non-hiding evidence support privacy claims. | A claim-to-artifact matrix in the paper bundle showing which artifact supports each claim and which claims are explicitly unsupported. |
| Evaluation gaps | The plan excludes benchmark numbers from this phase, which is fine, but it does not define what later measurements must include to prevent cherry-picking. | Define evaluation requirements now: statement size distribution, proof size, proving time, verification time, memory, witness fetch time excluded/included variants, malformed proof rejection cost, replacement attack cost, and privacy-preserving artifact redaction. | A benchmark protocol with fixed machines/configs, input corpus definitions, public/private artifact classes, and reproducibility scripts. |

## Required Design Tightening

1. Add a hard-blocker section to the plan. A future Plonky3 implementation must
   not proceed beyond a spike if any of these remain unresolved: hiding
   configuration proof, transcript spec, manifest schema, remote prover model,
   verifier panic handling, dependency advisory status, and AIR feasibility for
   the full Phase 3 relation.

2. Replace "candidate proving configuration" with "candidate configuration plus
   falsification tests." For each selected Plonky3 component, define the nearest
   non-hiding or misconfigured variant and require a test or review argument
   showing GhostPool would reject it.

3. Expand `ProgramIdentity::Custom` for Plonky3 before implementation. The
   current generic custom identity is adequate for a placeholder, but not for a
   privacy-sensitive STARK backend whose security depends on FRI, PCS, MMCS,
   field, challenger, hash, salt, and quotient-decomposition choices.

4. Treat `ProofReport` as a privacy-sensitive artifact. `verification_time`,
   warnings, proof size, backend error classes, and remote-prover disclosure can
   become side channels or paper-claim confusion if they are not standardized.

5. Require local-only real-witness proving for any admission-grade claim.
   Remote proving can remain an engineering option for public/synthetic fixtures,
   but it should be explicitly non-evidence for sender/nonce privacy unless a
   separate remote-private proving design exists.

6. Add a negative evidence section. The research output should preserve reasons
   Plonky3 might be unsuitable: direct secp256k1 cost, Keccak/MPT trace size,
   lack of type-enforced hiding, unaudited recursion, verifier robustness, and
   dependency advisory exposure.

## Evidence Checklist for Closing This Review

- A simulator-oriented GhostPool privacy definition with allowed leakage.
- A Plonky3 ZK mechanics note covering masking of trace, quotient, lookup,
  permutation, and opening data.
- A source-backed Plonky3 component inventory at exact versions and git
  revisions.
- A Plonky3-specific manifest schema and canonical hash vectors.
- A transcript schedule with challenge golden vectors.
- A malformed-proof fuzzing and panic-resistance report.
- An AIR feasibility dossier for the entire Phase 3 relation.
- A dependency advisory and audit-scope report.
- A remote-prover threat model that classifies every artifact and secret.
- A comparison matrix with explicit decision criteria and rejected alternatives.
- A paper-claim matrix that prevents non-ZK, remote-disclosed, fixture, or
  benchmark-only artifacts from supporting privacy claims.

## Bottom Line

The plan is directionally conservative, but it still permits a path where
"Plonky3" becomes a narrative substitute for a reviewed zero-knowledge
configuration. For GhostPool, that would be a security failure. The next design
iteration should make the Plonky3 path easy to reject unless it can prove the
exact relation, leakage boundary, hiding configuration, transcript binding,
manifest identity, and prover trust model required by the protocol claim.
