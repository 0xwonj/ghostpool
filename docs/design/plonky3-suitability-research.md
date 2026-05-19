# Plonky3 Suitability Research for GhostPool

Date: 2026-05-19

Status: suitability artifact for the Plonky3 prover backend master plan. This
document owns the case for Plonky3 as the leading candidate and the conditions
that could disqualify it. It does not own implementation sequencing or detailed
AIR design.

Primary local inputs:

- [`plonky3-prover-backend-master-plan.md`](./plonky3-prover-backend-master-plan.md)
- [`plonky3-research-design-plan.md`](./plonky3-research-design-plan.md)
- [`ghostpool-leaf-proof-spec.md`](./ghostpool-leaf-proof-spec.md)
- [`ghostpool-zk-privacy-requirements.md`](./ghostpool-zk-privacy-requirements.md)
- [`plonky3-stark-zk-theory-notes.md`](./plonky3-stark-zk-theory-notes.md)
- [`plonky3-library-security-notes.md`](./plonky3-library-security-notes.md)
- [`plonky3-ghostpool-arithmetization-notes.md`](./plonky3-ghostpool-arithmetization-notes.md)
- [`plonky3-critical-review-notes.md`](./plonky3-critical-review-notes.md)

External sources:

- [Plonky3 repository](https://github.com/Plonky3/Plonky3)
- [`p3-commit::Pcs`](https://docs.rs/p3-commit/latest/p3_commit/trait.Pcs.html)
- [`p3-fri`](https://docs.rs/p3-fri/latest/p3_fri/)
- [`MerkleTreeHidingMmcs`](https://docs.rs/p3-merkle-tree/latest/p3_merkle_tree/struct.MerkleTreeHidingMmcs.html)
- [Least Authority Plonky3 audit report](https://leastauthority.com/polygon-plonky3-final-audit-report/)
- [A note on adding zero-knowledge to STARKs](https://eprint.iacr.org/2024/1037.pdf)
- [GHSA-3g92-f9ch-qjcm / p3-symmetric advisory](https://test.osv.dev/vulnerability/GHSA-3g92-f9ch-qjcm)

## Current Verdict

Plonky3 is a plausible leading research candidate for a custom GhostPool STARK
backend, but it is not sufficient as a privacy guarantee by itself.

The correct status is:

```text
Suitable for continued research and architecture design with strict conditions.
Not admission-eligible by library choice alone.
Not ready for an admission-grade GhostPool ZK claim.
```

The main reason is that Plonky3 is a toolkit. It exposes components that can be
assembled into hiding or non-hiding configurations. GhostPool privacy depends on
the exact PCS, MMCS, FRI parameters, quotient decomposition, transcript,
randomness, AIR, public-input map, and operational prover model.

## Evidence Summary

| Evidence | Finding | GhostPool implication |
| --- | --- | --- |
| Plonky3 README | Plonky3 describes itself as a toolkit of primitives for polynomial IOPs and STARK-based zkVMs, not a single turnkey proof system. It also lists a known issue where the verifier might panic on some invalid proofs. | GhostPool must define and pin its own proof system configuration, and malformed proof handling is a review gate. |
| `p3-commit::Pcs` | The trait has a `ZK` associated constant, and `commit` randomizes evaluations when ZK is enabled. Preprocessed columns can be committed without randomization. | ZK mode exists but must be verified for every witness-dependent oracle. Preprocessed columns must be public and witness-independent. |
| `p3-fri` | `HidingFriPcs` exists, but docs state both MMCSs must also be hiding and this is the user's responsibility, not compile-time enforced. | `HidingFriPcs` is necessary but not sufficient. GhostPool must reject misconfigured MMCS choices. |
| `MerkleTreeHidingMmcs` | Hiding Merkle leaves use random salts; `SALT_ELEMS * sizeof(value)` should meet the security target, and RNG should be CSPRNG-backed. | Salt size, field width, RNG type, entropy source, and salt reuse policy must be manifest-bound and reviewed. |
| Least Authority audit | The audited Plonky3 code path was non-hiding, and the auditors did not reason about zero-knowledge security for it. The report recommends follow-up audit after adding hiding properties. | The audit is useful background but cannot justify a GhostPool ZK privacy claim. |
| STARK ZK note | Adding ZK to FRI/STARK protocols is subtle; quotient decomposition, FRI query leakage, masking, and permutation arguments are specific risk areas. | GhostPool needs a simulator-style proof for the exact Plonky3 configuration and AIR, not a generic "STARKs are ZK" statement. |
| 2026 p3-symmetric advisory | `PaddingFreeSponge` was not collision resistant for variable-length inputs under affected versions/usages; fixed/mitigated behavior requires careful padding choices. | Dependency/advisory checks and reachability analysis are part of backend identity and review. |

## Candidate Configuration Shape

This is not a final parameter selection. It is the minimum shape a candidate
Plonky3 configuration must have before it can be seriously reviewed:

- exact Plonky3 source revision or crate-version set;
- exact Cargo feature set and lockfile identity;
- base field and extension/challenge field;
- DFT and domain configuration;
- `HidingFriPcs` or reviewed equivalent with `Pcs::ZK = true`;
- hiding MMCS for every witness-dependent trace, quotient, permutation, lookup,
  and FRI commitment;
- salt size computed against GhostPool's target security parameter;
- approved CSPRNG and entropy source;
- random-codeword count and randomization degree justified by FRI/DEEP query
  counts and quotient decomposition;
- transcript/challenger hash and domain separators;
- FRI parameters, query count, blowup, cap height, and proof-of-work/grinding
  settings;
- quotient decomposition method;
- lookup, permutation, memory, and table arguments, if used;
- public and preprocessed columns classified as public and witness-independent;
- public-input map hash;
- constraint-system hash and AIR source hash;
- proof serialization format;
- verifier implementation identity;
- audit and advisory status.

All of these must change the manifest/protocol binding or be hashed into a
canonical Plonky3 configuration identity.

## Denylist

The following configurations are unsuitable for admission-grade GhostPool
privacy:

- plain `TwoAdicFriPcs` or any PCS with `Pcs::ZK = false`;
- `HidingFriPcs` with a non-hiding trace MMCS or non-hiding FRI MMCS;
- plain Merkle MMCS for witness-dependent oracles;
- salt size below the target privacy parameter;
- deterministic fixture RNGs, fixed seeds, replayed RNG state, or unreviewed
  RNGs;
- random-codeword count or quotient decomposition not justified by a ZK leakage
  analysis;
- preprocessed columns derived from private witness material;
- private lookup/permutation arguments without a separate ZK analysis;
- proof shape or error class depending on sender, nonce, private transaction
  shape, account proof path, or encryption witness;
- verifier paths that trust proof-carried security parameters;
- remote proving modes that receive real witness material but are labeled
  privacy-preserving for sender/nonce;
- manifests that cite the existing non-hiding Plonky3 audit as sufficient ZK
  evidence.

## GhostPool Fit

Plonky3's strengths:

- low-level custom AIR flexibility;
- active STARK/PIOP component ecosystem;
- explicit hiding PCS/MMCS hooks;
- support for multiple fields, hashes, and STARK configurations;
- source-level access suitable for a pinned verifier and independent review.

Plonky3's risks:

- hiding is a configuration property, not a default type-level guarantee;
- the current public audit does not cover GhostPool's required hiding path;
- invalid-proof panic behavior is a validator-admission concern;
- GhostPool v1 is dominated by expensive non-native Ethereum primitives;
- current GhostPool manifest shape is too coarse to inspect all Plonky3 privacy
  parameters directly;
- dependency security can change, as shown by the p3-symmetric advisory.

## Arithmetization Fit

The production Plonky3 backend should not be a direct v1 compatibility backend.
It should preserve Ethereum-bound semantics while replacing GhostPool-owned
commitments, nullifiers, binders, and internal protocol bindings with
STARK-friendly suites.

The production backend still needs AIR components for:

- public input loading and protocol binding;
- EIP-1559/RLP parsing;
- ECDSA verification or recovery;
- Ethereum-required Keccak;
- Ethereum MPT account proof verification;
- gas, fee, and U256 solvency arithmetic;
- STARK-friendly GhostPool-owned commitment and binder suites;
- STARK-friendly GhostPool-owned nullifier suite;
- late-opening ciphertext commitment binding.

The gas/fee arithmetic is relatively friendly. The likely blockers are
secp256k1, Ethereum Keccak/MPT, proof-system ZK configuration, and the design of
reviewed GhostPool-owned STARK-friendly suites. The v1 Keccak/H2C/encryption
relation should remain a cost baseline and ablation reference, not the
production target.

### Encryption Binding Comparison

The research should compare two encryption-binding designs rather than require
the stronger one by default.

| Design | Admission ciphertext correctness | Expected STARK cost | DoS/liveness strength | Crypto novelty |
| --- | --- | --- | --- | --- |
| Late-opening baseline | No. Admission binds ciphertext bytes publicly and later opening checks payload commitment. | Lower. Removes ECIES ECDH, HKDF-SHA256, and ChaCha20-Poly1305 from the leaf proof. | Medium and policy-dependent. Valid-proof/garbage-ciphertext submissions become late failures. | Low; can keep existing encryption. |
| Existing ECIES binding in proof | Yes. Admission proves ciphertext encrypts the hidden payload. | Very high. Adds secp256k1 ECDH, HKDF-SHA256, ChaCha20-Poly1305, and transcript constraints. | High. Garbage ciphertext is rejected at proof verification. | Low; uses existing suite. |
| STARK-friendly verifiable encryption | Yes, if designed and reviewed. | Potentially medium, but unknown. | High, if the scheme is sound and authenticated. | High; this is future cryptographic design work. |

The expected cost reduction for the baseline is material because it removes one
of the largest non-Ethereum-owned components from the admission proof. Exact
savings should be measured in a later implementation/evaluation phase; this
research should only claim the direction and source of the reduction.

## Alternative Baseline

The comparison is not final, but the decision criteria are now clear:

| Candidate | Why consider it | Main privacy/design issue |
| --- | --- | --- |
| Plonky3 custom STARK | Flexible custom AIR and hiding PCS path. | Hiding must be manually configured, audited, and manifest-bound. |
| SP1/RISC Zero SNARK-wrapped modes | Existing Rust statement can be reused more directly. | Core/compressed modes are not GhostPool admission privacy evidence; SNARK wrappers add setup/wrapper assumptions and remote-prover concerns. |
| Winterfell-style STARK | Mature general-purpose STARK lineage. | Needs current review of ZK/hiding support, API maturity, and fit for GhostPool's Ethereum-heavy relation. |
| Stwo/Circle STARK path | Promising next-generation STARK performance. | Requires separate maturity, hiding, audit, and custom AIR analysis before it can replace Plonky3 as leading candidate. |
| Custom SNARK/circuit stack | May be better for some elliptic-curve/hash gadgets. | Higher circuit engineering cost, different setup assumptions, and separate verifier architecture. |

Plonky3 remains the leading candidate only if the next design pass can produce a
pinned hiding configuration and credible feasibility plan. Otherwise, the
comparison should be reopened.

## Admission Blockers

Plonky3 cannot be marked `admission_eligible = true` until all of the following
have evidence:

- backend-agnostic proof spec and privacy spec are complete;
- exact Plonky3 configuration identity is pinned;
- all witness-dependent commitments are hiding;
- ZK leakage budget covers FRI, DEEP, quotient decomposition, batching, lookup,
  and permutation arguments;
- transcript schedule is byte-specified and domain-separated;
- verifier is panic-free for malformed attacker-controlled proofs;
- dependency advisory status is clean or non-applicability is documented;
- Ethereum-bound arithmetization is feasible under GhostPool statement limits;
- selected STARK-friendly GhostPool-owned commitment and nullifier suites are
  reviewed;
- late-opening DoS controls are implemented and measured;
- independent review covers the GhostPool AIR and hiding configuration;
- remote proving model does not contradict the privacy claim.
