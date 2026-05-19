# Plonky3 Research and Design Plan

Date: 2026-05-19

Status: pre-implementation research planning note. This document records the
research program that produced the Plonky3 design artifacts. The active
implementation home is now
[`plonky3-prover-backend-master-plan.md`](./plonky3-prover-backend-master-plan.md).
Implementation was out of scope for this research phase, but is now controlled
by the master plan.

Primary local references:

- [`plonky3-prover-backend-master-plan.md`](./plonky3-prover-backend-master-plan.md)
- [`phase-4-proof-backends.md`](./phase-4-proof-backends.md)
- [`phase-4b-sp1-risc0-research.md`](./phase-4b-sp1-risc0-research.md)
- [`phase-4r-proof-verifier-prover-boundary.md`](./phase-4r-proof-verifier-prover-boundary.md)
- [`phase-3-crypto-statement.md`](./phase-3-crypto-statement.md)
- [`../rust-architecture.md`](../rust-architecture.md)
- [`../protocol-spec.md`](../protocol-spec.md)

Starting external references to refresh during research:

- [Plonky3 repository](https://github.com/Plonky3/Plonky3)
- [`p3-commit` PCS documentation](https://docs.rs/p3-commit/latest/p3_commit/trait.Pcs.html)
- [`p3-fri` documentation](https://docs.rs/p3-fri/latest/p3_fri/)
- [`p3-merkle-tree` hiding MMCS documentation](https://docs.rs/p3-merkle-tree/latest/p3_merkle_tree/struct.MerkleTreeHidingMmcs.html)
- [Least Authority Plonky3 audit note](https://leastauthority.com/blog/audit-of-plonky3/)
- [A note on adding zero-knowledge to STARKs](https://eprint.iacr.org/2024/1037.pdf)

## Purpose

GhostPool needs an admission-grade proof backend that proves the leaf statement
without exposing the sender, nonce, transaction payload, account proof witness,
signing scalar, or encryption witness to validators. The existing native and
SP1 paths are useful references for the statement and backend boundary, but they
do not by themselves settle the zero-knowledge privacy claim needed for a custom
STARK-family admission backend.

The proposed high-level sequence is sound:

```text
research and theoretical specification
  -> backend-agnostic proof and privacy design
  -> Plonky3-specific suitability research
  -> Plonky3 backend architecture design
  -> implementation in a later phase
```

This document covered the initial research/design phase. Future implementation
work should follow the master plan, using this document only for background on
why the research artifacts exist.

## Scope

In scope:

- backend-agnostic proof statement specification;
- backend-agnostic zero-knowledge and privacy requirements;
- formalization of public inputs, private witnesses, allowed leakage, and
  forbidden leakage;
- Plonky3 suitability research;
- comparison against relevant STARK-family alternatives when needed to justify
  Plonky3 choices;
- architecture design for a future Plonky3 backend boundary;
- manifest, report, proof-envelope, and admission-policy design;
- security-review criteria and evidence requirements before any future
  `admission_eligible = true` claim.

Out of scope:

- writing Plonky3 backend code;
- creating crates or changing APIs;
- producing benchmark numbers from new implementations;
- selecting final production parameters before the relevant security analysis is
  complete;
- enabling admission for any new backend.

The research may still identify implementation constraints, test obligations, or
prototype ideas. Those should be recorded as design requirements or later-phase
work, not executed under this phase.

## Operating Principles

The research should preserve the existing GhostPool boundary:

- admission depends on `LeafVerifier`, `ProofBackendManifest`,
  manifest-derived `protocol_hash`, versioned public inputs, and `ProofReport`;
- validators and mempool code must not receive private witness material;
- native reference checking is a correctness oracle, not a privacy-preserving
  proof system;
- SP1 compressed artifacts are real integration evidence but not GhostPool's
  current admission-grade ZK claim;
- custom backends must fit behind the same manifest-first verifier boundary.

The research should also treat zero-knowledge as a property to justify, not a
label inherited from the word STARK or from the choice of Plonky3. A Plonky3
backend is only a candidate for GhostPool admission if the exact proof-system
configuration, relation, public-input map, transcript, commitment scheme,
randomness requirements, and operational model support the privacy claim.

## Suggested Artifacts

These are recommended durable outputs. They can be split, renamed, or expanded
if the research becomes clearer in a different structure, but the topics should
not be dropped.

```text
docs/design/ghostpool-leaf-proof-spec.md
docs/design/ghostpool-zk-privacy-requirements.md
docs/design/plonky3-suitability-research.md
docs/design/plonky3-backend-architecture.md
```

A final short decision note may also be useful after these documents exist:

```text
docs/design/plonky3-backend-research-decision.md
```

That decision note should summarize whether Plonky3 is suitable, what must still
be reviewed, and what would block implementation.

## Research Flow

### 1. Backend-Agnostic Leaf Proof Specification

Goal: define what the proof must prove independently of Plonky3, SP1, RISC Zero,
or any other backend.

Starting point:

- `ghostpool-statement::NativeChecker` as the executable reference relation;
- `LeafWitness` as the current private witness shape;
- `LeafPublicInputs` as the current v1 public input reference shape;
- SP1 guest input and journal logic as a reference for wrapping the native
  relation inside a proof backend.

Questions to answer:

- What is the exact leaf relation in mathematical or protocol-spec form?
- Which checks are essential to the GhostPool claim and cannot be deferred?
- Which checks are public admission policy checks outside the proof, and which
  must be proven inside the leaf relation?
- Which parts of the native checker are reference-only conveniences rather than
  protocol requirements?
- What are the canonical encodings for every public input, commitment, and
  backend binding field?
- What does `protocol_hash` bind, and what changes must invalidate it?
- Which statement limits are protocol-critical and must be represented in the
  proof backend identity?

Expected output:

- a backend-independent leaf statement;
- a public-input map;
- a private-witness map;
- an explicit list of public checks outside the proof;
- a list of native/SP1 implementation details that should not leak into the
  abstract proof statement.

### 2. Backend-Agnostic ZK and Privacy Requirements

Goal: define the privacy claim before evaluating Plonky3.

Questions to answer:

- What is the exact zero-knowledge notion GhostPool needs: perfect,
  statistical, computational, honest-verifier, Fiat-Shamir transformed, or some
  combination?
- Is statistical zero-knowledge sufficient for the admission claim, and what
  concrete security parameter is required?
- What may the validator learn from public inputs, proof length, verification
  success/failure, timing, repeated submissions, nullifier equality, and public
  metadata?
- What must remain hidden: sender, nonce, signing scalar, transaction payload,
  account state opening, account proof path, encryption witness, and any
  witness-derived intermediate?
- Does the public nullifier introduce linkability beyond intended same-slot
  conflict detection?
- Do commitments reveal length, fee, gas, chain, anchor, or payload-shape
  information that must be documented as allowed leakage?
- What assumptions are required for remote proving, if any remote prover is
  considered later?
- What privacy properties must hold under proof replay, replacement, stale
  anchors, duplicate nullifiers, and malformed submissions?
- Which debug artifacts, reports, traces, logs, fixtures, or benchmark outputs
  could accidentally reveal witness material?

Expected output:

- an allowed-leakage table;
- a forbidden-leakage table;
- a simulator-oriented statement of the ZK target;
- a distinction between proof-system ZK and relation-level leakage;
- a privacy review checklist for later backend designs.

### 3. STARK and FRI ZK Mechanics

Goal: understand the theory required to evaluate a Plonky3 STARK configuration.

Questions to answer:

- How does zero-knowledge get added to FRI-based STARKs?
- Which oracles, trace polynomials, quotient polynomials, and opening queries
  need masking?
- How do FRI query counts, DEEP queries, extension fields, quotient
  decomposition, and batching affect leakage?
- What is the difference between perfect and statistical ZK in the relevant
  Plonky3 configuration?
- Are permutation, lookup, memory, or grand-product-style arguments needed for
  the GhostPool relation, and if so, what additional leakage analysis do they
  require?
- What exact assumptions does the Fiat-Shamir transform add?
- What randomness requirements are needed for witness polynomial randomization
  and hiding commitments?

Expected output:

- a short theory note that maps STARK ZK requirements to GhostPool's expected
  relation shape;
- a list of pitfalls that the Plonky3 architecture must explicitly avoid;
- a parameter-sensitive leakage analysis template.

### 4. Plonky3 Suitability Research

Goal: determine whether Plonky3 can support the proof and privacy specs without
forcing unacceptable protocol or architecture compromises.

Questions to answer:

- Which Plonky3 crates and versions are relevant to a custom AIR/STARK backend?
- What is the supported path for hiding commitments and randomized openings?
- Which Plonky3 components must be configured as hiding, and which are not
  enforced by Rust types?
- What does the Plonky3 audit cover, and what does it not cover for GhostPool's
  privacy claim?
- What proof modes or parameter presets are non-hiding and must be rejected?
- What fields, hashes, MMCSs, FRI parameters, and challenge fields are viable?
- How should RNG and salt parameters be represented and audited?
- What parts of Plonky3 expose proof-system identity that can be pinned in a
  manifest?
- How stable are the APIs and crate versions for a production-facing design?
- What would make Stwo, Winterfell, a zkVM SNARK wrapper, or another backend a
  better fit?

Expected output:

- a Plonky3 component inventory;
- a candidate proving configuration;
- an explicit non-hiding configuration denylist;
- a gap analysis against GhostPool's ZK/privacy requirements;
- a comparison note explaining why Plonky3 remains suitable or should be
  reconsidered.

### 5. Arithmetization Feasibility

Goal: identify whether the GhostPool leaf relation can be represented in a
reasonable Plonky3 AIR while preserving Ethereum-bound semantics and replacing
GhostPool-owned primitives with STARK-friendly suites where the master plan
requires it.

Questions to answer:

- What is the expected AIR decomposition for EIP-1559 transaction decoding,
  signature checks, sender recovery, MPT account proof verification,
  Ethereum-required Keccak, intrinsic gas, fee arithmetic, STARK-friendly
  nullifier derivation, and STARK-friendly commitment checks?
- Which parts are native-field-friendly and which require expensive non-native
  arithmetic?
- Which secp256k1 costs are unavoidable for Ethereum compatibility, and which
  v1 H2C/nullifier costs are GhostPool-owned and should be removed?
- Which Plonky3-native commitment/nullifier candidates should replace
  GhostPool-owned Keccak/H2C choices?
- Which constraints are essential for Ethereum compatibility and which are
  ablation or non-production variants?
- What witness sizes, trace widths, table designs, and lookup/permutation
  arguments are likely?
- Does any arithmetization choice change the public/private boundary?

Expected output:

- an arithmetization risk register;
- a classification of relation components by expected cost and complexity;
- recommended decomposition strategies;
- any protocol-change candidates clearly separated from the current backend
  design.

### 6. Backend Architecture Design

Goal: design how a future Plonky3 backend would fit into GhostPool without
starting implementation.

Questions to answer:

- What should the proof serialization envelope contain?
- What should the verifier reconstruct from versioned public inputs and the
  manifest?
- What Plonky3-specific identity fields must be pinned?
- Is the current `ProgramIdentity::Custom` shape sufficient, or does the manifest
  need a future schema extension for ZK configuration, FRI parameters, PCS/MMCS
  identity, RNG assumptions, audit references, or verifier-key hashes?
- What is the `public_input_map_hash`, and how is it derived?
- What is the `constraint_system_hash`, and what source artifacts define it?
- What privacy profile should `ProofReport` expose?
- How should the architecture fail closed for non-hiding or unknown Plonky3
  configurations?
- How should local proving, remote proving, and witness disclosure be modeled?
- What build boundaries keep Plonky3 prover dependencies out of validator and
  mempool builds?

Expected output:

- a crate-boundary proposal;
- manifest field requirements;
- proof envelope schema;
- verifier report requirements;
- admission policy rules;
- review gates required before any future admission eligibility.

### 7. Evidence, Review, and Decision Criteria

Goal: define what evidence is needed to move from design to implementation in a
later phase.

Questions to answer:

- What theoretical claims must be supported by citations, derivations, or local
  proofs?
- Which claims can be supported by Plonky3 documentation, and which need
  GhostPool-specific analysis?
- What independent review is needed before admission-grade privacy claims?
- Which findings would block Plonky3 implementation?
- Which findings would allow a research spike but not admission eligibility?
- How should uncertainty be represented in the final decision?

Expected output:

- a decision matrix with `suitable`, `suitable with conditions`, `research spike
  only`, and `not suitable` outcomes;
- a list of hard blockers;
- a list of acceptable open questions for implementation-only spikes;
- a list of unacceptable open questions for admission-grade claims.

## Known Necessary Items

These items are already known to be necessary and should remain in the research
unless a later document explicitly supersedes them with evidence.

- The native checker must be treated as the reference for statement correctness.
- Current `LeafPublicInputs`, the Plonky3 versioned public input schema, and
  `LeafWitness` must be mapped explicitly.
- Sender, nonce, signing scalar, transaction payload, account proof material, and
  encryption witness must be treated as private by default.
- Public nullifier, commitments, public metadata commitment, anchor, chain ID,
  protocol version, and `protocol_hash` must be analyzed as allowed leakage, not
  ignored.
- Plonky3 must not be assumed zero-knowledge by default.
- Non-hiding Plonky3 configurations must be rejected for admission-grade claims.
- Hiding PCS/MMCS configuration, salt size, FRI parameters, and RNG requirements
  must be part of the security analysis.
- The Least Authority Plonky3 audit must be scoped carefully; it is useful
  evidence, but it is not by itself a GhostPool privacy proof.
- Relation-level leakage must be analyzed separately from proof-system
  zero-knowledge.
- Remote proving must be treated as witness disclosure unless a specific remote
  model proves otherwise.
- Manifest-derived `protocol_hash` binding must remain the admission anchor.
- The future custom backend must fit behind `LeafVerifier` and
  `ProofBackendManifest`.
- No future `admission_eligible = true` claim should be made without explicit
  ZK/privacy review.

## Discovery Protocol

The research should use an expandable issue log rather than a closed task list.
Each research document should maintain, or link to, a table with:

```text
topic
current hypothesis
evidence
open questions
impact on proof spec
impact on privacy spec
impact on Plonky3 architecture
status
```

When new information is found:

- add a new topic if it does not fit an existing one;
- update the proof spec if the statement changes;
- update the privacy requirements if leakage changes;
- update the Plonky3 architecture if the required configuration or manifest
  binding changes;
- mark assumptions as provisional until backed by source evidence or local
  derivation;
- keep rejected designs with the reason for rejection.

The plan should evolve toward completeness. It should not force researchers to
stay within the initial tracks if a new track is necessary for a correct design.

## Design Completion Criteria

The research and design phase is complete when the following are available:

- a backend-agnostic leaf proof spec;
- a backend-agnostic ZK/privacy requirements spec;
- a Plonky3 suitability document with source-backed findings;
- a Plonky3 backend architecture document;
- a decision note that states whether implementation should proceed;
- a list of unresolved questions and whether each one blocks implementation,
  blocks admission eligibility, or is acceptable for a later spike;
- a handoff to the master implementation plan.

Completion does not require proving that Plonky3 is the final backend. A valid
research outcome may be that Plonky3 is suitable, conditionally suitable, useful
only for a spike, or not suitable for GhostPool's admission-grade privacy claim.
