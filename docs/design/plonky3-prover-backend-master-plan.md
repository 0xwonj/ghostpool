# Plonky3 Prover Backend Master Plan

Date: 2026-05-19

Status: implementation home document. This document defines the high-level
scope, philosophy, architecture direction, and slice workflow for adding a
production-level Plonky3 zero-knowledge prover backend to GhostPool.

## Mission

Build a production-grade GhostPool prover backend on Plonky3 that is suitable
for serious security review and top-tier security conference evaluation.

The backend must optimize for both:

- soundness and zero-knowledge security under a clearly specified threat model;
- prover and verifier performance through a STARK-native design wherever the
  protocol allows it.

This is not a v1 compatibility exercise. Ethereum compatibility must be
preserved where GhostPool depends on Ethereum consensus objects, but
GhostPool-owned cryptographic choices should be redesigned for efficient
STARK proving from the first implementation path.

## Source-Of-Truth Order

When documents overlap, use this order:

1. This document defines the implementation mission, scope, and process.
2. [`ghostpool-leaf-proof-spec.md`](./ghostpool-leaf-proof-spec.md) defines the
   leaf proof statement and the proof/outside-proof boundary.
3. [`ghostpool-zk-privacy-requirements.md`](./ghostpool-zk-privacy-requirements.md)
   defines the privacy claim, allowed leakage, forbidden leakage, and ZK review
   gates.
4. [`plonky3-backend-research-decision.md`](./plonky3-backend-research-decision.md)
   records the current Plonky3 decision and negative evidence to preserve.
5. [`plonky3-backend-architecture.md`](./plonky3-backend-architecture.md) and
   [`plonky3-ghostpool-arithmetization-notes.md`](./plonky3-ghostpool-arithmetization-notes.md)
   guide the backend architecture and AIR decomposition.
6. [`plonky3-suitability-research.md`](./plonky3-suitability-research.md),
   [`plonky3-stark-zk-theory-notes.md`](./plonky3-stark-zk-theory-notes.md),
   [`plonky3-library-security-notes.md`](./plonky3-library-security-notes.md),
   and [`plonky3-critical-review-notes.md`](./plonky3-critical-review-notes.md)
   provide research context and review warnings.
7. [`../protocol-spec.md`](../protocol-spec.md),
   [`phase-3-crypto-statement.md`](./phase-3-crypto-statement.md),
   [`phase-4-proof-backends.md`](./phase-4-proof-backends.md), and
   [`phase-4r-proof-verifier-prover-boundary.md`](./phase-4r-proof-verifier-prover-boundary.md)
   provide current protocol and backend boundary references.

If code, prior plans, and this document conflict, prefer the scope in this
document and update subordinate design notes explicitly.

## Document Roles

The linked documents should not each restate the full implementation strategy.
Use this ownership model:

| Document | Owns | Does not own |
| --- | --- | --- |
| This master plan | Mission, implementation scope, process, source-of-truth order, high-level slice sequence. | Slice-local technical choices. |
| `ghostpool-leaf-proof-spec.md` | Versioned proof relation, public/private boundary, inside-proof versus outside-proof checks. | Plonky3 parameter selection or AIR engineering details. |
| `ghostpool-zk-privacy-requirements.md` | Privacy claim, allowed leakage, forbidden leakage, ZK gates, report/error privacy. | Concrete hash/nullifier primitive selection. |
| `plonky3-backend-research-decision.md` | Current decision record and claim/admission gates. | Long-form architecture or detailed arithmetization notes. |
| `plonky3-backend-architecture.md` | Backend layering, manifest identity, verifier policy, proof envelope, AIR component boundaries. | Full mathematical relation or security proof. |
| `plonky3-ghostpool-arithmetization-notes.md` | Component-level AIR feasibility, cost risks, and ablation hooks. | Overall scope decisions already fixed by this document. |
| `plonky3-suitability-research.md` | Why Plonky3 remains the leading candidate and what can disqualify it. | Implementation sequencing. |
| `plonky3-stark-zk-theory-notes.md` | STARK/FRI zero-knowledge theory obligations. | GhostPool-specific architecture decisions. |
| `plonky3-library-security-notes.md` | Plonky3 component, version, audit, advisory, and allowlist/denylist evidence. | Relation design or primitive selection. |
| `plonky3-critical-review-notes.md` | Adversarial review checklist and known failure modes. | Final design authority. |
| Current protocol and phase documents | Existing GhostPool v1 behavior and backend boundaries. | The production Plonky3 v2 relation where this master plan explicitly overrides GhostPool-owned primitives. |

## Scope

In scope:

- a Plonky3 prover and verifier backend integrated behind GhostPool's existing
  backend abstraction;
- a versioned STARK-friendly GhostPool proof relation for the custom backend;
- STARK-native GhostPool-owned commitment, nullifier, binder, and protocol
  binding suites;
- Ethereum-compatible handling of EIP-1559 transactions, RLP, secp256k1 sender
  recovery, account proofs, MPT, Keccak, nonce, balance, gas, and fee rules;
- manifest-bound Plonky3 parameters, AIR identity, transcript identity,
  public-input schema, hiding configuration, and security level;
- differential correctness against the native/SP1 reference relation where the
  relation semantics overlap;
- ablation-friendly architecture that makes Ethereum-bound costs measurable and
  replaceable in research variants without weakening the production path;
- documentation, tests, review artifacts, and evaluation outputs strong enough
  to support a security-conference submission.

Out of scope for the first production backend:

- admission-time encryption binding;
- a new STARK-friendly verifiable encryption scheme;
- remote proving as a privacy-preserving default;
- preserving GhostPool-owned Keccak/H2C choices merely for v1 wire
  compatibility;
- paper claims that rely on fixture, non-hiding, native, or witness-disclosing
  proof modes as ZK evidence.

## Design Philosophy

### Preserve Ethereum Compatibility Only Where It Matters

Ethereum-bound components stay compatible because GhostPool proves facts about
Ethereum accounts, transactions, signatures, and state proofs. These components
may be expensive in AIR, but they buy real compatibility.

GhostPool-owned components do not get this exception. Commitments, nullifiers,
internal binders, protocol binding hashes, and public-input compression should
be STARK-native unless research finds a concrete security reason otherwise.

### Make ZK An Explicit Engineering Property

Plonky3 is a toolkit, not a privacy claim. Every security-critical choice must
be explicit and manifest-bound:

- field and extension field;
- AIR and constraint-system identity;
- PCS, MMCS, FRI, query, blowup, and grinding parameters;
- hiding, masking, salt, and RNG configuration;
- transcript encoding and domain separation;
- public input ordering and encoding;
- proof report contents and error behavior.

No backend should become `admission_eligible = true` until the exact
configuration has passed a ZK and soundness review.

### Treat Designs As Updatable Research Artifacts

Existing design documents are starting points, not immutable constraints. If a
slice discovers a better relation, primitive, AIR layout, Plonky3 configuration,
manifest shape, or security argument, the team should actively research it
rather than forcing implementation through an older plan.

Design changes are encouraged when they improve soundness, zero knowledge,
performance, reviewability, or code quality. The required discipline is:

- run focused research, including agents where useful;
- compare the new design against the current documented design;
- review the security, privacy, performance, and architecture tradeoffs;
- update the master plan or subordinate design document before implementation
  continues;
- keep rejected designs and reasons visible when they affect later choices.

This process should preserve momentum without treating early documents as
final answers.

### Design For Ablation Without Polluting Production

The production backend should cleanly separate:

- Ethereum compatibility chips;
- GhostPool-native cryptographic chips;
- proof-system infrastructure;
- admission and opening lifecycle policy;
- evaluation-only ablation variants.

This lets the paper measure the cost of Ethereum compatibility and compare
possible STARK-friendly replacements while keeping production semantics clear.
Research variants may replace or stub Ethereum-bound pieces for ablation, but
they must be labeled as non-production evidence.

### Prefer Strong Abstractions Over Compatibility Shims

Use existing backend, manifest, commitment-suite, verifier, and admission
boundaries where they are the right abstraction. Extend or refine them when
needed. Do not add legacy aliases, hidden compatibility modes, or ad hoc
translation layers that obscure which relation and parameter set is being used.

## Target Architecture

The backend should have four layers:

1. **Protocol relation layer**
   - versioned public inputs and witness model;
   - STARK-native GhostPool-owned commitment and nullifier suites;
   - explicit late-opening baseline for ciphertext correctness.

2. **AIR layer**
   - dedicated chips for Ethereum compatibility checks;
   - dedicated chips for GhostPool-native checks;
   - typed buses/lookups/permutation interfaces between chips;
   - stable trace schemas and deterministic trace generation.

3. **Plonky3 proof-system layer**
   - prover configuration;
   - hiding PCS/MMCS/FRI configuration;
   - transcript and challenge derivation;
   - proof serialization and verifier execution.

4. **GhostPool integration layer**
   - prover backend implementation;
   - verifier backend implementation;
   - proof manifest and report binding;
   - admission integration;
   - opening lifecycle and DoS controls.

The architecture should make it easy to run the same corpus through native,
SP1, and Plonky3 paths when the semantics overlap, while preserving the fact
that the Plonky3 relation may use STARK-native GhostPool-owned primitives.

## Cryptographic Scope Decisions

### GhostPool-Owned Primitives

The first implementation path should research and select STARK-friendly
primitives for:

- payload commitments;
- public metadata commitments;
- ciphertext commitments;
- transaction/admission binders;
- nullifier derivation;
- protocol and public-input binding where the value is not Ethereum-consensus
  defined.

Candidates and parameters must be researched per slice. The final choice should
be justified by security assumptions, Plonky3 engineering fit, implementation
maturity, and performance evidence.

### Ethereum-Bound Primitives

The backend should initially preserve Ethereum semantics for:

- EIP-1559 transaction validity;
- RLP canonical encoding;
- secp256k1 ECDSA sender recovery;
- Keccak where Ethereum consensus requires it;
- account proof and MPT semantics;
- nonce, balance, gas, and fee rules.

These should be isolated as expensive compatibility components so the paper can
measure their cost and evaluate hypothetical STARK-friendly alternatives.

### Encryption Binding

Admission-time encryption binding is out of scope for the first backend.

The first backend uses the late-opening baseline:

- the proof binds the hidden payload and public ciphertext commitment;
- admission verifies that ciphertext bytes/header/context match the public
  ciphertext commitment;
- opening verifies authenticated decryption and payload commitment equality;
- DoS resistance comes from proof cost, pool bounds, rate limits, expiry,
  economic policy, invalid-opening states, and builder-safe output.

Admission-time binding may be added later as a stronger mode or comparison
point after separate cryptographic design and review.

## Slice Workflow

Every implementation slice must use this loop:

```text
research agent(s)
  -> slice plan
  -> implementation
  -> review agent(s)
  -> fixes
  -> verification
  -> document update
```

Research agents should answer the slice's cryptographic, Plonky3, performance,
and architecture questions before code is written. Review agents should focus
on soundness, ZK leakage, API quality, test adequacy, and whether the slice
preserves this document's scope.

Slice plans should be specific enough to implement, but they should not freeze
cryptographic or Plonky3 choices before the slice-local research has been done.
If a slice discovers a better architecture or primitive, update this document
or the subordinate design document before continuing.

## Implementation Slices

### Slice 0. Scope And Spec Refresh

Goal: convert the current research documents into an accepted implementation
spec for the STARK-friendly Plonky3 relation.

Outputs:

- final v2 relation boundary;
- public-input schema decision;
- suite-versioning plan;
- list of Ethereum-bound versus GhostPool-owned primitives;
- acceptance criteria for the first end-to-end backend.

### Slice 1. Backend And Manifest Skeleton

Goal: add the Plonky3 backend shape without proving the full relation.

Outputs:

- prover/verifier backend wiring;
- manifest identity schema;
- proof envelope/report schema;
- parameter denylist/allowlist;
- fixture-only smoke tests that cannot be mistaken for ZK evidence.

### Slice 2. STARK-Friendly GhostPool Suites

Goal: design and implement GhostPool-owned commitment, nullifier, and binder
suites for efficient AIR.

Outputs:

- selected primitives and parameters;
- suite registry integration;
- differential tests against the abstract spec;
- migration notes from v1 Keccak-owned choices.

### Slice 3. Plonky3 ZK Configuration

Goal: select the Plonky3 proof-system configuration and prove that the
implementation uses the intended hiding path.

Outputs:

- hiding PCS/MMCS/FRI configuration;
- transcript vectors;
- randomness and salt policy;
- manifest-bound parameter identity;
- ZK review note for the exact configuration.

### Slice 4. AIR Infrastructure

Goal: build reusable trace, chip, bus, lookup, and constraint infrastructure.

Outputs:

- typed trace schemas;
- deterministic trace generator APIs;
- chip composition model;
- constraint tests and negative tests;
- debug tooling that cannot leak witness material into public artifacts.

### Slice 5. Ethereum Compatibility Chips

Goal: implement the expensive but necessary Ethereum-bound relation pieces.

Outputs:

- EIP-1559/RLP checks;
- secp256k1 sender recovery;
- Keccak/MPT/account proof checks;
- gas, fee, nonce, and balance checks;
- ablation hooks for measuring Ethereum compatibility cost.

### Slice 6. GhostPool-Native Chips

Goal: implement the STARK-friendly GhostPool-owned relation pieces.

Outputs:

- commitment chips;
- nullifier chips;
- public metadata and protocol binding chips;
- payload/ciphertext commitment binding for the late-opening baseline;
- tests covering malformed commitments and nullifiers.

### Slice 7. End-To-End Prover And Verifier

Goal: produce and verify complete Plonky3 leaf proofs through GhostPool's
backend boundary.

Outputs:

- full prover path;
- full verifier path;
- admission integration behind explicit policy;
- native/SP1/Plonky3 differential corpus where semantics overlap;
- rejection tests for malformed proofs, manifests, reports, and public inputs.

### Slice 8. ZK, Soundness, And Side-Channel Review

Goal: make the security claim reviewable.

Outputs:

- simulator-style privacy argument or equivalent review artifact;
- soundness parameter worksheet;
- proof length and timing leakage review;
- report/error/log privacy review;
- dependency advisory and audit review;
- independent review checklist.

### Slice 9. Performance And Ablation Evaluation

Goal: generate evidence for speed, cost attribution, and design choices.

Outputs:

- benchmark corpus;
- Ethereum compatibility cost breakdown;
- GhostPool-native suite cost breakdown;
- Mode A late-opening DoS/cost evaluation;
- ablation results clearly labeled as production or non-production evidence.

### Slice 10. Production Hardening And Paper Package

Goal: prepare the backend for production-grade review and publication claims.

Outputs:

- stable commands and artifacts;
- reproducibility package;
- final claim labels;
- known-limitation register;
- security review package;
- paper-ready figures and tables.

## Quality Bar

Every slice must preserve:

- typed APIs instead of bytely ad hoc interfaces;
- deterministic encodings and transcript bytes;
- manifest binding for every security-critical parameter;
- differential tests against reference semantics where possible;
- property, negative, and malformed-input tests for cryptographic boundaries;
- no witness material in public reports, logs, fixtures, or benchmark artifacts;
- clear separation between production code and evaluation-only ablations;
- no compatibility shims that hide relation or suite changes.

The final backend should be understandable to an external cryptographer and an
external systems reviewer. If a design choice cannot be explained, tested, and
bound into the manifest, it is not ready for admission or paper claims.

## Admission And Claim Gate

The Plonky3 backend may be implemented incrementally, but it should not support
a production sender/nonce privacy claim until all of the following hold:

- the exact proof relation is documented;
- the exact Plonky3 configuration is manifest-bound;
- the hiding configuration has been reviewed;
- soundness parameters are justified;
- relation-level leakage matches the privacy spec;
- late-opening DoS controls are implemented and measured;
- verifier robustness is tested against malformed proofs;
- independent review has no unresolved blocking findings.

Until then, label results as implementation, integration, benchmark, or research
evidence, not admission-grade ZK privacy evidence.
