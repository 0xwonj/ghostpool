# Plonky3 Backend Research Decision

Date: 2026-05-19

Status: decision record for the Plonky3 prover backend master plan. This
document owns the current go/no-go decision, claim labels, and admission gates.
It does not own detailed architecture, AIR decomposition, or slice sequencing.

Inputs:

- [`plonky3-prover-backend-master-plan.md`](./plonky3-prover-backend-master-plan.md)
- [`ghostpool-leaf-proof-spec.md`](./ghostpool-leaf-proof-spec.md)
- [`ghostpool-zk-privacy-requirements.md`](./ghostpool-zk-privacy-requirements.md)
- [`plonky3-suitability-research.md`](./plonky3-suitability-research.md)
- [`plonky3-backend-architecture.md`](./plonky3-backend-architecture.md)
- [`plonky3-stark-zk-theory-notes.md`](./plonky3-stark-zk-theory-notes.md)
- [`plonky3-library-security-notes.md`](./plonky3-library-security-notes.md)
- [`plonky3-ghostpool-arithmetization-notes.md`](./plonky3-ghostpool-arithmetization-notes.md)
- [`plonky3-critical-review-notes.md`](./plonky3-critical-review-notes.md)

## Decision

Proceed with a production-oriented Plonky3 backend implementation under the
master plan.

The implementation target is not a direct v1 compatibility backend. It is a
versioned Plonky3 relation that:

- preserves Ethereum compatibility for EIP-1559, RLP, secp256k1 authorization,
  Keccak where Ethereum consensus requires it, MPT/account proofs, gas, fees,
  nonce, and balance checks;
- redesigns GhostPool-owned commitments, nullifiers, binders, and internal
  protocol bindings to be STARK-friendly from the first production path;
- uses late-opening ciphertext correctness as the first backend baseline;
- keeps admission-time encryption binding and STARK-friendly verifiable
  encryption out of scope for the first backend.

This is a decision to implement, not a decision to claim admission-grade zero
knowledge. `admission_eligible = true` remains blocked until the gates below are
met.

## Why This Decision

Plonky3 remains the leading custom STARK candidate because it offers the right
low-level AIR and hiding PCS/MMCS flexibility for a security-reviewed custom
backend. The earlier v1-first framing would spend large proving cost on
GhostPool-owned Keccak/H2C choices that do not buy Ethereum compatibility and do
not strengthen the paper result.

The better path is:

```text
Ethereum-bound semantics: preserve.
GhostPool-owned primitives: make STARK-friendly.
Encryption binding: defer to late opening for the first backend.
```

## Reconciled Findings

| Question | Resolution |
| --- | --- |
| Is Plonky3 probably better than staying on native/SP1 compressed for privacy? | Yes, as a custom backend path, because native and current compressed modes are not GhostPool's admission-grade ZK claim. |
| Does Plonky3 automatically provide ZK? | No. ZK depends on the exact hiding PCS/MMCS configuration, masking, transcript, relation design, reports, and operational model. |
| Can the existing Plonky3 audit justify GhostPool privacy? | No. It is useful implementation evidence, but it is not a GhostPool ZK audit. |
| Is the native checker still useful? | Yes, as the executable reference for overlapping Ethereum-bound checks and malformed-case corpora. It is not the final source of GhostPool-owned STARK-friendly primitive choices. |
| Should direct v1 arithmetization be the first implementation target? | No. It remains a cost baseline and ablation target, not the production path. |
| Should GhostPool-owned commitments and nullifiers become STARK-friendly now? | Yes. Keeping Keccak/H2C there only for v1 wire compatibility adds cost without a matching production or research benefit. |
| Is admission-time ciphertext correctness mandatory? | No, not for the core sender/nonce privacy claim. The first backend should use late-opening baseline plus explicit DoS controls. |
| Is remote proving acceptable for admission privacy? | Not by default. It is witness disclosure unless separately modeled and reviewed. |

## Implementation Gate

Implementation may proceed slice-by-slice under
[`plonky3-prover-backend-master-plan.md`](./plonky3-prover-backend-master-plan.md),
but each slice must include research, a slice plan, implementation, review,
fixes, verification, and document updates.

Before an end-to-end backend can be considered complete, the project must have:

- formal versioned leaf relation and public-input map;
- STARK-friendly commitment suite specification;
- STARK-friendly nullifier suite specification;
- privacy game and allowed leakage function;
- Plonky3 configuration identity schema;
- exact hiding PCS/MMCS/RNG/salt/FRI configuration;
- quotient, batching, lookup, permutation, and DEEP-query ZK argument;
- transcript bytes and challenge vectors;
- AIR decomposition and feasibility estimates;
- explicit late-opening DoS controls and cost comparison against stronger
  admission-time binding;
- manifest/report schema changes needed for inspectable admission policy;
- malformed-proof robustness and dependency-advisory policy;
- independent review scope.

## Admission Gate

Even after implementation, `admission_eligible = true` must remain blocked until
there is independent evidence for:

- proof-system zero knowledge for the exact Plonky3 configuration;
- relation-level leakage compatibility with the GhostPool privacy claim;
- security of the selected STARK-friendly GhostPool-owned suites;
- local-only or separately reviewed remote-private proving;
- panic-free verifier behavior for attacker-controlled proofs;
- no unresolved relevant cryptographic advisories in selected dependencies;
- manifest/protocol-hash binding of every security-critical parameter.

## Negative Evidence To Preserve

The following findings should remain visible in later work so the project does
not drift into an overclaim:

- "STARK" does not imply "zero knowledge" for this deployment.
- "Plonky3" does not imply a hiding configuration.
- The public Plonky3 audit is not a GhostPool ZK audit.
- SP1/RISC Zero integration evidence does not automatically support
  sender/nonce privacy.
- Fixture/native proof modes must not support privacy claims.
- Public reports and benchmark artifacts can leak private information if not
  classified.
- Baseline late-opening binding must not be described as admission-time
  ciphertext correctness.
- Direct v1 Keccak/H2C arithmetization is useful as a cost baseline, but it is
  not the production target unless the master plan is explicitly changed.

## Encryption Binding Position

The first backend uses:

```text
Mode A: late-opening baseline
```

Mode A keeps standard encryption outside the admission proof, proves payload and
commitment validity, binds public ciphertext bytes through
`ciphertext_commitment`, and relies on the opening layer to detect mismatches.
Its DoS story depends on proof cost, rate limits, expiry, fee/deposit policy,
invalid-opening state, and builder-safe handoff.

The stronger mode remains a comparison point:

```text
Mode B: admission-time ciphertext binding
```

Mode B gives stronger garbage-ciphertext rejection at admission. With the
existing ECIES/HKDF/ChaCha suite, it is expected to be expensive and is out of
scope for the first backend. A STARK-friendly verifiable encryption suite may
reduce that cost, but designing and reviewing such a scheme is future
cryptographic work.

## Claim Labels

Future papers, reports, and benchmark bundles should label evidence using these
categories:

| Label | Meaning |
| --- | --- |
| `reference correctness` | Native checker or spec evidence for overlapping relation semantics. |
| `integration proof` | Backend/verifier wiring evidence that does not by itself prove privacy. |
| `non-ZK benchmark` | Performance evidence from fixture, native, compressed, remote-disclosed, direct-v1 baseline, or non-hiding modes. |
| `ZK proof-system evidence` | Evidence that the selected proof system and parameters satisfy a ZK claim. |
| `admission-grade privacy evidence` | Evidence that proof-system ZK, relation leakage, local witness handling, manifest binding, verifier robustness, and GhostPool-owned suite security jointly support GhostPool's active privacy claim. |

Only the final category should support a sender/nonce privacy claim for
production-style admission.
