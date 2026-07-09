# GhostPool Paper Storyline

Status: future-facing paper draft. It is not the active implementation
specification. Recursive aggregation, benchmark breadth, and paper artifact
claims here must be rechecked against implementation evidence before use.

## Purpose

This document records the recommended paper-level storyline for GhostPool. It is not a protocol specification. It is a writing and positioning guide for turning the current EthResearch version into a security-conference paper.

The main recommendation is to keep the paper focused:

> GhostPool is a private admission layer for encrypted mempools. It hides identity-critical admission metadata, namely sender and nonce, while preserving DoS-aware transaction admission through zero-knowledge proofs and a shared nullifier namespace.

The paper should not be framed as a complete private transaction supply chain, a full MEV solution, or a complete replacement for all ordinary transaction-pool semantics.

## One-Sentence Thesis

> GhostPool enables DoS-resistant encrypted mempool admission without revealing sender and nonce, by replacing public account-slot validation with root-bound zero-knowledge admission proofs and a shared nullifier namespace.

This sentence should be the center of the paper. Most design, security, and evaluation choices should support it directly.

## Short Abstract Shape

Encrypted mempools hide transaction contents before inclusion, but their admission paths often continue to expose identity-critical metadata such as sender and nonce. This metadata is not incidental: transaction pools use it to check authorization, nonce validity, solvency, replacement, and conflict handling. Hiding it naively creates validation blindness and opens the admission path to invalid or spam transactions.

GhostPool addresses this admission-layer tension. It replaces public sender and nonce checks with a root-bound zero-knowledge admission proof, binds the proof to an encrypted transaction payload, and uses a shared nullifier namespace to recover conflict detection without revealing the account slot. The implementation target is a sidecar-style admission path that can be evaluated against Ethereum-client transaction-pool or payload-builder workflows, with proof cost, verification throughput, bandwidth overhead, and DoS behavior measured under realistic transaction-pool workloads. GhostPool targets private head-of-line admission and explicitly leaves full queued future-transaction semantics and exact economic-metadata privacy as separate extensions.

## Core Storyline

### 1. Public mempools leak pending account activity

Ethereum-style mempools expose pending transactions before inclusion. This reveals not only transaction contents, but also account-level activity through the sender and nonce.

The sender directly identifies the account whose pending action is being observed. The nonce, together with the sender, identifies the exact account slot used for sequencing, conflict detection, replacement, and transaction-pool bookkeeping.

The paper should define these fields as:

```text
identity-critical admission metadata
```

The term should be used narrowly. It does not mean all metadata. It refers to fields that both:

1. identify an account-level pending action, and
2. are used by the mempool admission layer to enforce validity or resource rules.

### 2. Payload encryption alone is insufficient

Encrypted mempools primarily hide transaction contents until a protocol-defined decryption point. This is useful, but it does not automatically hide the admission metadata needed by the transaction pool.

If the encrypted mempool still exposes sender and nonce, then observers can track account-level pending activity even when the payload is encrypted. If the protocol hides sender and nonce without replacing their validation role, nodes lose the ability to perform dynamic admission checks.

This gives the paper its central problem:

```text
Encrypted mempools need private admission, not only encrypted payloads.
```

### 3. Hiding sender and nonce creates validation blindness

Transaction-pool admission is not just signature parsing. A node must check whether the transaction is valid relative to current or recent state:

- the transaction is authorized by the sender,
- the nonce targets the next usable account slot,
- the account can cover value and worst-case fee,
- the transaction is not a same-slot duplicate or invalid replacement,
- admitting the transaction does not create cheap DoS pressure.

These checks normally depend on visible sender and nonce. If those fields are hidden, the validator becomes blind to the account state needed for admission.

The paper should call this failure mode:

```text
validation blindness
```

This is the conceptual bridge between privacy and DoS resistance.

### 4. GhostPool cryptographically replaces public account-slot checks

GhostPool's answer is not to remove admission checks. It replaces the public inputs to those checks.

The base construction combines:

- a root-bound zero-knowledge admission proof,
- an authenticated binding between the proof and the encrypted transaction,
- a shared nullifier namespace for encrypted and plaintext transactions,
- a bounded freshness/window policy for stale state roots and nullifier pruning.

The proof shows, without revealing sender or nonce, that the encrypted transaction is authorized, targets the account's head-of-line nonce at the reference root, is solvent under the declared public fee/gas fields, and publishes the correct nullifier for that hidden account slot.

The nullifier lets validators detect same-slot conflicts and replacements without learning which account slot it represents.

### 5. The construction is intentionally scoped

The clean base case is head-of-line admission:

```text
hidden_nonce = account_nonce(ref_root)
```

This preserves the core dynamic checks while keeping the security argument understandable.

Ordinary transaction pools also support queued future transactions. That functionality relies heavily on visible sender and nonce. GhostPool should not claim full queued-transaction support in the base construction. The future-transaction document should be referenced as a limitation and extension direction.

Similarly, the base paper should leave exact fee/gas metadata public or explicitly scoped. A short discussion may mention bucketed economic metadata as a possible extension, but it should not become a main contribution unless the paper is deliberately expanded into fee-market privacy.

## Main Contributions

The paper should present four primary contributions.

### Contribution 1: Problem Formulation

GhostPool identifies an admission-layer privacy gap in encrypted mempools:

```text
payload encryption does not hide identity-critical admission metadata
```

The paper should define sender and nonce as identity-critical admission metadata and explain why hiding them naively causes validation blindness.

This contribution matters because it separates GhostPool from generic encrypted mempool work. The target is not only frontrunning or transaction-content secrecy. The target is the admission interface itself.

### Contribution 2: Private Admission Construction

GhostPool gives a protocol for private head-of-line admission in an account-based transaction pool.

The construction replaces public `(sender, nonce)` checks with:

- a zero-knowledge proof of authorization, nonce validity, and solvency against a reference state root,
- a ciphertext-to-payload commitment binding,
- a nullifier derived from the hidden account slot,
- shared nullifier semantics across encrypted and plaintext transaction paths.

This is the main technical contribution.

### Contribution 3: DoS-Aware Security Analysis

GhostPool should be analyzed as a transaction-pool admission protocol, not only as a privacy primitive.

The security analysis should cover:

- sender/nonce hiding,
- proof-to-ciphertext binding,
- duplicate and same-slot conflict prevention,
- invalid transaction filtering,
- replacement behavior,
- stale-root and nullifier-window pruning,
- residual metadata leakage,
- DoS resistance under the chosen mempool-admission model.

The paper should connect this analysis to formal mempool DoS work where appropriate, but it should remain clear that GhostPool's specific issue is private admission: dynamic checks disappear unless they are cryptographically replaced.

### Contribution 4: Realistic Implementation and Evaluation

The implementation story should be concrete:

```text
GhostPool is evaluated as a sidecar admission layer with an explicit
txpool/payload-builder handoff boundary.
```

This matters for systems reviewers. It shows that GhostPool is not only a
cryptographic sketch. The evaluation should quantify whether private admission
can be practical under realistic workloads. If the artifact uses an emulated
handoff rather than a real Ethereum client txpool or payload-builder path, the
paper must say so and avoid claiming production client integration.

The strongest evaluation story is an end-to-end Reth-sidecar experiment plus focused cryptographic and DoS measurements.

## Recommended Paper Structure

### 1. Introduction

The introduction should establish the problem quickly:

1. Public mempools leak pending intent and account-level activity.
2. Encrypted mempools hide payloads but often leave admission metadata visible.
3. Sender and nonce are identity-critical admission metadata.
4. Hiding them naively creates validation blindness and DoS risk.
5. GhostPool solves this admission-layer problem with ZK proofs and nullifiers.
6. The paper implements and evaluates the design in a realistic Ethereum-client setting.
7. The paper explicitly scopes out full future-transaction semantics and full economic-metadata privacy.

### 2. Background

Suggested subsections:

```text
2.1 Ethereum Transaction Pools
2.2 Encrypted Mempools
2.3 Admission Checks and Mempool DoS
2.4 Zero-Knowledge Proofs for State-Root-Bound Statements
```

The background should be short and functional. It should teach only what the reader needs for the problem and construction.

### 3. Motivation and Problem

Suggested subsections:

```text
3.1 Identity-Critical Admission Metadata
3.2 Why Payload Encryption Is Not Enough
3.3 Validation Blindness
3.4 Goals and Non-Goals
```

This section is important. It should make the paper feel necessary before introducing the construction.

Goals:

- hide sender and nonce from mempool validators and gossip-layer observers during admission,
- preserve authorization, nonce, and solvency checks,
- preserve same-slot conflict detection,
- prevent cheap invalid-transaction flooding,
- integrate with encrypted transaction payloads,
- remain compatible with ordinary transaction-pool resource policies where possible.

Non-goals:

- hiding all metadata,
- hiding network-layer origin,
- hiding exact economic metadata in the base construction,
- fully preserving arbitrary queued future transactions,
- solving MEV or builder privacy end to end,
- replacing the whole transaction supply chain.

### 4. Threat Model and Security Goals

Suggested subsections:

```text
4.1 Participants
4.2 Adversary Capabilities
4.3 Privacy Goals
4.4 DoS-Resistance Goals
4.5 Liveness and Freshness Assumptions
```

The adversary model should be precise about who sees what:

- mempool validators see encrypted envelopes, public metadata, proofs, nullifiers, and reference roots;
- gossip-layer observers see propagated envelopes and timing;
- builders may eventually receive decrypted transactions depending on the encrypted-mempool design;
- the base GhostPool claim is about admission-layer hiding of sender and nonce, not all future visibility.

### 5. GhostPool Design

Suggested subsections:

```text
5.1 Overview
5.2 Envelope Format
5.3 Private Admission Statement
5.4 Ciphertext Binding
5.5 Shared Nullifier Namespace
5.6 Plaintext Compatibility
5.7 Replacement and Conflict Handling
5.8 Windowing and Pruning
```

This section should be the construction. It should be crisp and avoid discussion-heavy prose.

The key design message:

```text
The proof replaces dynamic account-state checks.
The nullifier replaces public account-slot indexing.
The ciphertext binding prevents proof/ciphertext mismatch.
The window policy bounds stale-state and DoS exposure.
```

### 6. Security Analysis

Suggested subsections:

```text
6.1 Sender and Nonce Hiding
6.2 Proof Soundness and Admission Correctness
6.3 Ciphertext Binding
6.4 Same-Slot Conflict Prevention
6.5 Replacement Safety
6.6 Stale Roots, Reorgs, and Pruning
6.7 DoS Analysis
6.8 Residual Leakage
```

This section should be careful about claim boundaries.

Safe claims:

- observers cannot recover sender or nonce from the encrypted admission envelope under the stated cryptographic assumptions;
- validators can reject invalid head-of-line transactions without learning sender or nonce;
- duplicate account-slot admission is prevented through the shared nullifier namespace;
- stale proofs are bounded by the freshness and pruning policy.

Unsafe claims:

- all transaction metadata is hidden;
- all mempool functionality is preserved;
- builders learn nothing;
- arbitrary future transactions are fully supported;
- MEV is solved.

### 7. Implementation

Suggested subsections:

```text
7.1 Reth Sidecar Architecture
7.2 Admission Path Integration
7.3 Prover and Verifier
7.4 Nullifier Store
7.5 Snapshot and State-Root Handling
7.6 Engineering Constraints
```

The implementation section should show the system boundary clearly. A sidecar design is a strength because it makes deployment plausible without claiming immediate protocol enshrinement.

Important implementation questions:

- how envelopes enter the sidecar,
- where proof verification happens,
- how accepted transactions are forwarded,
- how nullifiers are stored and pruned,
- how the sidecar handles stale roots and reorgs,
- how replacement interacts with the client txpool,
- what changes are required in the encrypted-mempool layer.

### 8. Evaluation

Suggested subsections:

```text
8.1 Experimental Setup
8.2 Proof Generation Cost
8.3 Verification Throughput
8.4 Admission Latency
8.5 Bandwidth Overhead
8.6 Nullifier Store and Pruning Cost
8.7 DoS Workloads
8.8 End-to-End Reth Workload
8.9 Recursive Aggregation
```

The evaluation should answer these questions:

1. How expensive is it for users to generate admission proofs?
2. How many proofs can validators verify per second?
3. How much latency does private admission add?
4. How much bandwidth does the envelope add compared with ordinary and encrypted transactions?
5. How does the system behave under invalid or spam workloads?
6. Does nullifier pruning keep state bounded?
7. Does recursive aggregation materially reduce network bandwidth?
8. Does the sidecar remain practical under mainnet-like transaction workloads?

Recommended baselines:

- ordinary plaintext transaction-pool admission,
- encrypted-payload admission with public sender/nonce,
- GhostPool without recursive aggregation,
- GhostPool with recursive aggregation if implemented.

### 9. Discussion and Limitations

Suggested subsections:

```text
9.1 Future Transactions
9.2 Economic Metadata: Fee and Gas
9.3 Account Abstraction and EIP-7702
9.4 Deployment Paths
9.5 What GhostPool Does Not Hide
```

This section should be explicit rather than defensive.

Future transactions:

- the base construction supports head-of-line private admission;
- ordinary queued transactions rely on visible sender and nonce;
- continuation tokens are a plausible extension for private future admission;
- full private queued-transaction semantics also require executable nonce-ordered block construction, which remains open.

Economic metadata:

- the base construction may leave fee and gas fields public;
- a possible extension is bucketed fee/gas disclosure with ZK consistency proofs;
- exact economic-metadata privacy is not needed for the core sender/nonce admission contribution.

Account abstraction and EIP-7702:

- the base construction is clearest for the standard account model;
- richer account models may require proving policy-specific resource constraints or introducing explicit resource objects;
- these are extensions rather than base claims.

### 10. Related Work

Suggested organization:

```text
10.1 Encrypted Mempools
10.2 Mempool DoS and Transaction-Pool Security
10.3 MEV and Pending-Transaction Privacy
10.4 ZK-Based Admission and Nullifier Systems
10.5 Ethereum Transaction-Pool Engineering
```

The related-work section should distinguish GhostPool from encrypted mempools by emphasizing the admission layer:

```text
Prior encrypted mempool work primarily protects transaction contents before decryption. GhostPool addresses the complementary problem that the admission path itself leaks sender and nonce unless dynamic validation is cryptographically replaced.
```

### 11. Conclusion

The conclusion should return to the narrow thesis:

```text
Encrypted mempools need private admission. GhostPool provides a DoS-aware private admission layer that hides sender and nonce while preserving the dynamic checks needed by transaction pools.
```

## Claims to Make Strongly

The paper can confidently claim:

- Payload encryption alone does not provide complete mempool-admission privacy.
- Sender and nonce are identity-critical admission metadata.
- Hiding sender and nonce naively causes validation blindness.
- GhostPool replaces public sender/nonce checks with a zero-knowledge admission proof and a shared nullifier namespace.
- GhostPool supports private head-of-line admission in the standard account model.
- GhostPool preserves same-slot conflict detection without revealing the account slot.
- GhostPool can be evaluated as a sidecar-style admission layer, and any claim
  about real Ethereum txpool or payload-builder integration must match the
  implemented handoff evidence.

## Claims to Avoid

The paper should avoid claiming:

- GhostPool hides all metadata.
- GhostPool fully preserves all ordinary transaction-pool functionality.
- GhostPool fully supports arbitrary future transactions.
- GhostPool hides exact fee and gas metadata in the base construction.
- GhostPool solves MEV.
- GhostPool provides end-to-end builder privacy.
- GhostPool is a complete encrypted mempool protocol by itself.

## Recommended Wording for Scope

Use wording like:

> GhostPool targets the admission layer of encrypted mempools. It hides identity-critical metadata needed for nonce and solvency validation, while preserving DoS-aware admission. It does not aim to hide all economic metadata or fully reproduce queued transaction semantics.

Use wording like:

> The base construction supports head-of-line private admission. Future transactions are a natural extension, but full private queued-transaction semantics require both hidden predecessor admission and executable nonce-ordered block construction.

Avoid wording like:

```text
GhostPool supports private mempools.
GhostPool hides transaction metadata.
GhostPool preserves the Ethereum txpool interface.
GhostPool solves private future transactions.
```

These versions are too broad and invite reviewer objections.

## Evaluation Priorities

If implementation time is limited, prioritize evaluation in this order:

1. End-to-end sidecar admission and opened-payload handoff under realistic
   workloads, labeled clearly as real Reth/client integration or emulation.
2. Proof generation latency and distribution.
3. Verification throughput per core.
4. Invalid/spam workload rejection behavior.
5. Bandwidth overhead per transaction.
6. Nullifier store size and pruning cost.
7. Recursive aggregation bandwidth reduction.
8. Replacement and reorg scenarios.

The most important evaluation result is not only that proof verification is fast. It is that the whole admission path remains operational under realistic transaction-pool pressure while hiding sender and nonce.

## Paper Risk Register

### Risk: Reviewers say this is only a ZK proof wrapper

Response:

The paper must emphasize the transaction-pool admission problem, the shared nullifier namespace, plaintext/encrypted compatibility, stale-root handling, DoS-aware pruning, and real client integration. The proof is one component, not the whole contribution.

### Risk: Reviewers say encrypted mempools already solve privacy

Response:

The paper must show that encrypted payloads do not remove admission metadata leakage. Sender and nonce are still exposed in many admission paths because they are needed for dynamic validation.

### Risk: Reviewers attack future-transaction support

Response:

Do not overclaim. State clearly that the base construction supports head-of-line admission. Present future transactions as a limitation and discuss continuation tokens as partial future work.

### Risk: Reviewers attack fee/gas leakage

Response:

State that GhostPool targets identity-critical admission metadata, not all metadata. Explain that exact fee/gas privacy is compatible with bucketed disclosure and ZK consistency proofs, but is outside the core construction.

### Risk: Reviewers ask why sender and nonce matter

Response:

The motivation section must make this self-contained. Sender identifies the account. Nonce identifies the account slot and links conflict, replacement, and sequencing behavior. Together, they reveal account-level pending activity even when payloads are encrypted.

## Final Recommended Framing

The strongest version of the paper is:

> GhostPool is not a complete private transaction supply chain. It is the missing private admission layer that makes encrypted mempools DoS-resistant without exposing sender and nonce.

That framing is narrow enough to be defensible and strong enough to support a top-tier security-systems submission.
