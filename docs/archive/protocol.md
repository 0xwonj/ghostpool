## 0. Document Overview

### 0.1 Purpose, Audience, and Non-Goals

**Goal.** This document is a protocol-level specification of **GhostPool**, a privacy-preserving and DoS-resistant encrypted mempool for Ethereum-like systems. It is written to be directly usable as a stable reference for (i) implementing a GhostPool node/aggregator/builder pipeline, and (ii) instructing a coding agent without locking down low-level engineering choices.

**Audience.**

* You (the primary implementer) as a persistent “single source of truth”.
* A coding agent that needs clear protocol objects, rules, invariants, and security intent.
* Reviewers/collaborators who need to understand the protocol without diving into code.

**Non-goals.** This spec does **not** attempt to:

* Standardize byte-level serialization or network framing (RLP/SSZ/etc.).
* Fix data structures, concurrency models, storage engines, or exact scheduling policies.
* Commit to a specific ZK circuit layout, transcript format, gadget library, or proving backend.
* Eliminate all side channels (e.g., IP-level metadata, coarse timing, packet sizes). The protocol focuses on *transaction identity privacy and dependency unlinkability*, not full traffic analysis resistance.

---

### 0.2 Protocol Snapshot

**High-level idea.** GhostPool replaces “transparent mempool admission” with a **Private Admission Protocol (PAP)** where users submit an encrypted transaction plus proofs that it is valid *without revealing sender, nonce, or linkage*. To support **future transactions** (nonce chains) under full privacy, GhostPool uses a **reference-set membership proof**: a child transaction proves that its parent (nonce−1) exists in a recent, windowed set of **verified nullifiers**, but does so without exposing which parent it depends on.

**Core artifacts.**

* **TxEnvelope**: `(ciphertext, nullifier, π_leaf, π_dep, ref_digest/epoch_id, public_metadata…)`
* **RefDigest**: a commitment/digest to a windowed verified-nullifier reference set `S_epoch`
* **TickArtifact**: a periodically produced aggregate proof `Π_tick` that compresses verification for many TxEnvelopes and helps other nodes converge

**Roles.**

* **User/Wallet** produces `π_leaf` + `π_dep` and broadcasts TxEnvelope.
* **Mempool Node** verifies, stores, and gossips accepted TxEnvelopes and TickArtifacts.
* **Aggregator** (permissionless) produces TickArtifacts via recursive STARK aggregation.
* **Builder/Proposer** consumes TickArtifacts and selected encrypted transactions to construct blocks.

**Security intent.**

* **Identity privacy**: no one except the user learns sender or nonce from admission.
* **Dependency unlinkability**: no one learns parent-child links, including aggregators.
* **DoS resistance**: the protocol prevents cheap invalid/future/griefing patterns from exhausting node resources (computational DoS) and provides hooks to address economic DoS.

---

### 0.3 Design Philosophy for This Spec (Fixed vs. Flexible)

**Fixed (“protocol commitments”).** This document normatively specifies:

* Roles/responsibilities and who produces/verifies each artifact.
* Object semantics (meaning of nullifier, ref_digest, tick proofs).
* State machine and pool transitions (Verified/Orphan/Future/Expired).
* Windowing and freshness rules (what is accepted/rejected).
* Proof *statements* (what must be proven), and the public inputs they bind to.
* Security targets and invariants that must always hold.

**Flexible (“implementation freedom”).** This document intentionally leaves open:

* Serialization, wire framing, gossip transport details.
* Internal scheduling, batching heuristics, and storage layout.
* How exactly to implement membership (Merkle, VC, accumulator), as long as the interface/semantics match.
* How to realize the STARK recursion (as long as TickArtifact statement and acceptance rules are satisfied).

---

### 0.4 Conformance Checklist (What It Means to Implement GhostPool)

An implementation is “GhostPool-conformant” if it:

1. Accepts and validates TxEnvelopes according to the PAP rules (Section 7) and dependency rules (Section 8).
2. Maintains local pools and reference sets consistent with the window/freshness policies (Sections 6 and 9).
3. Produces and/or accepts TickArtifacts that satisfy the tick statement and updates state accordingly (Sections 10–11).
4. Preserves the privacy targets by construction: it must not require revealing sender/nonce/linkage as part of admission.
5. Enforces the mandatory invariants listed throughout Sections 1–2 and the later protocol sections.

---

## 1. Goals and Security Targets

### 1.1 Functional Goals

**Goal.** Provide a mempool admission mechanism for encrypted transactions that supports:

* **Admission validity** without revealing transaction identity metadata (sender/nonce).
* **Future transaction support** (nonce chains) in a privacy-preserving way.
* **Network-wide efficiency** via recursive aggregation, so the system scales beyond “every node verifies every proof individually”.

**Defined objects (preview).**

* A transaction container (TxEnvelope) that always includes a **nullifier** and proofs.
* A time-based or block-synchronized **tick** process producing an aggregate proof artifact.

**Rules (functional requirements).**

* The network MUST be able to decide “admit or reject” using only the TxEnvelope and public reference artifacts.
* A child (future) transaction MUST be admissible when its parent exists in a recent verified reference set, without exposing which parent.
* Tick aggregation MUST produce an artifact that other nodes/builders can verify cheaper than verifying all leaf proofs individually.

**Invariants.**

* Nodes never need plaintext sender/nonce to admit/hold/forward transactions.
* Future tx handling does not introduce linkability.

**Rationale.** These are the minimum capabilities needed to match the usability of existing mempools (which accept sequences of nonces), while upgrading privacy and preserving network scalability.

---

### 1.2 Privacy Targets

GhostPool’s privacy is defined primarily at the **identity and dependency layers**.

**Target P1 — Identity privacy.** For an accepted transaction, any party other than the originating user should not learn:

* sender identity (account/address),
* nonce,
* transaction call data / recipient / value (beyond what the system explicitly chooses to expose),
  from the mempool admission artifacts alone.

**Target P2 — Dependency unlinkability.** For any set of accepted transactions within and across ticks:

* no observer (including mempool nodes, aggregators, and builders) can reliably infer parent-child relations among transactions, even if some parents later finalize on-chain.

**Target P3 — Bounded metadata exposure.** The protocol should minimize “fingerprints” beyond what is necessary for liveness and economic correctness.

* If gas/price metadata is public in a chosen variant, the spec treats that as an explicit *tradeoff* and ensures it does not reveal sender/nonce/linkage by itself.

**Invariants.**

* The dependency proof reveals only “parent exists in the referenced set” and is bound to a digest/epoch, but does not reveal which element matched.
* The system must not introduce APIs that allow querying “does my parent exist?” in a way that leaks per-user linkage.

**Rationale.** Full dependency privacy is the hard part. Many encrypted-mempool designs leak linkage at the aggregator/builder level; GhostPool’s goal is to avoid that assumption.

---

### 1.3 DoS Targets

GhostPool distinguishes two DoS surfaces.

#### 1.3.1 Computational DoS (resource exhaustion)

**Goal.** Prevent attackers from cheaply consuming:

* verification CPU (proof verification, signature checking),
* memory/storage (filling pools),
* network bandwidth (gossip floods),
  by submitting transactions that are invalid, stale, or strategically crafted.

**Protocol-level mechanisms (requirements).**

* Admission MUST include cheap pre-checks (size caps, format sanity, dedup keys) before expensive verification.
* Proofs MUST bind to freshness constraints (windowed accepted roots/digests), so stale proofs cannot persist indefinitely.
* Pools MUST have eviction/expiry rules, and those rules MUST be window-driven to prevent unbounded growth.

#### 1.3.2 Economic DoS (resource griefing / blockspace abuse)

**Goal.** Ensure the system can incorporate an explicit economic signal (e.g., price/score) to prevent “valid but griefing” strategies that degrade throughput or block utility.

**Protocol stance.**

* The core protocol focuses on correctness and privacy for admission and dependency handling.
* Economic anti-griefing mechanisms (e.g., gas-limit reservation pricing, bucketization, oversubscription rules) can be specified as either core policy or as a variant, depending on the chosen design.

**Invariants.**

* Even if a transaction is valid cryptographically, a node MAY drop it under defined policy caps (rate, pool capacity, window expiry) without violating protocol safety.

**Rationale.** Computational DoS is unavoidable if proof verification is unpriced; windowing, dedup, and aggregation are the first line of defense. Economic DoS is handled by explicit pricing/score policy and builder inclusion rules.

---

### 1.4 Correctness & Liveness Targets (Under Explicit Assumptions)

**Correctness (Safety).**

* A node should not admit transactions whose leaf proof is invalid.
* A node should not treat a child transaction as “dependency-satisfied” unless its dependency proof verifies against an accepted reference set.

**Liveness.**

* Honest users’ transactions should not be stuck forever due to stale references: windowing + periodic tick artifacts must allow resubmission and eventual inclusion under reasonable network conditions.

**Assumptions (declared, not hidden).**

* There exists a notion of “accepted recent block roots” (or finalized roots) to define freshness.
* Gossip is best-effort but not permanently partitioned among honest nodes.
* Builders verify required artifacts before inclusion.

---

### 1.5 Explicit Non-Goals and Out-of-Scope Leakages

* Complete resistance to timing analysis, packet-size correlation, or IP-layer deanonymization.
* Guaranteed censorship resistance against a strong network adversary.
* Full support for every Ethereum transaction type and every account-abstraction variant in the *first* spec iteration (these can be layered later).

---

## 2. System, Roles, and Network Model

### 2.1 Roles and Responsibilities

**User / Wallet (Leaf Prover).**

* Constructs the encrypted payload `ciphertext`.
* Computes a **nullifier** `N` from secret material and nonce.
* Generates:

  * `π_leaf`: proves intrinsic validity + solvency constraints under freshness rules.
  * `π_dep`: proves dependency membership for future tx (nonce−1) against a referenced set digest.
* Broadcasts `TxEnvelope`.

**Mempool Node (Admission Verifier + Storage + Gossip).**

* Receives TxEnvelopes and performs admission validation.
* Stores accepted transactions in local pools.
* Maintains a windowed view of verified/confirmed nullifiers and associated digests.
* Gossips accepted transactions and tick artifacts to peers.

**Aggregator (Tick Prover; Permissionless).**

* Periodically selects a batch of locally admitted transactions (subject to policy).
* Produces `TickArtifact` containing `Π_tick` (recursive STARK aggregate proof) and associated update information (e.g., diffs).
* Gossips TickArtifact for network-wide verification compression and convergence.

> Note: “Node” and “Aggregator” MAY be the same process/role in an implementation. Protocol-wise, the aggregator role is permissionless and untrusted.

**Builder / Proposer (Inclusion Actor).**

* Consumes TickArtifacts and selected encrypted transactions.
* Verifies the artifacts required by the inclusion rules.
* Decrypts/executed included transactions at the protocol-defined stage (exact sequencing is handled in later sections).

**Chain / State Provider.**

* Provides block headers, recent accepted state roots, and confirmation status used for freshness and pruning.
* Finalizes blocks that allow nodes to evict included transactions (by nullifier).

---

### 2.2 Trust and Threat Model

**Adversary capabilities.**

* Can run many nodes/aggregators.
* Can send arbitrary TxEnvelopes (including malformed or invalid proofs).
* Can delay, reorder, drop, or replay gossip messages.
* Can attempt to cause pool blowups (orphan flooding, stale reference abuse).

**No trusted aggregator assumption.**

* Aggregators are treated as potentially malicious and/or curious.
* The protocol must preserve dependency privacy even if the aggregator tries to learn links.

**Honest node expectations.**

* Honest nodes follow admission rules and maintain windowed sets consistently with accepted chain roots and received tick artifacts.

**Builder model.**

* Builders are not trusted for privacy: they may attempt to infer linkage from any public artifact they receive.
* Builders are assumed to verify required proofs before inclusion (otherwise they can include garbage and harm themselves).

---

### 2.3 Timing Model (Blocks, Ticks, Epochs)

**Blocks.**

* The chain advances in block height. Nodes observe headers and treat some subset as “accepted for freshness” (e.g., latest head, or finalized head, depending on deployment).

**Window `W` (in blocks).**

* Many protocol policies are defined relative to a sliding block window:

  * accepted freshness range for leaf proofs,
  * retention period for reference sets and nullifier caches,
  * expiry of mempool entries.

**Ticks (time-driven).**

* The mempool runs a periodic tick (every `T_tick`, e.g., 500ms) for aggregation and dissemination.
* Tick cadence is independent of block cadence but interacts through the window/freshness rules.

**Epochs.**

* An epoch is the logical index for reference-set digests (`ref_digest`) and their evolution.
* Epoch transitions may be tied to ticks, blocks, or both; the spec treats it as a monotonic sequence of reference states.

**Invariants.**

* A proof MUST bind to some freshness anchor (block root range and/or epoch digest) such that stale submissions become invalid or at least non-admissible after `W`.

**Rationale.** The core anti-DoS lever in a privacy-preserving system is not “revealed nonce”, but *freshness + expiry + bounded reference semantics*.

---

### 2.4 Network Model (P2P Gossip and View Divergence)

**Baseline assumption: mempool divergence is normal.**

* Different nodes may have different sets of admitted transactions at any time due to network delay, peer selection, and adversarial behavior.
* There is no assumption of a globally consistent mempool or a globally agreed “verified nullifier set” at every instant.

**Communication is best-effort and adversarially perturbed.**

* Messages can be delayed, duplicated, reordered, or dropped.
* Attackers can selectively relay information to cause inconsistent local views.

**Convergence mechanism: tick artifacts.**

* TickArtifacts are gossiped and verifiable by any node.
* By accepting TickArtifacts, nodes can update their local reference set view and reduce divergence over time.
* “Convergence” here means: nodes can eventually share a large common subset of verified nullifiers and admitted tx, not that they become identical instantly.

**Rules (protocol-level expectations).**

* Nodes SHOULD gossip both TxEnvelopes and TickArtifacts, but MAY apply local rate limits and peer scoring.
* Nodes MUST treat TickArtifacts as *verifiable public inputs* and update local state only after verification.
* Nodes MUST not rely on “querying the network for a specific parent” in a way that leaks dependency. Any fetch interface should be for public artifacts (digests/diffs), not per-user membership queries.

**Invariants.**

* Divergence must not break safety: a node only admits what it can verify locally.
* Divergence must not force identity leakage: the protocol should not introduce “tell me if my parent is present” APIs.

**Rationale.** The entire future-tx design lives or dies on handling divergent views without leaking which dependency you care about. This section exists to force all later sections to respect that constraint.

---

### 2.5 Implementation Freedom Notes

* Gossip can be implemented over RLPx subprotocols, libp2p, or a custom overlay; the protocol only assumes message semantics and adversarial delivery conditions.
* Rate limiting and peer scoring are local policy knobs; the protocol only requires that such knobs do not violate the core acceptance invariants.

## 3. Notation, Domains, and Parameters

This section fixes the **shared language** and **global knobs** that every conformant implementation must use consistently. The goal is to make later sections unambiguous without over-specifying code.

### 3.1 Notation

**Entities / indices**

* `h` : L1 block height
* `t` : tick index (monotonic, time-driven)
* `e` : epoch index (monotonic reference-set index; may advance with ticks)
* `W` : block-window size used for freshness/expiry (e.g., 64 blocks)

**Cryptographic objects**

* `H(·)` : collision-resistant hash used for nullifiers and domain separation
* `Enc(pk_net, m; r) -> c` : authenticated encryption of payload `m` to ciphertext `c`
* `Sig(sk, msg) -> σ` : signature (scheme abstracted)
* `VerifySig(pk, msg, σ) -> {0,1}`

**Protocol objects**

* `TxEnvelope` : the mempool-submitted object (defined precisely in Section 5)
* `π_leaf` : leaf proof (PAP proof) verifying intrinsic/stateful validity under privacy
* `π_dep` : dependency membership proof for future transactions
* `Π_tick` : tick aggregate proof (recursive STARK aggregation)
* `S_e` : reference set (windowed verified nullifier set) associated with epoch `e`
* `ref_digest_e` : public digest/commitment to `S_e`
* `Δ_e` : public “diff” artifact that updates `S_e -> S_{e+1}` (append/remove semantics depend on the digest design)

**Mempool sets (node-local, but semantically defined)**

* `VerifiedPool` : transactions fully admitted (π_leaf and π_dep verified)
* `OrphanPool` : transactions that cannot be fully admitted (e.g., missing/invalid dep proof or stale references), retained under strict policy
* `Expired` : removed due to TTL/window rules
* `MempoolNullifiers` : nullifiers currently present in pools
* `ConfirmedNullifiers` : nullifiers observed finalized on-chain (within a retention policy)

---

### 3.2 Domain Separation and Binding Rules

GhostPool relies on many hashes/commitments. To prevent replay and cross-protocol collisions, every cryptographic derivation MUST be *domain-separated*.

**Rule DS1 (global domain tag).** Every hash input MUST be prefixed with:

* `protocol_id` (e.g., `"ghostpool"`),
* `version` (semantic version string or integer),
* `chain_id` (EVM chain-id),
* and a `purpose_tag` (string constant per use).

Concretely, whenever this spec writes `H(x)`, the implementation MUST interpret it as:

`H( protocol_id || version || chain_id || purpose_tag || x )`

**Required purpose tags**

* `"NULLIFIER"` for nullifier derivation
* `"TX-COMMIT"` for any transaction commitment used inside proofs
* `"REF-DIGEST"` for reference-set digesting
* `"TICK-PROOF"` for tick transcript binding
* `"DEP-PROOF"` for dependency proof binding

**Rationale.** This prevents:

* reusing a nullifier from chain A on chain B,
* confusing a digest with a nullifier,
* mixing epochs/ticks across versions.

---

### 3.3 Global Parameters (MUST be configured and shared)

These parameters affect safety and interoperability. Nodes MUST reject artifacts that do not declare or match the configured parameters.

#### 3.3.1 Window and timing

* **`W` (block window):** maximum staleness for accepted references. Used in:

  * leaf-proof freshness (state roots/anchors),
  * reference-set validity,
  * pool expiry / pruning.
* **`T_tick` (tick interval):** target period for generating TickArtifacts (e.g., 500ms). Implementations MAY jitter scheduling, but tick IDs MUST remain monotonic.

#### 3.3.2 Capacity and size caps (DoS controls)

* **`B_max`**: max number of TxEnvelopes per tick batch.
* **Pool caps**: maximum sizes for `VerifiedPool` and `OrphanPool` (plus any internal queues).
* **Message caps**:

  * max ciphertext size,
  * max proof sizes (`π_leaf`, `π_dep`, `Π_tick`),
  * max envelope size.

#### 3.3.3 Freshness anchors

* **Accepted L1 roots policy**: which chain roots are considered admissible anchors for `π_leaf`.

  * Example policy: “must reference a block header in `[h-W, h]` that is at least `k_final` confirmations deep.”
  * The protocol does not require a particular finality rule, but it MUST be consistent and declared.

#### 3.3.4 Public metadata policy (if any)

This spec supports variants. You’ve chosen **public price**; gas-limit privacy/bucketization is handled later as policy, but the parameter hooks live here.

* Whether `price(tx)` is public and how it is encoded.
* Whether `gas_limit` is public and its encoding rules.
* Any constant parameters for anti-griefing rules (e.g., `α` for occupancy) **if** you enable that policy in the builder section.

**Rationale.** Making these explicit prevents silent divergence where two nodes accept different envelopes or interpret the same envelope differently.

---

### 3.4 Deterministic Identifiers

#### 3.4.1 `tx_key`

GhostPool needs a deterministic key to deduplicate and apply replacement rules (RBF-like behavior) without knowing sender/nonce.

**Rule ID1.** The primary key for a transaction is:

* `tx_key := nullifier N`

This makes “one nonce = one in-flight transaction chain position” enforceable without identity leakage.

#### 3.4.2 `tick_id`

**Rule ID2.** `tick_id` is a strictly increasing integer local to the artifact producer. TickArtifacts MUST include:

* `tick_id`
* producer identity (p2p peer key / node id)
* and a transcript binding that prevents replay across tick IDs.

Nodes MAY accept TickArtifacts from many producers; the protocol does not require a single global tick counter.

#### 3.4.3 `epoch_id`

**Rule ID3.** `epoch_id` indexes reference-set digests (`ref_digest_e`). It MUST be monotonic for a given producer/reference stream.

In the multi-producer world, an implementation MUST treat `(producer_id, epoch_id)` as the unique epoch namespace unless you later define a convergence rule that merges these streams.

**Rationale.** In a permissionless setting, “epoch” is fundamentally a *stream* of digests/artifacts, not a single globally agreed counter—unless you add a consensus layer, which GhostPool avoids.

---

## 4. Cryptographic Primitives (Interfaces)

This section defines **what must be proven/verified** and which security properties are assumed, without choosing exact constructions. Implementations may instantiate these interfaces using STARKs, SNARKs, or hybrid designs, as long as verification semantics match.

### 4.1 Hash Function `H`

**Interface.**

* `H: {0,1}* -> {0,1}^λ` (or a field element encoding)
* collision resistance required
* preimage resistance recommended

**Usage.**

* nullifier derivation,
* digest/transcript binding,
* commitments inside proofs.

**Rule H1.** All uses MUST apply domain separation (Section 3.2).

---

### 4.2 Authenticated Encryption `Enc/Dec` for payload

**Interface.**

* `Enc(pk_net, plaintext; randomness) -> ciphertext`
* `Dec(sk_net, ciphertext) -> plaintext or ⊥`

**Requirements.**

* IND-CPA (at minimum), ideally IND-CCA via AEAD
* ciphertext integrity (builders should not be tricked into decrypting malformed payloads that cause ambiguous decoding)
* binding to chain/protocol via associated data (AD) is strongly recommended

**Protocol expectation.**

* Mempool admission MUST NOT require decryption.
* Builders decrypt only at inclusion time (later sections).

---

### 4.3 Signature scheme interface

GhostPool needs to prove “the transaction is authorized by the sender” while hiding sender identity externally.

Two common realizations:

* native ECDSA validity proven inside ZK,
* ZK-friendly signature (e.g., Poseidon/EdDSA) with a bridging story to Ethereum keys.

**Interface.**

* `VerifySig(pk, msg, σ) -> bool`
* In ZK: the leaf proof statement must ensure the payload is properly authorized by the hidden sender key.

**Requirement.**

* unforgeability under chosen message attack (UF-CMA)

**Rationale.**

* Admission must prevent spam where anyone can claim to spend others’ balances.
* This is part of the PAP: “validity” includes authorization.

---

### 4.4 Proof System Interfaces

GhostPool uses three proof types, with clearly separated responsibilities.

#### 4.4.1 Leaf proof verification interface

**Interface.**

* `VerifyLeaf(π_leaf, leaf_public_inputs) -> bool`

**Required properties.**

* Soundness: invalid witness cannot pass
* Zero-knowledge: witness (sender, nonce, etc.) hidden given public inputs

#### 4.4.2 Dependency proof verification interface

**Interface.**

* `VerifyDep(π_dep, dep_public_inputs) -> bool`

**Required properties.**

* Soundness for set membership relative to `ref_digest`
* Zero-knowledge: does not reveal which member matched

#### 4.4.3 Tick aggregate proof verification interface

**Interface.**

* `VerifyTick(Π_tick, tick_public_inputs) -> bool`

**Required properties.**

* Soundness: implies all included envelopes satisfy required predicates (leaf+dep)
* Succinctness: cheaper than verifying all leaf proofs individually (goal; not strictly required by correctness but required by system viability)

---

### 4.5 Commitment / Digest Interface for Reference Set

Because GhostPool’s future-tx support depends on “prove parent is in a verified set,” we abstract the set commitment.

**Interface.**

* `CommitSet(S) -> ref_digest`
* `UpdateDigest(ref_digest, Δ) -> ref_digest'` (optional but strongly recommended)
* Membership proof relation:

  * statement: “x ∈ S” verifiable against `ref_digest`

**Requirements.**

* Binding: cannot open digest to two different sets
* Efficient membership proofs (proof size/verify cost bounded enough for mempool admission)
* Supports windowed expiry semantics (either by removing elements or by changing epoch stream)

**Rationale.**

* This is the cryptographic backbone of option A without leaking dependency links.

---

## 5. Protocol Objects and Wire-Level Semantics

This section defines the **meaning** of the data that flows through the network. It does not mandate serialization, but it mandates fields, their semantics, and verification binding.

### 5.1 Transaction Container: `TxEnvelope`

**Object.** A user submits a single object that is sufficient for admission:

`TxEnvelope := (ciphertext, N, π_leaf, π_dep, ref_epoch, ref_digest, public_meta)`

Where:

* `ciphertext`: encrypted transaction payload (includes call data, recipient, value, gas fields as plaintext *inside*).
* `N`: nullifier (public), used for dedup/RBF and for nullifier-set tracking.
* `π_leaf`: proves intrinsic validity + solvency + freshness under privacy.
* `π_dep`: proves dependency satisfaction for future tx support under privacy.
* `ref_epoch/ref_digest`: binds `π_dep` to a specific reference set snapshot.
* `public_meta`: protocol-selected public fields (you chose **public price**; gas policy to be decided).

**Rule TX1 (single-shot submission).** A TxEnvelope MUST be verifiable in isolation given:

* chain headers/state roots within freshness window,
* and public reference-set artifacts (ref_digest streams / deltas / tick artifacts),
  without requiring interactive disclosure of sender/nonce/linkage.

**Rationale.** “Two-phase submit” breaks UX and tends to create linkable patterns. GhostPool targets one-shot broadcast with bounded verification latency.

---

### 5.2 Nullifier

**Definition.**

* `N := H("NULLIFIER" || sk || nonce)` (plus the global domain separation prefix from Section 3.2)

(You are currently simplifying to `H(sk||nonce)`; this spec treats purpose tags and chain binding as mandatory.)

**Semantics.**

* Uniquely identifies a (hidden) `(sender, nonce)` pair.
* Provides a stable dedup key without revealing sender/nonce.

**Rule NF1 (uniqueness expectation).**

* For a fixed `(sk, nonce)`, `N` is deterministic.
* Collisions are assumed infeasible.

**Rule NF2 (mempool handling).**

* Nodes MUST treat envelopes sharing `N` as conflicting candidates for the same hidden nonce position and apply a deterministic replacement policy (defined later under mempool policy).

---

### 5.3 Public metadata: `public_meta`

You have an explicit design fork here. In this iteration:

**Chosen baseline (your latest direction).**

* `price(tx)` is **public** (plain).
* `gas_limit` may be public or policy-bound; this section defines the hook, not the final choice.

**Minimal required fields (baseline).**

* `price`: a scalar used by nodes/builders for prioritization and/or economic DoS policy.
* `declared_gas_limit` (optional in baseline, required if you implement α-occupancy/oversubscription policies later).
* Any version/flags needed to interpret the envelope.

**Rule META1 (binding).**

* Any public metadata that affects admission or builder selection MUST be cryptographically bound to:

  * the ciphertext (or a transaction commitment inside the leaf proof),
  * and the leaf proof statement.
    Otherwise attackers can “bait-and-switch” metadata after proof generation.

**Rationale.**

* If price is public and used for RBF/prioritization, it must be non-malleable.

---

### 5.4 Reference-set artifacts

GhostPool needs a way for users to target a specific reference set snapshot and prove membership against it.

**Objects.**

* `RefSnapshot := (producer_id, epoch_id, ref_digest, params_hash)`
* `RefDelta := (producer_id, epoch_id -> epoch_id+1, Δ, params_hash)` (optional but recommended)
* `TickArtifact := (producer_id, tick_id, epoch_id, Π_tick, batch_commit, Δ_additions, params_hash)` (high-level; detailed later)

**Rule REF1 (epoch binding).**

* `π_dep` MUST bind to a specific `(producer_id, epoch_id, ref_digest)` tuple.
* Nodes MUST reject `π_dep` if the referenced snapshot is outside freshness bounds (Section 6/9 later).

**Rationale.**

* This is what prevents “I used a 2-week-old set” attacks that would otherwise allow stale parents and DoS.

---

### 5.5 Proof public inputs: canonical shape

To keep interfaces stable, the protocol specifies the *minimum* public inputs each proof must bind to.

#### Leaf proof public inputs MUST include:

* `N` (nullifier)
* a commitment to `ciphertext` (or the ciphertext itself, if you prefer; commitment is usually better)
* chain binding: `chain_id`, `protocol_id`, `version`
* a freshness anchor identifier:

  * either a block header hash/root `hdr` within window,
  * or a state root identifier within window (policy-defined)
* `public_meta` commitment (if public meta is used)

#### Dependency proof public inputs MUST include:

* `(producer_id, epoch_id, ref_digest)`
* `N` (recommended) or a tx commitment that is already bound by leaf proof
  (binding dep proof to the specific tx prevents proof swapping across envelopes)

#### Tick proof public inputs MUST include:

* `(producer_id, tick_id, epoch_id)`
* commitment to the included batch (e.g., Merkle root over `tx_key`s or over full TxEnvelopes)
* commitment to the resulting reference-set update (e.g., `Δ_additions` commitment or next `ref_digest`)

**Rationale.**

* These bindings eliminate replay/mix-and-match attacks while keeping the proof systems swappable.

---

### 5.6 Immediate implications for later sections

This section intentionally does *not* define:

* the exact contents of plaintext payload,
* exact membership-proof construction,
* exact tick aggregation recursion layout.

Those will be constrained later by the **admission rules**, **future-tx semantics**, and **window/pruning rules**—but the object model and binding rules here must remain stable.

## 6. Reference-Set Semantics and Windowing

GhostPool’s future-transaction support is built on a **windowed, verifiable reference set** of nullifiers. This section defines *what that set means*, *how it evolves*, and *what freshness constraints nodes enforce* so that (a) future tx can be admitted without revealing links, and (b) stale-state spam cannot live forever.

### 6.1 The Windowed Verified-Nullifier Reference Set `S_epoch`

**`S_epoch` (a.k.a. “Verified Set”)** is the set of nullifiers that a node treats as *eligible parents* for future transactions **at a particular epoch**.

At the protocol level, `S_epoch` MUST satisfy:

* **Membership meaning:**
  If a nullifier `P ∈ S_epoch`, then the network has a *public artifact* implying that “`P` corresponds to some admitted transaction under GhostPool rules,” *without revealing the sender/nonce or link structure*.

* **Windowed meaning:**
  `S_epoch` is not “all history forever.” It is interpreted under a block-based window `W`:

  * elements are retained only as long as they are relevant for admitting future tx and preventing stale-proof DoS.

* **Reference binding:**
  There exists a public digest `ref_digest_epoch = CommitSet(S_epoch)` (abstract commitment interface), and dependency proofs are defined **relative to that digest**.

**What `S_epoch` is NOT:**

* It is **not** a globally agreed set (no consensus).
* It is **not** required to be identical across nodes at the same wall-clock time.
* It is **not** required to contain the entire chain’s historical nullifiers.

This is intentional: GhostPool is designed for a **divergent mempool model** where convergence is best-effort.

---

### 6.2 How `S_epoch` Is Constructed (sources: chain confirmations + tick artifacts)

A node constructs and maintains `S_epoch` from two sources:

#### Source A — On-chain confirmed nullifiers (canonical chain view)

When a node observes that a transaction is *confirmed on-chain*, it extracts the corresponding nullifier(s) and adds them to a **confirmed cache**.

* Define `ConfirmedNullifiers(h)` as the set of nullifiers the node believes are confirmed within its accepted-finality view at height `h`.
* The node MUST maintain a retention policy for confirmed nullifiers covering at least the freshness window needs (see 6.3).

**Why this matters:** confirmed nullifiers are the strongest anti-stale signal. If a user submits an old proof (anchored at `h-10`) but the nullifier was already spent by `h`, the node should be able to detect and reject quickly.

#### Source B — Tick artifacts (off-chain verified admission)

Whenever a node receives a valid `TickArtifact` with a valid `Π_tick`, it learns that a batch of envelopes has been admitted under the protocol rules.

* Each accepted TickArtifact contributes **additions** (at minimum) to a node’s view of “verified nullifiers.”
* Let `VerifiedAdds_epoch` be the set of nullifiers added by tick artifacts up to epoch `epoch`.

**Protocol requirement:** a node’s `S_epoch` MUST be derivable from public artifacts (chain + tick artifacts) plus the node’s local policy parameters.

---

### 6.3 Freshness Rules (accepted roots / accepted epochs)

Freshness exists to prevent *stale-proof resource attacks* and to make “membership in `S_epoch`” meaningful.

GhostPool enforces freshness at two layers:

#### 6.3.1 Freshness of the **leaf anchor** (PAP anchor)

Each `π_leaf` MUST bind to an accepted L1 anchor (e.g., block header hash / state root reference) that the node can validate as “recent enough.”

* **Rule FR-Leaf:** A node MUST reject a `TxEnvelope` whose `π_leaf` anchor is older than `W` blocks relative to the node’s current height `h_now`, i.e., anchor height `< h_now - W`.
* Nodes MUST also apply their configured “accepted root” rule (finality threshold, etc.) as described in Section 2.3.

This prevents “I generated a proof on a very old state and now I can flood mempools cheaply” from sticking around indefinitely.

#### 6.3.2 Freshness of the **reference digest** (dependency anchor)

Each `π_dep` binds to `(producer_id, epoch_id, ref_digest)`.

* **Rule FR-Dep:** A node MUST reject `π_dep` if the referenced `(producer_id, epoch_id)` is outside an acceptance window tied to `W` (or a derived “epoch freshness” limit).
  Concretely: nodes maintain a cache of recent reference snapshots; `π_dep` must reference one that is still considered active.

**Implementation freedom (protocol-level):**

* You can measure “epoch freshness” either by:

  * mapping epochs to a block height range (recommended), or
  * mapping epochs to local time/tick time (less robust under network delay).
* But **the rule must be monotonic and bounded**: old `ref_digest` eventually becomes unacceptable.

---

### 6.4 Ref Digest Evolution and Epoch Transitions

GhostPool does not require a single canonical “global epoch,” but it requires that within a **reference stream** (identified by `producer_id`) epochs are coherent.

For each `(producer_id)`, define an ordered stream:

`RefSnapshot(producer_id, epoch_id) = (ref_digest_epoch, params_hash, optional metadata)`

**Transition rule:**

* `epoch_id` MUST be strictly increasing for a given `producer_id`.
* A node that accepts snapshots from `producer_id` MUST verify:

  * `params_hash` matches the configured parameters for GhostPool (Section 3.3),
  * and the new snapshot is either:

    * directly justified by a TickArtifact (`Π_tick` + `Δ_additions`), or
    * justified by a `RefDelta` update artifact (if used).

**Minimum required evolution semantics (even without explicit deletions):**

* The reference stream MUST provide enough information for nodes to:

  1. accept additions, and
  2. apply expiry rules consistently (Section 9 later).

If the digest scheme supports deletions, nodes MAY encode window expiry as deletions. If not, expiry is handled by local TTL policy plus “freshness acceptance” and “cascade eviction.”

---

### 6.5 Reorg / Finality Handling (protocol-level expectations)

Because GhostPool anchors `π_leaf` to L1 roots and uses on-chain confirmations as strong signals, reorg behavior must be specified.

**Protocol expectation:**

* Nodes have an **accepted-finality rule** (Section 2.3): e.g., “treat blocks deeper than `k_final` as final.”
* `π_leaf` anchors MUST reference blocks that the node considers acceptable under that rule.

**Reorg handling requirements:**

* If a reorg occurs within the non-final range:

  * nodes MUST update `ConfirmedNullifiers` accordingly (remove nullifiers that are no longer confirmed; add those newly confirmed),
  * and MUST re-evaluate any invariants that depended on those confirmations (notably: stale-proof filtering and pool eviction triggers).
* TickArtifacts that are *logically tied* to reorged-away anchors (if your implementation includes such tying) MUST become unacceptable once their anchor is invalid under the node’s chain view.

**What the protocol does not guarantee under deep reorgs:**

* GhostPool does not attempt to give consensus-level safety. Deep reorgs can force mempool churn; that’s acceptable as long as the node remains DoS-resilient and privacy goals remain intact.

---

## 7. Private Admission Protocol (PAP): Leaf Proof Semantics

The Private Admission Protocol is how a node can admit an encrypted transaction **without learning sender, nonce, or dependencies**, while still enforcing Ethereum-style validity checks that matter for mempool safety.

### 7.1 Goal and Privacy Rationale

**Goal:** enable admission checks typically performed in a transparent mempool:

* authorization (signature),
* chain binding and intrinsic validity,
* nonce correctness (in a privacy-preserving sense),
* solvency (upper-bound affordability),
* and anchor freshness,
  while revealing only what GhostPool explicitly chooses to reveal (e.g., nullifier and selected public metadata).

**Key privacy constraints:**

* The leaf proof MUST NOT reveal:

  * sender identity,
  * nonce,
  * account balance,
  * recipient/value/call data,
  * parent pointer or link.
* The leaf proof MUST be compatible with dependency hiding: even if a parent transaction later becomes public on-chain, observers should not be able to determine which child depended on it.

---

### 7.2 Leaf Proof Statement (what `π_leaf` proves)

Each `TxEnvelope` contains `π_leaf` proving the existence of a hidden witness consistent with the ciphertext and public bindings.

Let the encrypted payload (conceptually) contain:

* `tx_payload = (to, value, calldata, gas_limit, price, chain_id, …)`
* `auth = (pk_sender, σ)` or equivalent authorization material

Let witness include:

* `sk_sender` (or an equivalent secret proving authorization),
* `nonce` (private),
* account-state witness at anchor: `balance_anchor`, `nonce_anchor`, plus inclusion path if applicable.

**Leaf statement MUST include:**

#### (A) Binding and integrity

* The ciphertext binds to the statement:
  `π_leaf` proves that it is about this `ciphertext` (or a commitment to it).
* Chain/protocol binding: the payload is for the correct `(chain_id, protocol_id, version)`.

#### (B) Nullifier correctness (privacy-preserving nonce handle)

* The prover knows `sk_sender` and `nonce` such that:
  `N = H("NULLIFIER" || sk_sender || nonce)`
  where `N` is the public nullifier carried in the envelope.

This ensures `N` is a consistent handle for “the hidden (sender, nonce)” without revealing either.

#### (C) Authorization / signature

* The transaction is authorized by the hidden sender secret.
  How you realize this depends on your signature interface:

  * either prove verification of an ECDSA signature inside ZK, or
  * use a ZK-friendly signature and define how that maps to Ethereum authorization semantics.

At the protocol level, the required outcome is:

* “only the rightful sender can produce a valid leaf proof for spending this account.”

#### (D) Intrinsic validity and well-formedness

At minimum:

* the decrypted payload has a well-formed structure,
* chain id matches,
* intrinsic gas constraints are respected (as a function of calldata size, etc.) *if you want to enforce them at admission*.

(You can choose to keep some intrinsic checks out-of-scope for the first build, but then call that out explicitly as a PAP limitation.)

#### (E) Solvency upper bound (your corrected intent)

The leaf proof MUST enforce a **worst-case affordability** bound relative to declared execution resources.

A standard upper bound is:

`balance_anchor ≥ value + gas_limit * price`

Where:

* `gas_limit` and `price` are taken from the payload and/or public metadata (but MUST be bound consistently).
* `balance_anchor` is derived from the anchor state (root tx) or tracked through the dependency model (dependent tx) depending on your design.

**Important:** This is *not* the α-occupancy fee rule. α-occupancy is a *builder/economic policy* and belongs elsewhere.

#### (F) Anchor inclusion and freshness (root-aware)

For transactions that are “root-anchored” (i.e., they claim to start from an on-chain state):

* the proof MUST show that the sender account state `(balance_anchor, nonce_anchor)` is included in an accepted anchor root (e.g., MPT inclusion under a state root).
* the proof MUST bind to an anchor identifier (block header hash or state root reference).

Freshness then comes from **node policy FR-Leaf** (Section 6.3): anchors older than `W` are rejected.

#### (G) “Dependent-aware” consistency hooks (future-tx compatibility)

To support future tx without revealing links, the leaf proof MUST be compatible with the dependency proof.

At minimum, for `nonce > 0`, the witness can define:

`P = H("NULLIFIER" || sk_sender || (nonce - 1))`

But **`P` is not revealed** by `π_leaf`. Instead, GhostPool relies on `π_dep` (Section 8) to prove that this hidden `P` is in a reference set, without linking.

To prevent proof swapping across envelopes, `π_leaf` SHOULD additionally bind a stable transaction commitment such as:

`tx_commit = H("TX-COMMIT" || ciphertext || N || public_meta || anchor_id || ref_digest)`

and include `tx_commit` as a public input. Then `π_dep` can also bind to `tx_commit`.

---

### 7.3 Public Inputs and What They Reveal

A conforming leaf proof MUST expose only protocol-approved public inputs. A typical minimal set:

* `N` (nullifier)
* `ciphertext_commit` (or the ciphertext itself if acceptable)
* `anchor_id` (block header hash / root reference)
* `chain_id`, `protocol_id`, `version`
* `public_meta_commit` (or explicit public fields like `price`, maybe `gas_limit`)
* optionally `tx_commit` (recommended binding handle)

**Explicitly revealed by design:**

* Nullifier (`N`) is public.
* Price is public if you choose the “plain price” policy.
* Anything else should be treated as *metadata leakage surface* and justified if included.

---

### 7.4 Node Verification Rules (high-level order of checks)

To be DoS-resilient, nodes MUST apply checks from cheapest to most expensive.

**Recommended verification order:**

1. Envelope size/format caps (cheap reject)
2. Domain/version/chain binding checks (cheap)
3. Nullifier dedup/conflict check (cheap)
4. Anchor freshness check (cheap: compare anchor height to `h_now`)
5. `VerifyLeaf(π_leaf, leaf_public_inputs)` (expensive but bounded)

Then dependency proof verification happens in Section 8 logic (because it depends on having the right reference digest available).

---

### 7.5 Leaf-Level Invariants and Failure Modes

**Invariants enforced by `π_leaf`:**

* **Authorization:** no one can submit on behalf of others.
* **Nullifier consistency:** `N` corresponds to one hidden `(sk, nonce)`.
* **Solvency upper bound at anchor:** user can afford worst-case cost at the anchor state.
* **Freshness bound:** old anchors cannot be used indefinitely.

**Common failure modes:**

* invalid/stale anchors,
* malformed payload,
* insufficient solvency at anchor,
* proof malleability attempts (mitigated by binding inputs),
* implementation mismatch of what fields are committed vs revealed (must be consistent across leaf/dep/tick proofs).

---

## 8. Future Transaction Support: Dependency Membership Protocol

GhostPool supports “future transactions” (nonce > current on-chain nonce) **without revealing who depends on whom**. This is mandatory: it is core to achieving a usable encrypted mempool.

### 8.1 Goal: Future tx without revealing links

We want the following simultaneously:

1. A dependent transaction can be admitted only if its parent exists *somewhere* in a verified set.
2. No party (including aggregators and mempool nodes) learns:

   * which parent it matched,
   * any explicit parent identifier,
   * or a stable linkage tag that becomes usable once the parent is confirmed on-chain.

This is why GhostPool uses **membership proofs against a committed set** rather than explicit parent pointers.

---

### 8.2 Dependency Proof Statement (what `π_dep` proves)

Let:

* `P = H("NULLIFIER" || sk_sender || (nonce - 1))` be the *parent nullifier* computed from the same hidden sender secret and hidden nonce.
* `S_epoch` be the reference set committed by `ref_digest_epoch`.

**Dependency statement:**

* The prover shows that *there exists a witness `P`* such that:

`P ∈ S_epoch`  (relative to `ref_digest_epoch`)

and that this `P` is consistent with the same transaction witness used in `π_leaf` (via shared binding such as `tx_commit` or `N`).

**Public inputs for `π_dep` MUST include:**

* `(producer_id, epoch_id, ref_digest_epoch)`
* plus a binding handle:

  * either `N`, or (preferably) `tx_commit`

**Zero-knowledge requirement:**

* `π_dep` must not reveal `P`, its position, or any selector that makes `P` recoverable.

---

### 8.3 One-shot Submission Workflow (ref fetch → prove → submit)

GhostPool targets **one-shot submission** (no interactive, no “submit twice”).

**Workflow:**

1. User obtains a recent `RefSnapshot`:

   * `(producer_id, epoch_id, ref_digest_epoch, params_hash)`
     via node RPC or gossip cache.
2. User generates:

   * `π_leaf` bound to a fresh anchor root and `N`
   * `π_dep` bound to `ref_digest_epoch`
3. User broadcasts `TxEnvelope` containing both proofs and the referenced digest tuple.

**Why this works in a divergent mempool:**

* If some nodes don’t yet have that `RefSnapshot`, they can:

  * temporarily classify the tx as “awaiting ref snapshot” (Orphan),
  * fetch the snapshot via gossip sync,
  * then re-run `VerifyDep`.

This preserves one-shot user UX while accepting that verification may be delayed on some peers.

---

### 8.4 Node Classification Rules (Verified vs. Orphan vs. Drop)

Given `TxEnvelope`, a node applies:

1. **Leaf admission prerequisite:**
   If `π_leaf` fails → **Drop**.

2. **Reference digest availability + freshness:**
   If the node does not have `(producer_id, epoch_id, ref_digest)` available:

   * **Orphan** (bounded by policy), and optionally trigger snapshot sync.
     If the digest exists but is stale under FR-Dep:
   * **Drop**.

3. **Dependency verification:**
   If `VerifyDep(π_dep, dep_public_inputs)` succeeds:

   * **VerifiedPool** (eligible for tick aggregation)
     Else:
   * **Orphan** or **Drop** depending on strictness (recommended: Drop if dep proof explicitly fails; Orphan only for “missing snapshot / not yet synced” cases).

**Design intent:**
OrphanPool is for *network asynchrony*, not for “maybe it’ll become valid later.” If the proof is invalid, it won’t become valid.

---

### 8.5 Dependency Unlinkability Invariants (who learns what)

Assuming `π_dep` is ZK and properly bound, the following must hold:

* **External observer:** sees ciphertext + `N` + proofs; cannot infer sender/nonce/parent link.
* **Mempool node:** can verify membership but cannot know which element matched.
* **Aggregator:** even if it batches many tx, it learns only that each tx’s dep proof verifies against some `ref_digest`; it does not learn parent-child mapping.
* **After parent confirmation:** even if the parent nullifier becomes known from the chain, there is no cryptographic handle to test “which child used it,” because children do not carry `P`.

(Residual leakage like timing correlation is out of scope and should be stated as such.)

---

### 8.6 DoS Considerations for Dependency Handling (orphan flooding boundaries)

Future-tx support introduces a new spam surface: attackers can submit many tx referencing obscure or stale digests.

GhostPool mitigates this at protocol-policy level:

* **Bounded reference freshness (FR-Dep):** old digests rejected.
* **OrphanPool caps:** strict maximum size; eviction based on age and/or resource cost.
* **Cheap prechecks before `VerifyDep`:**

  * verify snapshot exists and is fresh,
  * verify envelope binds to the snapshot tuple,
  * then run `VerifyDep`.
* **No global lookup fragility:**
  Dependency is verified per-tx. A single invalid tx does not “poison” a batch because batch formation (tick aggregation) selects only already-verified entries.

This also answers the typical concern: “if we used a single global LogUp sumcheck over the whole batch, one bad apple breaks everything.” GhostPool avoids that by making membership *local* (per leaf) and aggregation merely *compressive*.

## 9. Mempool Policies: Dedup, Replacement, and Expiry

This section specifies **node-local policy semantics** that are required for GhostPool to remain stable under adversarial load and under natural mempool divergence. These policies are part of the protocol: without them, “future tx” and “tick artifacts” become easy DoS vectors.

### 9.1 Admission Pipeline (protocol-level steps, not code)

Given an incoming `TxEnvelope`, a node processes it through a fixed **semantic pipeline**. The goal is:

* keep *cheap rejects* cheap (Computational DoS),
* prevent unbounded state growth (storage DoS),
* keep pool state consistent with reference-set rules (correctness).

**Pipeline semantics (mandatory ordering constraints):**

1. **Envelope sanity + size caps**

   * Reject if malformed or exceeds caps (ciphertext/proof/artifact size).
   * Rationale: do not waste proof verification on garbage.

2. **Domain/version binding checks**

   * Reject if `(chain_id, protocol_id, version)` mismatch.
   * Reject if binding handles are missing where required (e.g., missing `tx_commit` if used for proof binding).

3. **Nullifier-keyed conflict precheck**

   * Look up `tx_key` (typically `N`).
   * Apply dedup/conflict rules (9.2).
     This occurs *before* proof verification whenever possible.

4. **Anchor/epoch freshness precheck**

   * Reject if `π_leaf` anchor is outside `W` (FR-Leaf).
   * Reject if referenced `(producer_id, epoch_id)` is outside acceptance window (FR-Dep), if already known stale.
   * If the referenced `RefSnapshot` is missing: tentatively **Orphan** (bounded) (see 8.4/11.3).

5. **Verify leaf proof**

   * `VerifyLeaf(π_leaf, leaf_public_inputs) == true` is required to proceed.
   * On failure: reject and apply rate limiting penalties.

6. **Verify dependency proof**

   * If the node has the referenced `RefSnapshot`, check:
     `VerifyDep(π_dep, dep_public_inputs) == true`.
   * Outcomes:

     * success ⇒ enter `VerifiedPool`.
     * explicit failure ⇒ drop (do *not* orphan).
     * missing snapshot ⇒ orphan (bounded), and trigger sync (optional).

7. **Pool insertion + bookkeeping**

   * Insert into the appropriate pool with timestamps/epoch references needed for expiry.
   * Update “seen cache” and any anti-replay / anti-redundancy counters.

**Design intent:**
OrphanPool is a “network lag buffer,” not a “maybe it becomes valid later” buffer.

---

### 9.2 Dedup and Conflict Rules (same nullifier / `tx_key`)

GhostPool uses a deterministic primary key `tx_key` (recommended: the public nullifier `N`). Nodes MUST prevent unbounded duplicates and MUST define what “conflict” means.

#### 9.2.1 Definitions

* Two envelopes conflict if they share the same `tx_key`.
* An envelope is “duplicate” if it is byte-identical (or has identical commitments) to a stored entry.

#### 9.2.2 Required semantics

A conforming node MUST implement:

* **Dedup acceptance rule:**
  If an identical envelope is already stored, the node MAY ignore the new copy (do not re-verify proofs).

* **Conflict handling rule:**
  If a different envelope arrives with the same `tx_key`, the node MUST apply a replacement policy (9.3) or a strict “first-seen wins” rule.

**Why this matters:**
Nullifier collisions are the natural equivalent of “same sender+nonce” conflicts in Ethereum mempool. If you do not decide what happens, attackers can force O(n) churn or indefinite storage amplification.

---

### 9.3 Replacement Policy (RBF-like semantics, if enabled)

Replacement exists to support benign updates (e.g., fee bumps) and to prevent adversaries from “locking” a key forever with a low-quality submission.

Because GhostPool can keep much metadata private, the replacement rule should depend only on **publicly comparable signals**.

#### 9.3.1 Recommended replacement criterion

If you expose a **plain public price** (your chosen direction), define:

* `ReplaceAllowed(old, new)` if:

  1. `tx_key` matches, and
  2. `new.price >= old.price + Δ_price_min`, and
  3. `new` is at least as fresh as `old` (anchor/epoch not older), and
  4. `new` passes all admission checks.

Where `Δ_price_min` is a global parameter.

If you do **not** want RBF, set `Δ_price_min = +∞` (effectively disable).

#### 9.3.2 Anti-DoS constraints for replacement

Nodes MUST ensure replacement cannot be abused to cause expensive repeated verification:

* A node MAY require the new envelope to pass cheap checks first (size, freshness) before spending proof verification.
* A node MAY impose a per-`tx_key` replacement rate cap within a time window.

**Design intent:**
Replacement should be possible but *not* a free “proof-verification amplification oracle.”

---

### 9.4 Expiry and Pruning Rules (W-window enforcement)

Expiry is how GhostPool prevents stale proofs and dead dependencies from becoming permanent “storage bombs.”

GhostPool uses a global block window `W`. Nodes MAY implement additional shorter TTLs, but MUST enforce at least the protocol minima.

#### 9.4.1 Verified pool TTL

A `VerifiedPool` entry MUST be evicted when any of the following holds:

* **Window expiry:** the leaf anchor becomes older than `W` blocks relative to the node’s current height.
* **Confirmation:** the nullifier is observed as confirmed on-chain (post-inclusion effect; see Section 12.4).
* **Invalidation:** the node learns a reason the entry is no longer admissible under current accepted roots (e.g., reorg invalidated anchor, if you choose that coupling).

#### 9.4.2 Orphan/future TTL

Orphan entries MUST be bounded by a TTL to prevent orphan flooding.

A node MUST evict an orphan when:

* its referenced `RefSnapshot` is now stale under FR-Dep, or
* it has remained unverified beyond `TTL_orphan`, or
* OrphanPool exceeds capacity, using a deterministic eviction policy (e.g., oldest-first).

**Key point:**
Orphan entries should not survive “forever waiting for the network.” That creates an obvious DoS surface.

#### 9.4.3 RefDigest TTL

Nodes maintain a cache of recent `RefSnapshot`s (per `producer_id`). A snapshot MUST be evicted once it becomes outside the allowed epoch freshness window (typically derived from `W`).

If a node evicts a snapshot, any orphan tx that references it becomes un-resolvable and MUST be evicted (cascade eviction rules below).

---

### 9.5 Cascade Eviction Rules (dependency-related eviction semantics)

Dependencies are hidden, but expiry still needs coherent semantics.

GhostPool’s dependency proof binds to a particular `ref_digest_epoch`. Therefore:

* If a node evicts `RefSnapshot(producer_id, epoch_id)`, it MUST also evict (or hard-reject upon revalidation) any tx whose `π_dep` references that snapshot, because the node no longer treats that snapshot as an acceptable basis for membership.

Similarly:

* If a node invalidates an entry due to stale leaf anchor (FR-Leaf), it MUST not keep dependents around “hoping the parent returns,” because future-tx admission is **not** via explicit parent pointers; it is via a bounded reference set.

**Design intent:**
Cascade eviction prevents a “dead epoch” from keeping an orphan pool alive indefinitely.

---

### 9.6 Policy Invariants (what must always be true)

A conforming node MUST maintain the following invariants:

1. **Bounded state:**
   `|VerifiedPool| ≤ cap_verified`, `|OrphanPool| ≤ cap_orphan`, `|FuturePool| ≤ cap_future`.

2. **Freshness safety:**
   No entry remains in VerifiedPool if its leaf anchor violates FR-Leaf.

3. **Reference binding safety:**
   Any entry that claims dependency membership MUST remain tied to a snapshot that is still acceptable; otherwise it is evicted.

4. **No key duplication:**
   At most one active envelope exists per `tx_key` (unless you explicitly store historical replaced entries, which is not required).

5. **No “maybe-valid later” on explicit failure:**
   If `VerifyLeaf` or `VerifyDep` fails, the tx is dropped (not orphaned).

---

## 10. Tick Aggregation Protocol (Mandatory)

Tick aggregation is what makes GhostPool scale: it compresses many per-tx admission checks into artifacts that are cheap to verify and helpful for reconciliation in a divergent mempool network.

### 10.1 Goal: Minimize network-wide verification cost and aid convergence

Tick aggregation MUST provide:

* **Cost amortization:** nodes/builders can verify a compact artifact rather than re-verifying a large set of individual proofs repeatedly.
* **Convergence aid:** dissemination of tick artifacts reduces view divergence by shipping “what I verified” as a public object.
* **DoS resilience:** aggregation must not create a single fragile global check that is easy to poison.

---

### 10.2 Tick Lifecycle and Batch Selection Semantics

Time is partitioned into ticks of length `T_tick`. Each node may act as an aggregator for its local view.

Per tick, an aggregator:

1. selects up to `B_max` entries from its `VerifiedPool` eligible under local policy,
2. forms a batch commitment over the selected envelopes (commitment semantics are implementation-flexible but must be binding),
3. produces a `TickArtifact`.

**Batch selection semantics MUST specify (at least):**

* eligibility: only entries already verified for both leaf+dep,
* freshness: selected entries still within FR-Leaf/FR-Dep acceptability at time of selection,
* determinism requirements: *not required globally*. (Nodes can pick different batches.)

**Design intent:**
Tick artifacts are “best-effort summaries,” not consensus blocks.

---

### 10.3 Tick Proof Statement (what `Π_tick` attests)

A `TickArtifact` contains a proof `Π_tick` that attests to a **batch-level statement**. At protocol level, the statement MUST imply:

1. **Batch binding:**
   `Π_tick` is bound to a batch commitment `batch_commit` that uniquely identifies the set of envelopes.

2. **Admission validity:**
   For each envelope in the committed batch:

   * its `π_leaf` verifies under the configured parameters and the declared public inputs, and
   * its `π_dep` verifies relative to the referenced snapshot tuple it carries.

3. **No extra leakage:**
   `Π_tick` MUST NOT reveal any dependency mapping between the batch elements.

4. **Anti-replay binding:**
   `Π_tick` MUST bind to `(producer_id, tick_id, chain_id, protocol_id, version)` so that artifacts cannot be replayed across domains.

**Note on “orphan-free”:**
Because dependency membership is already enforced per tx via `π_dep`, the tick statement does **not** need an extra “global orphan-free” constraint. This is deliberate: it avoids a single fragile global check.

---

### 10.4 Artifact Dissemination Semantics (what is gossiped)

A node that produces a `TickArtifact` SHOULD gossip it to peers. A `TickArtifact` minimally includes:

* `(producer_id, tick_id, epoch_id)` (identifiers)
* `Π_tick`
* `batch_commit`
* `RefDiff` (or an equivalent “verified nullifier additions” payload) for this tick:

  * at minimum: the set of nullifiers newly verified by this artifact, or a commitment + retrieval mechanism.

**Rationale:**
Peers need to update their reference sets. Without a diff (or a way to derive it), artifacts become less useful for convergence.

---

### 10.5 Artifact Acceptance Rules (how nodes update state upon receipt)

When a node receives a `TickArtifact`:

1. **Cheap checks:** size caps, domain binding, tick_id monotonicity rules (per producer), etc.
2. **Verify tick proof:** `VerifyTick(Π_tick, tick_public_inputs)` must succeed.
3. **State updates on accept:**

   * incorporate the artifact’s nullifier additions into the node’s verified-set construction for the relevant epoch,
   * store the `RefSnapshot` / `RefDiff` material needed for users to reference it in `π_dep`,
   * optionally record `batch_commit` as “seen/verified” for synchronization.

**Important:**
Receiving an artifact does not require receiving all ciphertexts in that batch immediately. Data availability can be handled separately (see Section 11), as long as the reference-set semantics remain coherent.

---

### 10.6 Fault Isolation Semantics (protocol expectations, not algorithms)

Tick aggregation MUST be **robust** against adversaries trying to poison aggregation.

Protocol expectation:

* Aggregators MUST only include transactions in tick batches that have already passed individual verification (leaf+dep).
  This ensures that a single invalid `TxEnvelope` cannot make `Π_tick` fail.

* Nodes SHOULD treat a failing `TickArtifact` (invalid `Π_tick`) as a strong signal of maliciousness or corruption and apply peer penalties.

This avoids the “one bad apple breaks the batch and we can’t find the culprit” failure mode that would occur if the batch correctness relied on a single global sumcheck over unvetted items.

---

### 10.7 Aggregation Invariants (soundness, replay resistance, monotonicity)

A conforming implementation MUST uphold:

1. **Soundness:**
   Accepting `Π_tick` implies every batched tx met PAP + dependency membership checks at the time the artifact was created (relative to its bound public inputs).

2. **Replay resistance:**
   `Π_tick` cannot be replayed across chain/protocol/version; it is bound via domain separation.

3. **Producer-local monotonicity:**
   For each `(producer_id)`, `tick_id` is strictly increasing. Nodes MAY accept out-of-order delivery, but MUST be able to detect duplicates/replays.

4. **No dependency leakage:**
   Nothing in `TickArtifact` should allow reconstructing parent-child edges.

---

## 11. Gossip, Synchronization, and View Reconciliation

This section specifies how GhostPool behaves under the “default reality” of a mempool: partial propagation, adversarial delay, and divergent local views.

### 11.1 Tx Gossip Semantics (what is forwarded, what may be dropped)

Nodes participate in best-effort gossip of `TxEnvelope`s.

Protocol-level semantics:

* Nodes MAY forward:

  * all valid envelopes,
  * only those entering VerifiedPool,
  * or a policy-limited subset (rate limiting).
* Nodes MAY drop envelopes that:

  * fail cheap checks,
  * are stale (FR-Leaf/FR-Dep),
  * are duplicates or inferior replacements,
  * exceed local capacity.

**Non-goal reminder:**
GhostPool does not guarantee censorship resistance at the mempool layer. Gossip is best-effort.

---

### 11.2 Tick Artifact Gossip Semantics

Tick artifacts are the primary convergence tool and SHOULD be prioritized for propagation over raw tx payloads, because:

* they are compact,
* they let peers update reference sets,
* they reduce redundant verification work.

Nodes SHOULD:

* gossip valid `TickArtifact`s promptly,
* keep a recent cache indexed by `(producer_id, tick_id)`.

Nodes MAY:

* gossip only summaries/headers for artifacts and serve full artifacts on demand (implementation freedom), as long as verification remains possible.

---

### 11.3 Joining/Late Sync (how a node catches up to recent epochs)

A joining node needs recent `RefSnapshot`s to verify incoming dependent tx and to serve users a fresh reference digest.

Protocol expectation:

* Nodes MUST support some mechanism (RPC or gossip pull) to fetch:

  * recent `TickArtifact`s (or at least recent `RefSnapshot`s / `RefDiff`s),
  * within the acceptance window derived from `W`.

A joining node can:

1. fetch the latest accepted snapshots for several producers,
2. verify them (via `VerifyTick`),
3. construct its local `S_epoch` view and begin verifying dependent tx.

This preserves one-shot UX: users can request a digest from any node that has synced enough artifacts.

---

### 11.4 Handling Conflicts and Partial Views (no global set assumption)

Because `S_epoch` is not globally agreed, GhostPool must define what “valid submission” means in a partial view.

Core rule:

* A dependent tx is valid **relative to the referenced snapshot** it binds to.
  If a node does not yet have that snapshot, it may temporarily orphan, but once it obtains it, verification becomes deterministic.

Therefore, nodes should reconcile partial views by exchanging:

* tick artifacts (preferred),
* reference snapshots/deltas,
* and optionally tx envelopes for data availability.

**What is not expected:**

* perfect agreement on the contents of `S_epoch` at any instant.
* a global “final” mempool set.

---

### 11.5 Network-DoS Controls (rate boundaries at the protocol level)

GhostPool must explicitly bound the impact of network-level spam.

Protocol-level controls (mandatory in spirit; exact policy is configurable):

* **Per-message size caps** (already part of 9.1).
* **Per-peer rate limits** on:

  * envelope submissions,
  * tick artifacts,
  * snapshot/delta requests.
* **Prioritized verification:**
  tick artifacts and reference snapshots may be verified before large volumes of envelopes.
* **Backpressure:**
  if pools are full, nodes drop new entries deterministically (oldest-first or lowest-priority first) rather than expanding state.

**Design intent:**
Even if an attacker controls many peers, the node’s verification and storage costs should remain bounded by configured caps, preventing computational resource exhaustion.

---

## 12. Builder / Proposer Interface and Inclusion Semantics

This section specifies what a block builder (or proposer + builder pipeline) must be able to do with GhostPool artifacts, and what correctness/privacy properties the inclusion path must preserve. The goal is to let builders safely include encrypted transactions *without* needing mempool-internal trust or dependency revelation.

### 12.1 What Builders Receive and Trust (artifacts and minimal checks)

A builder interacts with GhostPool primarily via **TickArtifacts** (and optionally raw `TxEnvelope`s). The protocol does not assume the builder shares the mempool’s full view.

#### 12.1.1 Builder inputs

A builder SHOULD be able to obtain:

* **TickArtifacts** from one or more producers (mempool nodes acting as aggregators), each containing:

  * `(producer_id, tick_id, epoch_id)`
  * `Π_tick`
  * `batch_commit`
  * `RefDiff` (or equivalent nullifier-addition payload)
* **Transaction payload availability** for the batch:

  * Either the builder already has the `TxEnvelope`s corresponding to `batch_commit`, or
  * The builder can fetch them via an out-of-band retrieval mechanism (implementation-defined).

> Protocol-level requirement: there MUST exist a mapping from `batch_commit` to the set of `TxEnvelope`s that the tick attests to, even if the retrieval transport is unspecified.

#### 12.1.2 Minimal trust model

Builders trust only **cryptographic validity**, not the producer’s honesty. Specifically:

* A builder MUST treat `Π_tick` as the authoritative evidence that the batch’s `TxEnvelope`s satisfy the admission statements (leaf + dependency).
* A builder MUST NOT need any private information (sender, nonce, parent pointers, plaintext fields) to validate admissibility.

#### 12.1.3 Minimal checks by the builder

Before inclusion, a builder MUST be able to perform:

1. **Tick proof verification**
   `VerifyTick(Π_tick, tick_public_inputs) == true`.

2. **Artifact/batch binding checks**
   Ensure `Π_tick` is bound to `batch_commit`, the domain tags, and `(producer_id, tick_id, epoch_id)`.

3. **Envelope integrity checks (optional but recommended)**
   Check that each `TxEnvelope` is well-formed and matches the batch commitment (e.g., via inclusion in the batch digest).

**Design intent:** Builders should not re-run per-tx leaf+dep verification if `Π_tick` is valid; that’s the whole point of aggregation.

---

### 12.2 Inclusion Preconditions (what must hold before inclusion)

A transaction (or batch) is eligible for inclusion if the following protocol-level preconditions hold.

#### 12.2.1 Precondition: admissibility

A `TxEnvelope` is admissible for inclusion if it is covered by a valid `TickArtifact`:

* The builder has a valid `Π_tick` for the batch containing that envelope.
* The builder can bind the envelope to the batch commitment covered by `Π_tick`.

#### 12.2.2 Precondition: non-duplication (nullifier uniqueness)

A builder MUST ensure it does not include two envelopes with the same `tx_key` (nullifier). This is enforced as an **inclusion-path invariant** (see 12.5).

At minimum:

* Within the candidate block, no duplicate `tx_key`s.
* Relative to chain history, duplicate inclusion SHOULD be rejected by the chain execution/validation rules (the chain’s double-spend semantics). GhostPool’s artifacts are designed to reduce the chance of wasted space, but chain-level enforcement remains the final arbiter.

#### 12.2.3 Precondition: public metadata constraints (if any)

If the protocol includes public metadata fields that affect builder selection (e.g., plain `price`, public `gas_limit`), builders MAY apply local ordering/packing strategies. GhostPool does not standardize builder economics, but it standardizes what can be trusted.

---

### 12.3 Decryption / Execution Timing Assumptions (what is out-of-scope vs. required)

GhostPool is an encrypted mempool admission + aggregation layer. The precise mechanics of payload decryption are intentionally decoupled, but the spec must still describe **when decryption happens** and what is assumed about it.

#### 12.3.1 Required: decryption is not needed for admission

* Leaf/dependency verification MUST be possible without decryption.
* Tick proof verification MUST be possible without decryption.

#### 12.3.2 Required: decryption occurs no earlier than inclusion-time

GhostPool’s privacy target assumes that **plaintext** is not revealed to the public mempool network. Therefore:

* Nodes/aggregators MUST treat ciphertext as opaque.
* Builders SHOULD decrypt only when constructing a candidate block (or immediately prior), not during mempool selection.

This is not a cryptographic enforcement by GhostPool alone (it depends on the encryption and key-release mechanism), but it is a **protocol assumption** required for the privacy claims.

#### 12.3.3 Out-of-scope but must be consistent

GhostPool does not fix:

* who releases decryption keys,
* threshold/committee mechanics,
* slashing for key withholding,
* builder-operator side agreements.

However, whatever mechanism is chosen MUST satisfy:

* confidentiality against mempool observers until the intended decryption phase,
* binding between ciphertext and the transaction that will be executed on-chain (no “ciphertext swap” attacks).

---

### 12.4 Post-Inclusion Effects (confirmed nullifiers, eviction triggers)

After a block is produced and accepted by the chain, nodes must reconcile mempool state with chain confirmations.

#### 12.4.1 Confirmed nullifier processing

When a node observes a confirmed block that includes GhostPool transactions:

* The node MUST add the included transactions’ `tx_key`s (nullifiers) to its **confirmed/spent** cache.
* The node MUST evict any mempool entries with the same `tx_key` from all pools (Verified/Orphan/Future).

This is the protocol’s primary “garbage collection” path and prevents replays.

#### 12.4.2 Triggered pruning and pool updates

On confirmation, nodes SHOULD also:

* prune any stale or now-hopeless orphans (e.g., those referencing expired snapshots),
* update reference-set construction inputs for subsequent epochs (Section 6).

#### 12.4.3 Interaction with tick artifacts

Tick artifacts are not consensus, so:

* A `TickArtifact` may attest to admissibility for tx that never get included.
* Inclusion determines finality; after inclusion, any other envelope with the same nullifier is invalid for inclusion and should be removed.

---

### 12.5 Inclusion-Path Invariants (no double-inclusion by nullifier, etc.)

The inclusion path MUST preserve several invariants that make the protocol coherent end-to-end.

1. **No duplicate nullifiers in a block**
   A builder MUST not include two envelopes with the same `tx_key`.

2. **No post-confirm replay**
   Once a nullifier is confirmed, nodes and builders MUST treat any further appearance as invalid (drop/ignore).

3. **Batch integrity**
   A builder MUST NOT include an envelope “claimed” by a tick proof unless it can be bound to the proven `batch_commit`.

4. **No dependency leakage requirement**
   Builder selection and inclusion MUST NOT require revealing dependency edges; the protocol’s admission + tick proof is the only admissibility signal required.

5. **Domain separation invariants**
   Builders MUST reject artifacts/envelopes not bound to the correct `(chain_id, protocol_id, version)`.

---

## 13. Security Properties and Invariants (Consolidated)

This section summarizes GhostPool’s security goals as **explicit properties**, with the minimum assumptions they rely on. It is deliberately implementation-agnostic: it tells you what must be true, not how to code it.

### 13.1 Privacy Claims (by adversary model)

GhostPool’s privacy is defined relative to specific adversaries. “Privacy” here means: the protocol transcript (gossip + artifacts) does not allow the adversary to learn protected fields or relations beyond what is unavoidable.

#### 13.1.1 Sender/nonce/value confidentiality

**Claim (Confidentiality):**
For any adversary that observes network traffic and stored artifacts (including malicious mempool nodes and aggregators), the following remain hidden, except with negligible advantage:

* sender identity (address/public key),
* nonce,
* calldata / recipient / value,
* signature details (beyond what is necessary for proof verification),
* plaintext gas price (if private).

**Assumptions used:**

* payload encryption confidentiality (AE security),
* ZK proof zero-knowledge for leaf/dep/tick proofs,
* domain separation prevents cross-protocol inference.

#### 13.1.2 Dependency unlinkability (including against aggregators)

**Claim (Unlinkability):**
Given a set of admitted envelopes and all tick artifacts, an adversary cannot determine which envelope is the parent of which other envelope (beyond guessing) even if:

* the adversary is the producing aggregator,
* the adversary sees a parent later confirmed on-chain.

This is the “Level-4 dependency cloaking” target.

**Assumptions used:**

* dependency proof reveals only membership, not the member value nor index,
* tick aggregation reveals batch membership but not a matching relation,
* no explicit parent pointers are exposed at the mempool layer.

#### 13.1.3 Residual metadata leakage (explicitly acknowledged)

GhostPool does NOT claim to hide:

* timing correlations (when a tx is broadcast),
* IP/network-level identifiers (outside scope),
* message sizes (unless padded),
* the fact that a tx exists and is being propagated,
* any fields that are explicitly made public (e.g., plain price/gas_limit if chosen).

The spec’s stance is: these are either handled by separate network privacy systems or treated as acceptable leakage for the base protocol.

---

### 13.2 Admission Soundness and Safety

**Claim (Leaf soundness):**
No adversary can cause an invalid transaction to be accepted into the VerifiedPool *without breaking* the soundness of `π_leaf` or forging signatures (as modeled).

What “invalid” means here is exactly what leaf proof asserts (Section 7): authorization, chain binding, solvency upper bound, anchor inclusion/freshness constraints, etc.

**Claim (Tick soundness):**
No adversary can cause a node/builder to accept a tick artifact that attests to a batch containing envelopes that did not satisfy leaf+dep verification, except with negligible probability (soundness of `Π_tick`).

**Operational safety invariants:**

* Nodes never move a tx into VerifiedPool unless leaf+dep verify under accepted snapshots.
* Builders never include based on unverified artifacts.

---

### 13.3 Future-Tx Soundness (no “parentless” verification)

**Claim (No parentless verification):**
A dependent transaction cannot be verified (admitted as “dependency-satisfied”) unless its dependency proof `π_dep` is valid relative to an accepted reference snapshot.

This ensures that:

* “future tx” submission does not allow arbitrary spam chains with missing parents to enter VerifiedPool,
* admission remains meaningful under view divergence.

**Key nuance:**
Because membership is relative to `RefSnapshot(producer_id, epoch_id)`, a tx may be:

* admissible under one snapshot,
* temporarily unverifiable under another node that lacks that snapshot.

This is not a safety failure; it is network divergence. Safety comes from binding and freshness rules.

---

### 13.4 DoS-Resilience Claims

GhostPool splits DoS into computational and economic components.

#### 13.4.1 Computational DoS (verification/bandwidth/storage asymmetries)

**Goal:** Bound the resource cost per adversarial attempt.

**Protocol-level mechanisms:**

* size caps and cheap rejects before expensive verification (9.1),
* bounded pools and bounded snapshot caches (9.4),
* artifact-first propagation and verification (11.2),
* per-peer rate boundaries (11.5),
* tick aggregation amortizes repeated verification (10.x).

**Claim (boundedness):**
Under configured caps, an attacker cannot force unbounded memory growth or unbounded verification work without also exceeding rate limits/caps that trigger drops.

#### 13.4.2 Economic DoS (as applicable to the chosen public metadata policy)

GhostPool can support an *economic ordering signal* (e.g., plain `price`). The protocol itself does not mandate the fee market; it mandates that whatever public signal exists is:

* well-formed,
* comparable,
* and bound to the envelope/proofs so it cannot be equivocated.

**Claim (economic sanity, conditional):**
If builders select transactions based on a public signal, then:

* adversaries cannot cheaply force builders to waste block construction effort by presenting misleading admissible envelopes, beyond what the chain’s execution rules already allow, assuming the signal is not adversarially malleable.

> Note: full “economic DoS security” depends on the exact fee/price/gas-limit policy. Those details belong in the variants/discussion if they are not fixed.

---

### 13.5 Liveness Claims and Required Assumptions

GhostPool does not promise absolute liveness in a permissionless, adversarial network, but it targets meaningful conditional liveness.

**Claim (conditional liveness):**
If:

* the network is not permanently partitioned,
* at least one honest producer gossips artifacts and snapshots,
* builders include from valid tick artifacts,
* the user submits within the freshness window,

then an honestly generated transaction that remains admissible should eventually be observed and eligible for inclusion.

**Explicit assumptions required:**

* eventual message delivery (best-effort propagation),
* availability of recent snapshots for users (via some node),
* the decryption mechanism eventually releases keys for included ciphertexts (external to GhostPool but necessary for end-to-end usefulness),
* chain finality behaves within the parameters used for freshness rules.

---

## 14. Variants and Design Extensions (Non-Core)

This section lists **compatible protocol variants** and **optional extensions** that can be layered on top of the core GhostPool spec without changing the core correctness story (PAP + dependency membership + tick aggregation + builder inclusion). The intent is to (a) keep the core spec stable for implementation, while (b) preserving “escape hatches” for future papers/iterations.

A key rule: **variants may change what is public metadata**, but MUST NOT introduce a requirement that a permissionless aggregator learns sender identity or explicit dependency links unless the privacy target is explicitly downgraded.

---

### 14.1 Gas Limit / Price Privacy Variants (bucketing, public vs. hidden)

GhostPool’s core requires *some* admission-validity fields (e.g., solvency upper bound) but does not require that all fee-related fields be public. Variants are organized by *what builders see*.

#### 14.1.1 Baseline: Plain `price`, Plain `gas_limit` (high practicality)

* **Public:** `price`, `gas_limit` are explicit in `TxEnvelope.meta`.
* **Pros:**

  * Simplifies builder selection and evaluation.
  * Makes it easy to reproduce “Ethereum-like” sorting behavior.
  * Easiest for debugging and measuring throughput.
* **Cons (privacy):**

  * `gas_limit` can be a fingerprint (especially uncommon limits).
  * `price` + `gas_limit` can leak “intent class” (e.g., complex contract calls vs. simple transfer).
* **Spec impact:** none on core proofs; it only changes what fields appear in the envelope and what builders can optimize for.

#### 14.1.2 Bucketized `gas_limit` (k-anonymity on resource shape)

* **Public:** `gas_bucket_id` (or quantized `gas_limit`), potentially still public `price`.
* **Rule:** a transaction commits to a bucketed/quantized gas limit (e.g., 50k/100k/250k/…).
* **Pros:**

  * Strong reduction of “unique metadata fingerprinting.”
  * Works well with your oversubscription-style packing because builders already pack against a declared resource cap.
* **Cons:**

  * Coarser resource declarations can increase variance in packing and can increase block “slack” in adversarial or skewed workloads.
* **Proof interaction:**

  * Leaf proof must bind to the bucketed value (and verify that the real execution’s maximum declared envelope is consistent with that bucket).
* **Builder semantics:** builder sorts/filters on `gas_bucket_id` rather than exact gas.

#### 14.1.3 Bucketized `price` (usually *not* recommended unless you redesign incentives)

* **Public:** `price_bucket_id`.
* **Pros:**

  * Conceals fine-grained bidding behavior (MEV-ish privacy).
* **Cons:**

  * Destroys price discovery granularity; can create per-bucket manipulation games.
  * Makes evaluation less aligned with real fee markets.
* **Protocol warning:** If you bucketize price, you should specify *tie-breakers* and potential anti-manipulation measures (e.g., per-bucket capacity splitting, randomized tie-breaking, or per-epoch bucket quotas). Otherwise, you can accidentally create new economic DoS vectors.

#### 14.1.4 Hidden `price`, public “DoS-score” only (privacy-forward, market-decoupled)

* **Public:** `dos_score` only (a scalar used for spam resistance / prioritization).
* **Hidden:** actual gas price / fee details remain in ciphertext.
* **Pros:**

  * You can keep “spam resistance ordering” without exposing the real fee logic.
  * Reduces leakage of bidding behavior; may align with CCS-style “privacy-first” goals.
* **Cons:**

  * Builders lose direct fee optimization; you must explain how builders are paid / how this integrates with fee markets.
  * Requires carefully defining what `dos_score` means and how it resists manipulation.
* **Proof interaction:**

  * Leaf proof must bind `dos_score` to something non-malleable (otherwise attacker can claim high score cheaply).
  * You likely need a *soundness story* like: “A user cannot claim a high score unless they credibly lock corresponding resources / meet a verifiable cost condition,” even if the cost is off-chain/protocol-level rather than on-chain escrow.

#### 14.1.5 “Oversubscription + α-occupancy” interaction (policy-level)

Even if you keep `price` and `gas_limit` public, you can add a policy for block construction:

* α-occupancy (anti-griefing): charge at least α·`gas_limit` worth of fee liability.
* oversubscription: allow packing by declared limits up to a factor based on α.
  These are **economic policy variants**: GhostPool’s cryptographic core remains unchanged, but builder inclusion rules become part of the protocol *environment assumptions*.

---

### 14.2 Alternative Dependency Mechanisms (if considered)

Core GhostPool uses **Option A**: user provides a dependency membership proof `π_dep` against a reference set snapshot. Alternatives mainly differ in who supplies dependency evidence, and what they learn.

#### 14.2.1 Aggregator-learns-link variant (privacy downgrade, simplicity upgrade)

* Aggregator learns explicit parent references (or can infer them).
* Pros: simplest to implement; easier orphan handling.
* Cons: violates the “aggregator must not know links” target; introduces a trust assumption or privacy downgrade.
* Use-case: as an engineering baseline or for evaluation, not as the headline privacy design.

#### 14.2.2 Multi-round / interactive membership (UX cost, potentially better privacy)

* Users may need to fetch updated snapshots or interactive challenges.
* Pros: can support stronger constructions depending on commitment scheme.
* Cons: worsens UX and increases dependency on network availability and snapshot freshness.

#### 14.2.3 Alternative reference set constructions

* Replace `RefDigest` commitment scheme: Merkle set vs. vector commitment vs. accumulator.
* Protocol-level requirement stays the same:

  * user proves membership of `P = H(sk||nonce-1)` in `S_epoch(ref_digest)` without revealing `P` or index;
  * verifiers can check `π_dep` efficiently using only `ref_digest` and public parameters.

---

### 14.3 Alternative Solvency Anchors (e.g., escrow / protocol floor — if referenced)

The core spec assumes leaf proof establishes a **solvency upper bound** (e.g., `value + gas_limit * price`) relative to an accepted on-chain state anchor.

Variants change how “solvency” is guaranteed and how DoS cost is enforced.

#### 14.3.1 Pure on-chain balance anchor (baseline)

* Leaf proof shows enough balance at some accepted state root.
* Pros: no new on-chain contracts.
* Cons: does not by itself impose a “spam tax”; it only prevents impossible-to-pay tx.

#### 14.3.2 Escrow/bond-based solvency (stronger spam deterrence, extra plumbing)

* Users lock a bond (on-chain or via a contract) that is referenced in the proof.
* Pros: easy-to-reason economic DoS barrier.
* Cons: additional protocol surface and UX complexity; cross-contract interactions.

#### 14.3.3 Protocol floor / minimum-cost admission (policy-based)

* A minimum admission cost is enforced by protocol rules (not necessarily escrow).
* Pros: lighter than escrow; can be implemented via fee rules at inclusion-time.
* Cons: enforcement depends on builder/proposer compliance or consensus-layer enforcement—must be stated clearly.

---

### 14.4 TEE-Assisted Variants (if discussed)

TEE can be introduced to offload some privacy-sensitive operations, but it must be treated as **optional** and **explicitly scoped**.

#### 14.4.1 TEE for dependency resolution only

* TEE sees some dependency info (or can compute it), but the outside world does not.
* Pros: may reduce proof complexity.
* Cons: introduces hardware trust + side-channel considerations; remote attestation requirements; operational complexity.

#### 14.4.2 TEE for decryption/key handling

* If the encryption scheme needs a key release mechanism, a TEE can participate.
* Pros: can improve practical deployability.
* Cons: changes threat model; must be explicit about what is trusted and what failures look like (key withholding, compromise).

**Protocol guidance:** Any TEE variant MUST specify:

* what secrets enter the enclave,
* what transcripts are visible outside,
* what an attacker gains by compromising the enclave,
* whether the system still functions without TEEs.

---

### 14.5 Parameter Sensitivity Notes (W, T_tick, B_max)

These are non-core notes to guide tuning and evaluation. They should not introduce new correctness assumptions, but they do affect real-world behavior.

#### 14.5.1 Window size `W`

* Larger `W`:

  * improves UX for future transactions (more time to reference parents),
  * increases storage and increases “stale snapshot” attack surface unless bounded by TTL.
* Smaller `W`:

  * reduces memory and replay surface,
  * increases likelihood of legitimate tx becoming invalid due to snapshot expiry.

#### 14.5.2 Tick interval `T_tick`

* Shorter ticks:

  * faster convergence,
  * more overhead from producing artifacts and gossip frequency.
* Longer ticks:

  * better amortization,
  * slower convergence and potentially higher orphan/future pressure.

#### 14.5.3 Batch cap `B_max`

* Larger batches:

  * best amortization of proof overhead,
  * risk of bursty network payloads and bigger worst-case validation spikes.
* Smaller batches:

  * smoother network profile,
  * reduced aggregation efficiency.

---

## 15. Appendix (Optional, Unlimited Detail)

This appendix is a structured “overflow” area: it holds details that are useful for engineering and future formalization but are intentionally not required to implement the core.

### A. Example Encodings and Domain-Tag Catalog (if desired)

#### A.1 Domain separation tag registry

Maintain a canonical list of domain tags and their usage:

* `DST_NULLIFIER`
* `DST_PAYLOAD_ENC`
* `DST_LEAF_PROOF`
* `DST_DEP_PROOF`
* `DST_TICK_PROOF`
* `DST_REFDIGEST`
* `DST_BATCH_COMMIT`

For each tag, specify:

* what inputs it binds (chain_id, protocol_id, version),
* which objects must reject if tags mismatch.

#### A.2 Suggested wire formats (non-binding)

Provide sample binary/JSON schema for:

* `TxEnvelope`
* `TickArtifact`
* `RefDigest` / `RefDiff`

This is strictly “example”: implementations can diverge as long as bindings and semantics are preserved.

---

### B. Additional Formalization Sketches (security games / reductions outline)

This is where you can write “just enough” crypto formalism to avoid ambiguity without turning the spec into a proof paper.

Include sketches for:

* **Leaf soundness game:** adversary tries to admit an unauthorized/insolvent tx.
* **Dependency soundness game:** adversary tries to pass `π_dep` without a parent in the referenced set.
* **Dependency unlinkability game:** adversary tries to distinguish which parent matches which child.
* **Tick proof soundness game:** adversary tries to create `Π_tick` for a batch containing invalid envelopes.

For each game:

* list assumptions used (hash CR, AE security, ZK/soundness),
* list what transcript the adversary sees (important for aggregator-as-adversary).

---

### C. Implementation Mapping Notes (e.g., reth state provider integration)

This is not core protocol, but it’s your “engineering reality” notes.

Examples of what belongs here:

* How to obtain accepted state roots (finalized vs safe vs latest).
* Read-only state DB access patterns (external reth process vs integrated).
* How to track chain head updates and trigger revalidation/pruning.

Important: keep it *mapping notes*, not prescriptive code architecture.

---

### D. Evaluation Checklist and Suggested Experiments (for later)

A checklist that connects protocol claims to measurable outcomes:

* **PAP cost:** `VerifyLeaf` latency and throughput under load.
* **Dep cost:** `VerifyDep` latency vs reference-set size and window.
* **Tick proving cost:** time per `Π_tick`, size of artifacts, CPU/memory profile.
* **Network cost:** bytes/sec for tx gossip + tick gossip under various topologies.
* **View divergence:** convergence time to “most nodes know the same verified set additions” given delays/packet loss.
* **DoS drills:** invalid-proof flooding, orphan/future flooding, stale snapshot flooding, bursty 