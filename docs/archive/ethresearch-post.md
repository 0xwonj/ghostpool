# GhostPool: Privacy-Preserving Mempool Admission

## Introduction

### Background

Encrypted mempools have been proposed as a way to hide transaction contents before inclusion, in systems such as [Shutter Network](https://shutter.network/) and related encrypted-mempool efforts. However, in many designs, only the payload is encrypted, while metadata such as the sender, nonce, gas limit, and priority fee remain visible to the network.

The leaked metadata falls into two categories:

- **Identity-critical**: Sender and nonce directly expose account-level activity and transaction ordering, making payload encryption largely cosmetic for privacy.
- **Fingerprinting**: Gas limit and fee patterns serve as statistical fingerprints that can help deanonymize users across transactions. These are partially addressable through fee randomization or gas padding without protocol changes.

This work targets the **identity-critical** leakage—sender and nonce—as the more urgent gap. Fingerprinting concerns are discussed in the final section.

### Problem

Today's mempool checks every incoming transaction against four criteria:

1. **Format**: Envelope structure, field sizes, valid encoding
2. **Authorization**: Valid ECDSA signature from the sender
3. **Nonce**: Matches the sender's expected next nonce on-chain
4. **Solvency**: `balance(sender) >= value + gas_limit * gas_price`

The first two are **static**—they can be verified from the transaction alone. The latter two are **dynamic**—they require looking up the sender's current account state. Hiding sender and nonce removes exactly the information nodes need to perform these dynamic checks: without knowing *which account* a transaction belongs to, there is no way to look up its nonce or balance. The mempool becomes a trivial DoS target. We refer to this failure mode as **validation blindness**.

A natural approach is to replace these public checks with zero-knowledge proofs. But a naive state-bound ZK design is too fragile for mempool use. Pending transactions remain in the mempool while the underlying state continues to evolve. A proof that is valid at submission time may become stale before inclusion, even if the transaction is still logically valid. In the extreme, every transaction would need to be included in the very next block; otherwise, the user would have to regenerate the proof and resubmit the transaction again. This leads to poor UX, resource inefficiency, and additional network spam.

### Overview

This post proposes a **nullifier-based Private Admission Protocol (PAP)** for encrypted mempools. The goal is to hide **identity-critical metadata**, especially sender and nonce, without sacrificing DoS resistance, while preserving core mempool functionality.

The design builds on a key observation: for externally owned accounts, the only way to decrease an account's balance is to send a transaction, which increments the nonce. If an account's nonce has not changed since a proof was generated, its balance can only have stayed the same or increased—so a solvency proof remains valid regardless of other state changes. (Account abstraction breaks this invariant; see Discussion.) This reduces the stale-proof problem to a simpler question: **can we track whether a nonce has been consumed, without revealing the sender?**

The approach combines three ideas:

First, each transaction includes a **zero-knowledge proof** that attests to authorization, nonce validity, and solvency against a recent state root, without revealing the sender or nonce. The proof binds to a **windowed state anchor**—any block root within the last $W$ blocks—rather than a single exact root, providing a bounded validity period.

Second, each transaction carries a **nullifier** $N = \text{Sign}(H(address\ \|\ nonce))$, a deterministic signature over the hash of the sender's address and nonce. The nullifier acts as a privacy-preserving identifier for a specific (account, nonce) pair without revealing either. Nodes maintain a set of spent nullifiers from included transactions. As long as a pending transaction's nullifier remains unspent, its nonce has not been consumed—and by the observation above, its proof remains valid. Nullifiers also serve as handles for duplicate detection and replacement (analogous to RBF), replacing the role that public sender and nonce play today.

Third, **tick-based STARK aggregation** amortizes verification cost across many pending transactions, making the approach practical at mempool scale.

**Objectives:**

- **Identity privacy** — Sender and nonce hidden during admission
- **DoS resistance** — Preserves admission checks; no new spam surface
- **Practical performance** — Both proving and verification remain practical
- **Minimal storage** — Bounded storage overhead
- **Minimal protocol change** — Layers on top of existing encrypted mempool proposals

This post focuses on the PAP and the nullifier lifecycle around it. Economic metadata such as gas limit and priority fee are discussed only as limitations and future work.

## Design

### I. Private Admission Protocol

A submitted transaction takes the form of an **envelope**:

$$E = (ciphertext,\ N,\ \pi_{leaf},\ ref\_epoch,\ public\_meta)$$

where $ciphertext$ is the encrypted payload, $N$ is the nullifier, $\pi_{leaf}$ is the leaf proof, $ref\_epoch$ identifies the state anchor the proof was generated against, and $public\_meta$ contains non-private fields needed for pool management (e.g., expiry hint).

#### Leaf Proof

The leaf proof $\pi_{leaf}$ is a zero-knowledge proof that attests to the following without revealing the sender or nonce:

1. **Authorization**: The transaction is signed by a valid key corresponding to an existing account.
2. **Nonce validity**: The account's on-chain nonce matches the nonce used in the transaction.
3. **Solvency**: The account's balance covers `value + gas_limit * gas_price`.
4. **Nullifier binding**: The nullifier $N$ in the envelope is correctly derived from the sender's key and nonce.
5. **Anchor binding**: All state lookups reference a block root within the valid window $[h - W,\ h]$, where $h$ is the current head.

The windowed anchor is what allows proofs to survive state changes. A proof does not need to reference the latest state root—any root within the window is accepted. Combined with the nullifier-based nonce tracking described below, this eliminates the need to regenerate proofs on every new block.

#### Nullifier

Each transaction's nullifier is defined as:

$$N = \text{Sign}_{sk}(H(address\ \|\ nonce))$$

a deterministic signature over the hash of the sender's address and nonce.

The nullifier must satisfy two competing requirements:

- **Unforgeability**: No third party should be able to produce a valid nullifier for someone else's (address, nonce) pair. If nullifiers were plain hashes—$H(address\ \|\ nonce)$—anyone who knows the address and on-chain nonce could precompute the nullifier and submit a conflicting entry, effectively censoring that account.
- **Public verifiability**: Nodes must be able to check that a nullifier is correctly formed. For plaintext transactions, where the sender is known, the signature can be verified directly against the sender's public key. For encrypted transactions, correctness is proven inside $\pi_{leaf}$.

A signature satisfies both: only the key holder can produce it, but anyone can verify it. Using a deterministic signature scheme (e.g., RFC 6979 for ECDSA), the same (sk, address, nonce) always yields the same $N$—essential for duplicate detection and replacement.

Nullifiers are required on **all** transactions, including plaintext ones, to keep the spent-nullifier set complete across both transaction types. The rationale is detailed in Section II.

#### Admission Pipeline

When a node receives an envelope $E$, it runs checks ordered from cheapest to most expensive:

1. **Envelope sanity**: Valid structure, field sizes within caps, required fields present.
2. **Nullifier conflict**: Check $N$ against the pool. If a transaction with the same nullifier already exists, apply replacement policy (see Section II).
3. **Anchor freshness**: Verify that $ref\_epoch$ falls within $[h - W,\ h]$. Reject stale submissions immediately.
4. **Leaf proof verification**: Verify $\pi_{leaf}$. This is the most expensive step.

This ordering is critical for DoS resistance. An attacker submitting garbage envelopes is rejected at step 1 or 3 before consuming significant resources. Only well-formed, fresh submissions reach the expensive proof verification step.


### II. Nullifier Policy

The previous section defined the nullifier and its role in admission. This section describes the operational policies governing nullifiers in the pool: how they are required, how they expire, how transactions are replaced, and how chain reorganizations are handled.

#### Header Requirement

Every transaction that enters the mempool—encrypted or plaintext—must carry a valid nullifier in its header. For plaintext transactions, the nullifier is redundant with the visible (sender, nonce), but still required to keep the spent-nullifier set complete. Without this, an encrypted transaction's proof could remain falsely valid after its nonce slot has been consumed by a plaintext transaction on-chain.

#### Expiry Window

A transaction's proof is anchored to a block within $[h - W,\ h]$. As new blocks arrive, older anchors fall out of the window. When a transaction's $ref\_epoch$ drops below $h - W$, the transaction is **expired**: its envelope, proof, and nullifier are all discarded from the pool. The user must generate a fresh proof against a recent state root and resubmit.

This is safe because of the nonce-stability property described in the Overview. If the user's nonce has not been consumed during the window, their account state can only have improved (balance stayed the same or increased). Regenerating the proof against the current state is guaranteed to succeed. If the nonce *has* been consumed—meaning another transaction from the same account landed on-chain—the nullifier would have already entered the spent set and invalidated the pending transaction before expiry even applies.

In other words, expiry only affects transactions whose proofs have gone stale but whose nonce slots remain open. For these, resubmission is cheap and always valid. The window $W$ controls the trade-off: a larger $W$ (e.g., 64 blocks, ~13 minutes) gives users more time to get included before needing to refresh; a smaller $W$ keeps the pool leaner.


#### Replacement

When a node receives an envelope whose nullifier $N$ already exists in the pool, the new envelope may **replace** the existing one. This is analogous to Ethereum's replace-by-fee (RBF): a new transaction with the same (sender, nonce) replaces a pending one under certain conditions.

Since the same nullifier implies the same (account, nonce) slot, a valid replacement scenario is a user refreshing a pending transaction with a fresher proof anchored to a more recent $ref\_epoch$. The old envelope is discarded. This allows users to keep their transaction alive across window boundaries without changing their nonce.

#### Reorg Handling

When a chain reorganization occurs, blocks are reverted and replaced by a new fork. Transactions that were included in reverted blocks are no longer confirmed, and their nullifiers must be moved from the spent set back to unspent.

The pool maintains a per-block **update log** recording nullifier state transitions. On reorg:

1. For each reverted block, replay its log in reverse: move its nullifiers from spent back to unspent.
2. For each new block on the canonical fork, apply its log forward: mark its nullifiers as spent.
3. Re-evaluate pending transactions whose anchor freshness or nullifier status may have changed.

This keeps the cost proportional to the reorg depth rather than requiring a full pool rescan.

### III. Tick-based STARK Aggregation

Each leaf proof $\pi_{leaf}$ is a STARK, and STARKs are large—on the order of 100 kB even in optimized implementations. If every envelope is broadcast with its full proof attached, and every node must independently verify every proof, both **bandwidth** and **verification cost** become bottlenecks as pool throughput grows.

GhostPool addresses this using [recursive STARK aggregation](https://ethresear.ch/t/recursive-stark-based-bandwidth-efficient-mempool/23838), where mempool nodes periodically merge individual proofs into a single aggregate proof that covers the entire batch.

#### Mechanism

Each mempool node follows a tick-based protocol:

1. **Receive**: Accept incoming envelopes. If an envelope arrives with an individual proof, verify it. If it arrives covered by a recursive aggregate (see below), skip individual verification.
2. **Aggregate**: Every tick (e.g., 500ms), generate a **recursive STARK** proving the validity of all currently valid envelopes the node knows about. The recursive proof can consume individual leaf proofs, other recursive STARKs from peers, and a discard list for expired or invalidated envelopes. Its public input is the set of envelope hashes it covers.
3. **Forward**: Send the recursive proof to peers, along with any new envelopes (stripped of their individual proofs) that the peer has not yet seen.

As messages propagate through the network, each hop produces a new recursive STARK that absorbs all prior proofs. A node receiving a recursive proof from a peer can verify it once, then accept all covered envelopes without re-verifying each leaf proof individually.

In a distributed network, different nodes will naturally see overlapping subsets of envelopes. When two nodes exchange their aggregates, the recursive STARK merges them into a union:

```mermaid
graph LR
    U1(["E₁"]) --> A
    U2(["E₂"]) --> A & B
    U3(["E₃"]) --> A & B
    U4(["E₄"]) --> B

    A["Node A<br>─────────────<br>Tick → Σ_A<br>covers {E₁, E₂, E₃}"]
    B["Node B<br>─────────────<br>Tick → Σ_B<br>covers {E₂, E₃, E₄}"]

    A -- "Σ_A" --> C
    B -- "Σ_B" --> C

    C["Node C<br>─────────────<br>Merge Σ_A ∪ Σ_B<br>Tick → Σ_C<br>covers {E₁, E₂, E₃, E₄}"]

    C -- "Σ_C" --> Builder(["Builder"])
```

*Figure 1: Overlapping coverage and union merge. E₂ and E₃ reach both Node A and Node B. Each node independently aggregates its local set. Node C receives both aggregates and merges them into Σ_C covering the union {E₁, E₂, E₃, E₄}. The builder verifies a single proof for all four envelopes.*

#### Bandwidth Model

The scheme separates data from proofs:

- Each envelope (without its proof) is broadcast to each node exactly once—roughly the same per-envelope data overhead as a conventional mempool.
- Each node sends and receives one STARK proof per tick per peer, regardless of how many envelopes it covers. With 8 peers and 500ms ticks, this is a **constant** bandwidth overhead that does not grow with the number of pending transactions.

#### Trust Model

The recursive STARK is self-verifying: any node can check it independently. There is no trust assumption on the aggregating node—a malicious aggregator cannot forge a proof covering an invalid leaf proof. The worst it can do is omit envelopes, which is mitigated by nodes receiving envelopes from multiple peers and retaining the ability to verify individual proofs as a fallback.

## Discussion & Future Work

#### Account Abstraction

The nonce-stability argument—if the nonce hasn't changed, the balance hasn't decreased—relies on the fact that for EOAs, only outgoing transactions can reduce the balance. Account abstraction (EIP-7702 and related proposals) breaks this: a smart account's state can be modified by external calls without incrementing its nonce, so native balance can decrease even while the nonce remains unchanged.

For pure EOAs (empty code hash), the nonce-stability argument holds as-is. The question is how to handle accounts with delegated code. A promising direction is an **escrow-based solvency model**: instead of proving solvency against the account's native balance, the user deposits funds into a dedicated escrow contract whose withdrawal logic requires nullifier consumption. The leaf proof then attests to the escrow balance, which by construction cannot be drained by external AA calls. This restores the invariant—escrow balance does not decrease without a nullifier being spent—without requiring any protocol-level changes.

The proof itself can branch on the account's code hash: if empty, prove against native balance; if non-empty, prove against escrow balance. Since the sender is hidden, this check happens inside the ZKP and does not leak identity. We leave the detailed escrow design and its interaction with the AA ecosystem to future work.

#### Transaction Chains

In the current design, each envelope is independent: it proves validity against on-chain state. A user who wants to submit multiple transactions in sequence (nonces $n$, $n+1$, $n+2$) must wait for each to be included before the next becomes provable, since the on-chain nonce only advances one at a time.

A naive approach is to let the envelope for nonce $n+1$ explicitly reference the nullifier of nonce $n$ as a dependency. But this creates a privacy leak: if nonce $n$ is included on-chain while $n+1$ remains pending, an observer can link the two—the pending transaction visibly depends on the included one, revealing that both belong to the same sender. The core challenge is proving that a dependency exists in the pool **without revealing which specific nullifier it depends on**.

A promising direction is a **set membership proof**: the envelope for $n+1$ proves that its parent nullifier is a member of the current pool's nullifier set, without disclosing which element. This preserves dependency unlinkability while still letting nodes verify that the dependency is satisfiable. We plan to cover the dependency proof construction in detail in a follow-up post.

#### Economic Metadata

Gas limit and priority fee remain in the clear in the current design. Hiding them is significantly harder: the builder needs fee information for transaction ordering, and gas limits for block packing. Standard cryptographic approaches like order-revealing encryption or homomorphic encryption do not help here—the encryption key must be public (so that anyone can submit transactions), which means an attacker can encrypt candidate values and compare against the ciphertext, recovering the original value via binary search in $O(\log n)$ time. We consider economic metadata privacy an important open problem and plan to address it in future work.

## Conclusion

This post presented GhostPool, a private admission protocol that hides sender and nonce from mempool observers without sacrificing DoS resistance. The key ingredients are nullifier-based nonce tracking, windowed zero-knowledge proofs, and recursive STARK aggregation for bandwidth-efficient propagation. Together, they resolve validation blindness while keeping the protocol layered on top of existing encrypted mempool designs.

Several directions remain open: escrow-based solvency for account-abstracted wallets, privacy-preserving dependency proofs for transaction chains, and economic metadata hiding. We plan to address these in follow-up posts.