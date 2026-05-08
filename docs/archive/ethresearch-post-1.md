# GhostPool: Privacy-Preserving Mempool Admission Without Sacrificing DoS Resistance

## Introduction

### Background

Encrypted mempools—such as [Shutter Network](https://shutter.network/) and related threshold-encryption proposals—aim to combat MEV extraction by encrypting transaction payloads before they enter the mempool. However, current designs encrypt only the **payload** (calldata, recipient, value). **Metadata remains in the clear**: sender address, nonce, gas limit, and priority fee.

The leaked metadata falls into two categories:

- **Identity-critical**: Sender address and nonce directly identify the transactor and reveal on-chain activity sequence, making payload encryption largely cosmetic for privacy.
- **Fingerprinting**: Gas limit and fee patterns serve as statistical fingerprints that can help deanonymize users across transactions. These are partially addressable through fee randomization or gas padding without protocol changes.

This work targets the **identity-critical** leakage—sender and nonce—as the more urgent gap. Fingerprinting concerns are discussed briefly in Section 5.

### Problem

Today's Ethereum mempool checks every incoming transaction against four criteria:

1. **Format**: Envelope structure, field sizes, valid encoding
2. **Authorization**: Valid ECDSA signature from the sender
3. **Nonce**: Matches the sender's expected next nonce on-chain
4. **Solvency**: `balance(sender) >= value + gas_limit * gas_price`

Format and authorization require no account-level context. But **nonce** and **solvency** both require knowing *which account* the transaction belongs to. If sender and nonce are hidden, nodes cannot reject stale or insolvent transactions, and the mempool becomes a trivial DoS target. We refer to this failure mode as **validation blindness**.

A natural fix is per-transaction zero-knowledge proofs: the user proves "I have a valid nonce and sufficient balance" without revealing who they are. But a naive state-bound ZK design is too fragile for mempool use. Pending transactions remain in the mempool while the underlying state continues to evolve. A proof that is valid at submission time may become stale before inclusion, even if the transaction is still logically valid. In the extreme, every transaction would need to land in the very next block, or the user must regenerate and resubmit—leading to poor UX, wasted compute, and network spam.

### Overview

We propose **GhostPool**, a private admission protocol that resolves validation blindness without falling into this naive-ZKP trap. The design rests on three ideas.

First, each transaction carries a **nullifier** $N = \text{Sign}(H(sk\ ||\ nonce))$, a deterministic signature over the hash of the sender's secret key and nonce. The nullifier uniquely identifies a transaction's position in the sender's nonce sequence without revealing either the sender or the nonce. Nodes can detect duplicates and apply replacement policies (analogous to RBF) using nullifiers alone. The rationale for this signature-based construction is detailed in Section 2.

Second, each transaction includes a **windowed ZK proof** $\pi_\text{leaf}$ that proves authorization, nonce validity, and solvency in zero knowledge. Unlike the naive approach, the proof binds to a **windowed state anchor**—any block root within the last $W$ blocks (e.g., $W = 64$, ~13 minutes)—rather than a single exact state root. This gives proofs a validity window proportional to $W$, breaking the "regenerate every block" cycle.

Third, **tick-based STARK aggregation** recursively combines individual leaf proofs into a single succinct aggregate proof (TickArtifact), allowing nodes to verify a batch of hundreds of transactions at roughly the cost of a single verification.

**Objectives:**

- **Identity privacy** — Sender address and nonce never revealed during admission
- **DoS resistance** — Ordered admission pipeline; windowed expiry; pool capacity caps
- **Practical performance** — Interactive-speed proving; verification amortized via aggregation
- **Minimal storage overhead** — Only hash-sized entries per transaction
- **Minimal protocol change** — Layers on top of existing encrypted mempool proposals

This post focuses on the private admission protocol and the nullifier lifecycle around it. Economic metadata such as gas limit and priority fee are discussed only as limitations and future work.
