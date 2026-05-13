# Private Future-Transaction Admission

> Status: future work. This document is current research context, but it is not
> part of the active v0.2 implementation or base protocol claim.

## Problem Statement

Ethereum transaction pools do not only admit transactions that are immediately executable at the current account nonce. They also accept **future transactions**: transactions whose nonce is higher than the sender's current on-chain nonce, but whose missing predecessors may arrive or be included later. This queued-transaction functionality is important for wallet and application usability. A user can submit transactions for nonces `n, n+1, n+2` without waiting for each predecessor to be mined before broadcasting the next transaction.

GhostPool's base construction intentionally supports only **head-of-line admission**. An encrypted transaction proves, in zero knowledge, that the hidden sender's account state under a recent reference root has nonce equal to the hidden transaction nonce, and that the sender can cover the transaction's worst-case cost. This works for the next executable transaction, but it does not admit a transaction with nonce `n+1` while the on-chain account nonce is still `n`.

The resulting gap is a functionality gap relative to ordinary Ethereum transaction pools:

> Can an encrypted mempool accept future transactions while keeping sender, nonce, and dependency edges private, and while preserving DoS-safe admission semantics?

This problem is not simply a matter of storing invalid-looking transactions until they become valid. In a private mempool, nodes cannot see the sender, cannot see the nonce gap, and cannot group transactions by account. The same metadata that ordinary transaction pools use to queue, cap, replace, and eventually promote future transactions is precisely the metadata GhostPool aims to hide.

## Why The Base Protocol Rejects Future Transactions

In the base GhostPool admission proof, the prover shows that there exists a hidden witness satisfying a relation of the following form:

```text
address = Addr(pk)
VerifySig(pk, hidden_tx) = true
nonce(address; ref_root) = nonce
balance(address; ref_root) >= worst_case_cost(hidden_tx)
N = Nullifier(sk, address, nonce)
```

The equality `nonce(address; ref_root) = nonce` is what gives the node a private replacement for the ordinary public nonce check. It also makes the proof inherently head-of-line. If the account's on-chain nonce is `n`, then a transaction for nonce `n+1` cannot satisfy the relation against the current state root.

Ordinary transaction pools solve this by exposing `(sender, nonce)`. The pool can tell that nonce `n+1` is a future transaction for the same sender and can store it behind the pending transaction for nonce `n`. GhostPool cannot use this mechanism directly without losing identity privacy and dependency unlinkability.

## The Core Tension

Future-transaction support creates a three-way tension between functionality, privacy, and DoS resistance.

### Functionality

A GhostPool node should be able to accept a private transaction whose hidden nonce is not currently executable, provided its missing predecessor is already represented by recent valid GhostPool artifacts. This preserves the user-facing behavior of ordinary transaction pools: users can submit a sequence of transactions without waiting for each nonce to be included.

### Privacy

The node must not learn which transaction is the predecessor. A naive design would let the child transaction reveal the parent nullifier:

```text
parent = Nullifier(sk, address, nonce - 1)
```

This makes verification easy but leaks the dependency edge. Once a parent transaction is included, decrypted, or otherwise correlated with an account, the child can become linked as well. This violates the privacy target GhostPool is meant to provide.

The desired privacy property is stronger:

> A future transaction may prove that some valid predecessor exists in a recent verified set, but it must not reveal which predecessor it depends on.

### DoS Resistance

If nodes store arbitrary future transactions without a verifiable predecessor condition, the mempool becomes a storage and verification DoS target. An attacker can submit many transactions that are not currently executable and may never become executable. In a public mempool, per-sender queue limits, nonce-gap limits, balance checks, and replacement rules help bound this behavior. In GhostPool, those account-keyed controls are unavailable because sender and nonce are hidden.

A private future-transaction design therefore needs bounded admission semantics. A future transaction should be accepted only if it comes with cryptographic evidence that its immediate predecessor is already present in a recent verified reference set, or else it should be rejected or held only in a tightly bounded orphan state while missing public reference data is fetched.

## Security Goal

The target functionality can be stated as **private future-transaction admission**:

> A node should be able to admit and forward an encrypted transaction for a hidden nonce `n+1` if the transaction proves that the same hidden sender has a valid predecessor for nonce `n` in a recent verified reference set, without revealing the sender, either nonce, or the predecessor identity.

This goal has several sub-requirements.

### Private Dependency Satisfaction

The child transaction should prove that its hidden parent nullifier belongs to a public committed set of recent verified nullifiers:

```text
P = Nullifier(sk, address, nonce - 1)
P in S_epoch
```

The proof must hide `P`, the membership index, and any selector that would let a verifier test candidate parents.

### Same-Sender And Adjacent-Nonce Consistency

The dependency proof must be bound to the same hidden witness as the leaf admission proof. Otherwise, an attacker could prove membership for an unrelated verified nullifier and use it to admit an arbitrary future transaction. The proof system must establish that:

```text
N = Nullifier(sk, address, nonce)
P = Nullifier(sk, address, nonce - 1)
```

for the same hidden `sk`, `address`, and `nonce`, while revealing neither `N`'s preimage nor `P`.

### Bounded Reference Semantics

The referenced predecessor must come from a recent, publicly verifiable reference set. It is not enough for the parent to have existed at some point in the indefinite past. The reference set must have a freshness window and a clear construction rule so that stale proofs and dead dependencies cannot remain valid forever.

### Bounded Orphan Handling

Nodes may temporarily lack the reference snapshot needed to verify a dependency proof. Such transactions can be held as orphans only under strict limits. Orphan storage must be bounded by size, time, and referenced epoch freshness. A transaction with an explicitly invalid dependency proof should be dropped, not retained in the hope that it becomes valid later.

### Solvency And Resource Accounting

Future transactions also complicate solvency. For the head-of-line transaction, solvency can be proven against the account balance at a recent root. For a chain of future transactions, the node must be convinced that the sequence does not overcommit the sender's resources. A child transaction's validity may depend on the cost of its predecessor and on whether resources are reserved, escrowed, or otherwise accounted for across the private chain.

This resource-accounting problem is separate from dependency unlinkability but must eventually be solved for a complete future-transaction design. A design that proves only parent existence may preserve ordering semantics while still leaving economic DoS or overcommitment questions unresolved.

## Non-Goals

This problem statement does not require GhostPool to provide a globally consistent transaction pool. Ordinary mempools are already divergent, and GhostPool should be designed for best-effort gossip and local policy differences.

It also does not require the mempool layer to guarantee censorship resistance. Nodes may drop transactions that exceed local capacity, reference stale snapshots, fail cheap checks, or violate replacement policy.

Finally, this problem statement does not attempt to hide all metadata. Timing, network origin, ciphertext size, public fee fields, and gas-related metadata may still leak information. The focus here is specifically on sender privacy, nonce privacy, and dependency-edge unlinkability for future transaction admission.

## Design Challenge

The central design challenge is to replace the public transaction-pool invariant:

```text
sender is known
nonce is known
parent is the transaction from the same sender with nonce - 1
```

with a private invariant:

```text
sender is hidden
nonce is hidden
parent exists in a recent verified set
parent-child linkage is hidden
the admission state remains bounded under adversarial load
```

Solving this problem would let GhostPool recover one of the most important usability features of ordinary Ethereum transaction pools while preserving the privacy motivation of encrypted mempool admission.
