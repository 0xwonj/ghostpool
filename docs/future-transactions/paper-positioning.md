# Future Transactions: Limitation and Extension Narrative

> Status: future work. This document is intended for paper positioning and does
> not describe functionality implemented by the active v0.2 code path.

## Purpose

This note records how future transactions should be positioned in the GhostPool paper. The goal is not to claim that GhostPool fully restores ordinary queued-transaction semantics. The goal is to explain the limitation clearly, show why it is fundamental to private admission, and present continuation tokens as a partial extension that addresses private future admission but not full executable block construction.

## Recommended Paper Position

GhostPool's core construction should target **head-of-line private admission**.

This is the clean base case:

```text
the hidden transaction nonce equals the hidden account's current on-chain nonce
```

For this case, GhostPool can replace public `(sender, nonce)` admission checks with a root-bound ZK proof, ciphertext binding, and a shared nullifier namespace. The security and correctness story remains focused: the node can privately check authorization, nonce validity, and solvency for the next executable transaction.

Ordinary Ethereum transaction pools also support **future transactions**. A user can submit transactions for nonces `n, n+1, n+2` before nonce `n` is included. The txpool can store the later transactions as queued entries because it sees `(sender, nonce)`, can group by account, can detect nonce gaps, and can promote queued transactions once predecessors become executable.

GhostPool deliberately does not provide this full behavior in the base construction. This should be stated as a limitation, not hidden.

## Why Future Transactions Are Harder

Future transactions introduce a second problem beyond private admission validation.

For head-of-line admission, the transaction proves:

```text
nonce(address; ref_root) = n
balance(address; ref_root) is sufficient
```

For a future transaction with nonce `n+1`, this relation is false against the current on-chain state. The transaction instead needs to show that a valid predecessor for nonce `n` exists.

In a public txpool, the predecessor relationship is visible:

```text
same sender, previous nonce
```

In GhostPool, revealing that relationship would defeat part of the privacy goal. A child transaction cannot simply publish:

```text
parent = N_n
```

because that exposes the dependency edge. If the parent is later included, decrypted, or otherwise linked to an account, the child becomes linked as well.

Thus private future-transaction support has two separate requirements:

1. **Private future admission:** prove that a hidden predecessor exists without revealing which transaction is the predecessor.
2. **Executable block construction:** let a builder construct a nonce-ordered executable block without violating the intended privacy boundary.

Continuation tokens help with the first requirement. They do not, by themselves, solve the second.

## Continuation Tokens As A Partial Extension

A natural extension is to have each admitted transaction emit two public handles:

```text
N_i = slot nullifier
C_i = continuation token
```

The slot nullifier `N_i` keeps the role it has in the base protocol:

```text
same-slot conflict detection
replacement
spent-slot tracking
reorg-safe nullifier accounting
```

The continuation token `C_i` is a separate public artifact representing a private continuation state after nonce `i`. It is not used as the transaction's own slot key. It is used as a hidden predecessor reference for future admission.

The intended relation is:

```text
state_{i-1} -- tx_i --> state_i

tx_i publishes:
    N_i
    C_i = ContinuationToken(sk, address, i, state_i)
```

A future transaction for nonce `i+1` can then prove in zero knowledge:

```text
there exists C_i in a recent committed reference snapshot S_epoch
and C_i is consistent with the same hidden account and nonce i
and tx_{i+1} advances state_i to state_{i+1}
and the transaction publishes N_{i+1} and C_{i+1}
```

The selected predecessor token, membership path, sender, nonce, and private state remain hidden.

This gives a plausible mechanism for **private future admission at the mempool layer**. A validator can verify that a future transaction advances some recent valid continuation state, without learning which parent was used.

## Snapshot And Witness Model

Continuation tokens are collected into off-chain mempool reference snapshots:

```text
S_epoch    = recent eligible continuation tokens
ref_digest = CommitSet(S_epoch)
```

`S_epoch` is not blockchain state and not consensus state. It is a windowed mempool reference artifact published by a validator or aggregator. Different nodes may have different snapshots, just as ordinary mempools have divergent views.

A future transaction proof is bound to a specific `ref_digest`.

The prover needs a membership witness for its predecessor token. To avoid turning witness retrieval into a dependency-link oracle, the clean baseline is:

```text
wallet downloads one fresh public snapshot
wallet computes the membership witness locally
wallet proves membership without revealing which token it used
```

The wallet should not ask a validator for "the witness for token `C_i`," because that request reveals the likely predecessor. More efficient snapshot retrieval mechanisms may be possible, such as deltas, chunked downloads, cached trees, batch witness packages, anonymous retrieval, or PIR-like services. They must preserve the rule that the network does not learn which continuation token the wallet is proving membership for.

## Why This Still Does Not Fully Solve Queued Transactions

Continuation tokens address private future admission, but they do not fully restore ordinary txpool queued-transaction semantics.

The remaining issue is **builder executable ordering**.

Ethereum execution requires nonce order. A transaction for nonce `i+1` cannot execute before nonce `i`. If parent-child edges remain hidden, a builder may not know:

```text
which transaction is the predecessor,
whether the predecessor is in the selected block,
whether the selected subset is dependency-closed,
or how to order hidden account chains.
```

This is not a problem in ordinary txpools because `(sender, nonce)` is public. It is exactly the metadata GhostPool hides.

Therefore, continuation tokens alone should not be described as solving full future-transaction support. They solve one part:

```text
private admission of future transactions relative to recent continuation snapshots
```

They do not solve the entire problem:

```text
private construction of executable nonce-ordered blocks from arbitrary future transactions
```

## Possible Directions For The Remaining Gap

Several directions exist, each with different tradeoffs.

### Decryption-Time Ordering

Builders may resolve nonce ordering after the protocol-defined decryption point. This is the most practical approach, but it means dependency information may become visible to the builder or decryption-time execution environment.

This preserves privacy against public mempool observers during admission and propagation, but it does not hide dependencies from the builder.

### Prefix-Closed Ordered Streams

Validators or aggregators may publish ordered encrypted streams, and builders may include only prefixes of those streams. If future proofs can only reference earlier snapshots from the same stream, then parent-before-child ordering may follow from stream order.

This direction is attractive because encrypted mempools already reduce payload-based reordering incentives. However, it restricts builder freedom, complicates multi-stream composition, and may reduce packing efficiency.

### Private Chain Bundles

Users may submit proof-carrying encrypted bundles containing a consecutive private nonce chain. The user can prove that the bundle is internally executable and cumulatively solvent.

This gives a cleaner privacy story because the user knows the dependency witness. However, it changes the mempool object model from independent transactions to bundles, complicates partial inclusion and replacement, and may leak bundle length unless padded.

### Executable Batch Closure Proofs

A prover may generate a zero-knowledge proof that a selected encrypted batch has a hidden executable nonce-chain decomposition. Public verifiers, and possibly builders, would not learn dependency edges.

This is the strongest privacy direction, but it requires a prover that knows or can privately compute the dependency witness. If a builder creates the proof, the builder learns the dependencies. Hiding them from the builder requires a separate prover, threshold proving, MPC, or another heavier mechanism. This is likely a separate research problem.

## Recommended Wording In The Paper

The paper should use wording like:

> GhostPool's base construction supports head-of-line private admission. This is a deliberate restriction. Ordinary txpools also support queued future transactions, but that functionality relies on public sender and nonce metadata. In a private-admission setting, future transactions require proving hidden predecessor existence without revealing dependency edges, and also require a way for builders to construct executable nonce-ordered blocks. We discuss continuation tokens as a natural extension for private future admission, but full private queued-transaction semantics remain future work.

Avoid wording like:

```text
GhostPool supports future transactions.
GhostPool fully preserves queued txpool semantics.
Continuation tokens solve private future transactions.
```

Safer wording is:

```text
Continuation tokens are a possible extension for private future admission.
They do not by themselves solve executable block construction.
Full private queued-transaction semantics remain open.
```

## Summary

The future-transaction story should be framed as a limitation plus a research direction:

```text
Solved in the base paper:
    private head-of-line admission

Partially addressed by continuation tokens:
    private future admission against recent continuation snapshots

Still open:
    private executable block construction for arbitrary queued transactions
```

This positioning keeps the GhostPool core claim clean while demonstrating that the design space around queued transactions has been understood rather than ignored.
