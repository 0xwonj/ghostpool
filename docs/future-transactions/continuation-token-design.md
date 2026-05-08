# Private Continuation Tokens

> Status: future work. This document records an unresolved design direction, not
> an active v0.2 protocol specification.

## Construction Note

This note records the current construction direction for supporting future transactions in GhostPool. It is not a final protocol specification. The goal is to keep the main idea, flow, and design constraints clear enough that later work can narrow the cryptographic details without losing the original motivation.

The base GhostPool protocol admits the **head-of-line nonce**: the user proves that the hidden account's on-chain nonce equals the hidden transaction nonce. That is clean, but it does not recover the ordinary mempool feature where a user can submit transactions for future nonces before earlier transactions are mined.

The construction direction here is:

> Treat future-transaction admission as a private state-continuation problem, not as public parent-child dependency tracking.

Instead of asking a child transaction to reveal its parent, the child proves that it advances **some recent valid private continuation state**.

## Construction At A Glance

Each admitted transaction publishes two public handles:

```text
N_i = slot nullifier
C_i = continuation token
```

They serve different purposes.

```text
N_i:
    public handle for nonce slot i
    used for conflict detection, replacement, and spent-slot tracking

C_i:
    public handle for the private continuation state after nonce i
    used as a hidden predecessor reference by a future transaction
```

The validator can see both `N_i` and `C_i`, but it cannot link `C_i` to future children. A future transaction proves, in zero knowledge, that it knows a predecessor token `C_parent` inside a recent committed reference set and that it advances the same hidden account chain by one nonce.

The high-level chain looks like this:

```text
state_{i-1} -- tx_i --> state_i -- tx_{i+1} --> state_{i+1}

tx_i publishes:
    N_i
    C_i = ContinuationToken(hidden account, nonce i, state_i)

tx_{i+1} proves:
    some C_i is in a recent reference snapshot
    C_i is consistent with the same hidden account and nonce i
    tx_{i+1} advances state_i to state_{i+1}
    it publishes N_{i+1} and C_{i+1}
```

The selected predecessor token, membership path, sender, nonce, and private state remain hidden.

## Why Not Use The Parent Nullifier Directly?

A simpler idea is to let a future transaction prove membership of the parent slot nullifier:

```text
N_{i-1} in S_epoch
```

This is useful as a mental baseline because it shows how to replace a public parent pointer with a zero-knowledge set-membership proof. However, parent-nullifier membership only says that a predecessor slot exists. It does not naturally carry the private state needed for future solvency or resource accounting.

For a head-of-line transaction, solvency can be proven against on-chain account state at a recent root. For a future transaction, the on-chain balance has not yet been updated by the predecessor. The child needs to inherit some private resource state from the parent, or the design risks preserving nonce ordering while weakening admission economics.

This is the reason for a separate continuation token. `C_i` can represent "a valid private account-chain state after nonce `i`," not merely "a transaction occupied nonce `i`."

## Objects

### Slot Nullifier

The slot nullifier is the same kind of public object used by the base GhostPool design:

```text
N_i = SlotNullifier(sk, address, i)
```

Its job is public mempool mechanics. Validators use it to detect same-slot conflicts, apply replacement policy, evict included transactions, and maintain recent spent-slot state across reorg horizons.

The slot nullifier is not the parent reference used by future transactions in this construction.

### Continuation Token

The continuation token is a public token emitted by an admitted transaction:

```text
C_i = ContinuationToken(sk, address, i, state_i)
```

Here `state_i` is a hidden continuation state after applying transaction `i`. The exact state definition is still open. It may include a remaining budget, a cumulative resource bound, an escrow-backed resource object, or other policy state needed for future admission.

The token should be pseudorandom-looking to observers and not publicly linkable across adjacent nonces. Observers should not be able to test whether two continuation tokens belong to the same sender or consecutive nonce positions.

### Reference Snapshot

Continuation tokens are collected into windowed reference snapshots:

```text
S_epoch    = recent eligible continuation tokens
ref_digest = CommitSet(S_epoch)
```

`S_epoch` is not blockchain state and not a consensus object. It is an off-chain mempool reference artifact. A validator or aggregator freezes a local continuation-token view at some epoch and publishes a commitment to it.

Different validators may have different snapshots. This is acceptable because ordinary mempools are already divergent. What matters is that a transaction proof is bound to a specific `ref_digest`, and validators apply a freshness rule to that referenced snapshot.

## End-To-End Flow

### 1. Head-Of-Line Admission

A root transaction starts from on-chain account state. It proves the usual base GhostPool relation:

```text
address = Addr(pk)
authorization is valid
nonce(address; ref_root) = i
balance/resource state at ref_root is sufficient
N_i = SlotNullifier(sk, address, i)
C_i = ContinuationToken(sk, address, i, state_i)
```

The transaction enters the pool under `N_i`. Its continuation token `C_i` becomes eligible for future reference snapshots.

Intuitively:

```text
chain state at ref_root
    -> prove tx_i is the next valid nonce
    -> publish N_i and C_i
```

### 2. Snapshot Publication

The validator or aggregator periodically freezes its eligible continuation-token set:

```text
live_continuations = {C_1, C_2, C_3, ...}
S_epoch = snapshot(live_continuations)
ref_digest = CommitSet(S_epoch)
publish RefSnapshot(epoch_id, ref_digest, metadata)
```

The live set can change continuously as transactions arrive, expire, get replaced, or are included. The proof target should not be the mutable live set. A future proof is made against an immutable snapshot digest.

Snapshots can be logical epochs rather than physical copies of all data. A node can store envelopes once, store continuation tokens once, and represent each snapshot as a persistent authenticated-set root plus epoch metadata. If two consecutive epochs have the same set, they can share the same physical root.

### 3. Future Transaction Proving

When a wallet wants to submit a future transaction, it needs a recent snapshot that contains its predecessor continuation token.

The privacy-clean baseline is on-demand full-snapshot retrieval:

```text
1. The wallet decides to submit tx_{i+1}.
2. It downloads one fresh public reference snapshot S_epoch.
3. It locally computes the membership witness for C_i in S_epoch.
4. It generates a future-admission proof bound to ref_digest.
5. It submits tx_{i+1} with ref_digest and the proof.
```

This avoids token-specific witness requests. The wallet does not ask a validator for "the path for my token `C_i`." It downloads a public snapshot and computes the path locally.

The submitted proof conceptually says:

```text
exists C_parent, membership_witness, state_parent, sk, address, i:
    C_parent in S_epoch
    C_parent = ContinuationToken(sk, address, i, state_parent)
    tx_{i+1} is authorized by the same hidden account
    N_{i+1} = SlotNullifier(sk, address, i+1)
    state_{i+1} = Update(state_parent, tx_{i+1})
    state_{i+1} satisfies the resource policy
    C_{i+1} = ContinuationToken(sk, address, i+1, state_{i+1})
```

The public inputs include the new slot nullifier, the new continuation token, the referenced snapshot digest, transaction/ciphertext commitments, and whatever public metadata the base protocol exposes.

The selected predecessor token and membership path remain private.

### 4. Future Transaction Admission

When a validator receives the future transaction, it does not learn which parent token was used. It only checks:

```text
Verify(proof, ref_digest, public_inputs) = true
```

Operationally, admission follows the same cheap-to-expensive pattern as the base protocol:

```text
1. Check envelope format, size, domain, and version.
2. Check N_{i+1} for conflicts or replacement candidates.
3. Check that ref_digest refers to a known fresh snapshot.
4. Verify the future-admission proof.
5. Insert the transaction under N_{i+1}.
6. Make C_{i+1} eligible for later snapshots.
```

If the snapshot is fresh but missing locally, the validator can fetch it or hold the transaction in a bounded orphan state. If the proof is explicitly invalid, the transaction should be dropped rather than stored as "maybe valid later."

### 5. Inclusion, Expiry, And Pruning

The validator keeps nullifier state and continuation state separately.

```text
pending_by_nullifier:
    N_i -> envelope metadata

spent_nullifiers:
    recent confirmed N_i values

live_continuations:
    C_i values from currently eligible pending transactions

confirmed_continuations:
    C_i values from recently included transactions, kept only across a short horizon

ref_snapshots:
    recent committed snapshots over eligible continuation tokens
```

When a transaction is included:

```text
N_i moves to recent spent-nullifier state.
The pending envelope is removed.
C_i is removed from the pending continuation source.
C_i may remain briefly in a confirmed-continuation source for reorg or propagation handling.
```

The continuation token is not consumed by child admission. The validator does not know which `C_i` a child used, and consuming a specific token would either be impossible or would reveal the dependency edge.

Old snapshots should expire. This bounds stale-proof acceptance and prevents continuation-token sets from growing without limit.

## Snapshot Storage Model

Snapshots should be logical views over a continuation-token set, not full copies of all transactions.

A reasonable storage split is:

```text
EnvelopeStore:
    tx_id -> envelope/ciphertext/metadata

ContinuationStore:
    C_i -> tx_id, lifecycle metadata

SnapshotIndex:
    epoch_id -> ref_digest, root_version, created_at, expiry

PersistentSetStore:
    authenticated set nodes shared across roots
```

`tx_id` is local bookkeeping. It helps retire or update continuation tokens when the corresponding envelope is replaced, expired, or included. It should not become the public dependency reference used by future proofs.

Verification only needs `ref_digest`. Proving needs a membership witness. The clean privacy model assumes the wallet derives that witness locally from public snapshot data. More efficient retrieval mechanisms can be explored later, but they should preserve the same rule:

> The network should not learn which continuation token the wallet is proving membership for.

## Probing Resistance

The construction should not provide a way to ask:

```text
Does this child use candidate token C?
```

The verifier receives only the snapshot digest and proof public inputs. The selected token, membership path, and index are private witness values.

Changing the set should not become a probing tool either. A proof must be bound to the exact `ref_digest` used during proving. Re-verifying the same proof against a modified set digest should fail or be meaningless; it should not answer whether a removed token was the parent.

This is why token-specific witness APIs are dangerous. If a wallet asks a service for the path to `C_parent`, that service learns the likely predecessor. If it later observes the child transaction, the proof's zero-knowledge property no longer protects the dependency edge from that service.

## What This Construction Buys

This construction is meant to preserve the following properties:

* A child transaction can be admitted without revealing its parent.
* Validators do not need sender or nonce to hold future transactions.
* Same-slot conflicts still have a public key, `N_i`.
* Future admission is bounded by fresh reference snapshots, rather than accepting arbitrary "maybe valid later" transactions.
* The design has a natural place to carry private resource state across a nonce chain.

The last point is the main reason to prefer continuation tokens over parent-nullifier membership. The future transaction should not merely show that a predecessor exists; it should show that it advances a valid private continuation state.

## Open Design Space

Several details remain intentionally open.

### Token Construction

What exactly is `ContinuationToken`? It should be deterministic for the hidden continuation state, pseudorandom to observers, domain-separated, and efficient inside the proof system.

### Resource State

What does `state_i` contain? Possible directions include a remaining budget, a conservative cumulative cost bound, an escrow-backed resource object, or a more abstract admission resource. This is likely the most important unresolved design question.

### Snapshot Cadence

How often should reference snapshots be published? Faster snapshots improve future-transaction UX because children can be proven sooner. Slower snapshots reduce bandwidth and storage churn.

### Snapshot Retrieval

The baseline is on-demand full-snapshot retrieval. More efficient designs may use deltas, chunked downloads, cached trees, batch witness packages, anonymous retrieval, or PIR-like witness services. Any optimization must avoid revealing which token the wallet is interested in.

### Root vs Future Mode

Should the proof reveal whether a transaction starts from on-chain state or from a continuation token? A public mode bit is simpler. A hidden OR proof is cleaner from a privacy perspective but more complex.

### Interaction With Aggregation

Recursive aggregation can help distribute admitted transactions and recent continuation sets, but the continuation-token construction should not depend on a single canonical aggregator. Snapshots are mempool reference artifacts, not consensus state.

## Summary

Private continuation tokens split future-transaction admission into two public handles:

```text
N_i = the transaction's own nonce-slot handle
C_i = the transaction's future-continuation handle
```

The validator uses `N_i` for ordinary mempool mechanics and uses committed sets of `C_i` tokens as reference snapshots for future admission. A future transaction proves that it advances some recent valid continuation state without revealing which state it used.

The central idea is:

```text
do not reveal the parent;
prove that a valid private predecessor state exists and has been advanced.
```

This keeps the research direction focused on the right questions: continuation-token construction, private resource accounting, snapshot freshness, witness acquisition, and DoS-safe lifecycle handling.
