# GhostPool Paper Scope and Future-Transaction Positioning

Date: 2026-05-11

Status: research decision note. This document records the current paper
positioning decision, not an implementation specification.

## 1. Decision Summary

GhostPool should be framed as a **privacy-sensitive head-of-line admission
lane** for encrypted Ethereum transactions, not as a complete replacement for
ordinary Ethereum transaction-pool semantics.

The main paper should focus on:

```text
encrypted payloads are not enough
-> sender and nonce are identity-critical admission metadata
-> hiding them naively creates validation blindness
-> GhostPool restores admission checks with root-bound ZK proofs
   and a shared nullifier namespace
```

Future transactions should not be part of the base claim. They should be
discussed briefly in the main paper as a principled limitation and placed in an
appendix as a design-space discussion.

The key paper stance is:

> GhostPool is a private admission layer for identity-sensitive head-of-line
> transactions. It can coexist with ordinary plaintext transaction-pool
> semantics inside a deployment that maintains a shared slot-nullifier view.
> Users can choose GhostPool when sender/nonce privacy is more important, and
> use the ordinary lane when queued future-transaction UX is more important.

## 2. Main Story

The main contribution is not a new nullifier primitive. It is the formulation
and solution of **validation blindness** in account-based encrypted mempool
admission.

### 2.1 Core Thesis

Encrypted mempools hide transaction contents, but transaction-pool admission
also depends on sender and nonce. These fields are not incidental metadata.
They are the account-slot identifier used to enforce:

- authorization and account-state lookup;
- nonce validity;
- solvency;
- same-slot conflict detection;
- replacement policy;
- pending/queued classification;
- pruning after inclusion and reorg handling.

If sender and nonce remain public, payload encryption still leaves account-slot
surveillance, targeted censorship, replacement tracking, and post-reveal
linkage. If sender and nonce are hidden without replacement, admission validators
lose the information needed to reject invalid or spam transactions. This is
validation blindness.

GhostPool resolves the base case by replacing public account-slot validation
with:

- a root-bound ZK admission proof;
- ciphertext-to-payload commitment binding;
- a shared nullifier namespace across encrypted and compatible plaintext paths;
- freshness, replacement, confirmation, and reorg-aware pool policy.

### 2.2 Recommended Contribution List

The paper should present four contributions:

1. **Problem formulation:** validation blindness in account-based encrypted
   mempool admission.
2. **Private head-of-line admission protocol:** sender and nonce are hidden
   while authorization, nonce validity, solvency, payload binding, and anchor
   freshness remain checkable.
3. **Shared nullifier namespace:** same-slot conflict, replacement, and spent
   slot tracking without revealing the account slot.
4. **Systems evaluation:** practical sidecar admission and opened-payload
   handoff under realistic transaction-pool pressure, including invalid, stale,
   duplicate, replacement, hot-account, reorg, and pruning workloads. The
   evaluation must label whether the handoff path is real client integration or
   explicit emulation.

### 2.3 Claims To Make

Strong claims:

- Payload encryption alone does not provide private admission.
- Sender and nonce are identity-critical admission metadata.
- Hiding sender and nonce naively creates validation blindness.
- GhostPool provides DoS-aware private head-of-line admission.
- GhostPool can coexist with ordinary plaintext transaction-pool semantics when
  every slot-consuming path in the admission domain publishes or proves the
  canonical slot nullifier.
- Future queued submission remains available through the ordinary lane.

Careful claims:

- GhostPool hides sender and nonce from admission validators and gossip
  observers during encrypted admission, under the stated assumptions.
- GhostPool does not hide all metadata.
- GhostPool does not solve all MEV or builder privacy.
- GhostPool does not fully reproduce queued future-transaction semantics.

Avoid:

```text
GhostPool hides all transaction metadata.
GhostPool is a complete private mempool.
GhostPool fully preserves the Ethereum txpool interface.
GhostPool solves private future transactions.
GhostPool's main novelty is the nullifier.
```

## 3. Plaintext Coexistence Decision

GhostPool should be described as a compatible privacy lane, not as a mandatory
replacement for all transactions.

Users have an explicit tradeoff:

```text
privacy-sensitive immediate action:
    use GhostPool encrypted head-of-line admission

queued workflow or future nonce UX:
    use ordinary plaintext transaction-pool admission
```

This makes future-transaction support a user-visible privacy/functionality
tradeoff rather than a missing feature in a supposed full txpool replacement.

### 3.1 Same-Block Compatibility

Encrypted and plaintext transactions may appear in the same block if the
deployment maintains a shared slot-consumption view.

Required condition:

```text
Every slot-consuming path in the GhostPool admission domain publishes or proves
the canonical slot nullifier.
```

For encrypted transactions, nullifier correctness is proven inside the leaf
proof. For plaintext-compatible transactions, the path should provide a
plaintext nullifier artifact, such as `Gamma` plus a DLEQ certificate, so that
the sidecar and builder can detect conflicts with encrypted pending entries.

If ordinary Ethereum plaintext transactions bypass this artifact path, GhostPool
cannot derive the corresponding encrypted nullifier. In that case an older
encrypted proof may remain admitted until freshness expiry. The paper must state
this as either:

- a closed-admission-domain assumption; or
- a deployment requirement for plaintext nullifier artifact retention.

## 4. Future Transactions: Main Paper Treatment

The main paper should mention future transactions briefly and explicitly.

Recommended main-text wording:

> GhostPool intentionally supports head-of-line private admission rather than
> full queued transaction semantics. Ordinary queued transactions rely on public
> sender and nonce metadata to group transactions by account, detect nonce gaps,
> promote children, apply per-account limits, and construct nonce-valid blocks.
> Hiding this dependency graph makes arbitrary queued inclusion a separate
> inclusion-layer problem. GhostPool is therefore designed as a privacy lane
> that coexists with ordinary plaintext transactions: users can choose private
> head-of-line admission for identity-sensitive actions, or the ordinary lane
> when queued submission is more important.

Recommended one-sentence pointer:

> Appendix X discusses why private future transactions require additional
> tradeoffs, and summarizes possible extension paths.

## 5. Why Future Transactions Are Not In The Base Claim

The base GhostPool proof checks:

```text
account.nonce(ref_root) == tx.nonce
```

This is what makes the transaction head-of-line. It privately replaces the
ordinary public nonce check and gives validators an admission-safe object that
does not require dependency edges.

Future transactions require something different. A transaction for nonce
`n + 1` cannot prove that the current account nonce is `n + 1` while the
predecessor `n` is still missing or pending. It must instead prove that a valid
predecessor exists.

In a public txpool, this is easy because the pool sees:

```text
same sender
previous nonce
```

In GhostPool, revealing this relation would reveal the dependency edge.

### 5.1 The Core Conflict

For arbitrary future transactions, builders need to know whether a selected set
is dependency-closed and nonce-ordered.

If the public transcript is compatible with both hidden worlds:

```text
World 1: A must execute before B
World 2: B must execute before A
```

then a builder that sees no dependency information must choose the same order in
both worlds. That order is wrong in at least one world. Thus, arbitrary
nonce-valid ordering cannot be constructed from fully hidden dependency edges.

This is not merely an admission issue. It is an inclusion and execution issue.

## 6. Appendix Plan: Private Future Transactions

The appendix should show that the limitation is understood, without expanding
the main claim.

Suggested title:

```text
Appendix X: Private Future Transactions and Queued Semantics
```

Suggested structure:

### X.1 Why GhostPool Is Head-Of-Line

Explain that the base proof checks `account.nonce == tx.nonce`, which gives a
clean private replacement for public account-slot validation.

### X.2 Why Queued Semantics Are Hard Under Dependency Privacy

Explain that ordinary queued semantics are account-dependency management
semantics, not just admission semantics.

The public txpool uses sender and nonce to:

- group transactions by account;
- distinguish pending from queued;
- detect gaps;
- promote children when parents arrive;
- apply per-account queue limits;
- cascade eviction after parent replacement or expiry;
- construct nonce-valid candidate blocks.

GhostPool hides exactly this graph.

### X.3 Continuation Tokens As A Partial Extension

Summarize the current continuation-token direction:

```text
N_i = slot nullifier
C_i = continuation token
```

`N_i` remains the public slot handle used for conflict detection, replacement,
and spent-slot tracking.

`C_i` is a public handle for a private continuation state after nonce `i`.

A future transaction can prove:

```text
exists C_parent in S_epoch:
    C_parent = ContinuationToken(sk, address, i, state_i)
    tx_{i+1} advances state_i -> state_{i+1}
    N_{i+1} = SlotNullifier(sk, address, i+1)
    C_{i+1} = ContinuationToken(sk, address, i+1, state_{i+1})
```

This supports private future admission against recent reference snapshots. It
does not by itself solve arbitrary executable block construction.

### X.4 Design Alternatives And Tradeoffs

Include a compact table:

| Direction | What It Buys | What It Gives Up |
| --- | --- | --- |
| Public parent pointer | Simple dependency tracking and nonce ordering | Reveals dependency edges |
| Continuation tokens | Private future admission against fresh snapshots | Does not give builders executable ordering |
| Decryption-time ordering | Practical inclusion after payload reveal | Builder or execution environment learns dependencies |
| Prefix-closed streams | Dependency-safe inclusion without explicit builder graph knowledge | Restricts builder subset selection and packing |
| User chain bundles | User keeps dependency witness; internal order is provable | Changes txpool object model; weak partial inclusion and replacement |
| Executable batch closure proofs | Public verification of hidden dependency closure | Requires a witness holder, MPC, TEE, or other heavy machinery |
| Conditional execution semantics | Avoids invalid blocks when future txs are included | Requires execution-layer fee, skip, expiry, and replay rules |

### X.5 Appendix Conclusion

Recommended wording:

> These directions are not part of GhostPool's base claim. They illustrate that
> private queued semantics require an additional tradeoff: dependency disclosure,
> restricted inclusion, bundled objects, later decryption-time ordering,
> executable batch proofs, or execution-layer changes. GhostPool therefore keeps
> the base protocol focused on private head-of-line admission.

## 7. Conditional Execution Notes

Conditional execution is a plausible future direction, but it should remain an
appendix discussion.

The idea:

```text
encrypted envelope inclusion is valid
payload opens later
nonce-valid payloads execute
nonce-mismatched payloads skip, defer, or expire under explicit rules
```

This removes the risk that a builder creates an invalid block merely because it
cannot see hidden dependency edges. However, it requires new protocol-level
semantics:

- deterministic post-decryption scheduling;
- fee charging for skipped or unopened envelopes;
- inclusion tickets or bonds to prevent blockspace spam;
- replay protection for skipped future transactions;
- gas accounting for encrypted envelopes before execution is known;
- expiry and pruning rules;
- key-release and invalid-opening state machines.

This is outside the admission-layer scope of the base paper.

## 8. Final Paper Position

The final paper position should be:

```text
GhostPool solves private head-of-line admission.

It is intentionally a privacy lane, not a full replacement for ordinary queued
transaction-pool semantics.

Future queued submission remains available through the ordinary plaintext lane.

Private future-transaction support is a separate design space because queued
semantics rely on the account dependency graph that GhostPool hides.
```

This makes the limitation principled rather than accidental, keeps the main
claim narrow and defensible, and leaves a clear appendix path for future work.
