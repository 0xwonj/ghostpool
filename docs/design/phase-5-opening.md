# Phase 5: Opening, Pool Lifecycle, and Handoff

Date: 2026-05-12

Status: closed for the Phase 5 sidecar lifecycle boundary. Phase 4B verifier
integration is closed for validator-side admission. Phase 5 rebuilt the
post-admission lifecycle around opening, confirmed-nullifier retention,
revalidation, and builder-safe handoff.

Primary references:

- [`../implementation-master-plan.md`](../implementation-master-plan.md)
- [`../protocol-spec.md`](../protocol-spec.md)
- [`../rust-architecture.md`](../rust-architecture.md)
- [`phase-4-proof-backends.md`](./phase-4-proof-backends.md)
- [`phase-4b-zkvm-verifiers.md`](./phase-4b-zkvm-verifiers.md)

## Goal

Phase 5 turns a proof-valid encrypted envelope into a managed pool entry.

The phase answers what happens after admission:

```text
proof-valid encrypted envelope
  -> admitted pool entry
  -> opening attempt
  -> opened/invalid/expired state
  -> current-head and nullifier revalidation
  -> builder-safe opened-payload output
```

The main invariant is:

```text
Builder or txpool consumers can only receive opened payloads whose opening,
payload commitment, current chain policy, base-fee policy, replacement state,
and confirmed-nullifier state have been rechecked after proof verification.
```

Phase 5 should not preserve the current `VerifiedPool` shape merely for
compatibility. It should replace bare `TxEnvelope` storage with lifecycle-aware
entries if that gives a cleaner and safer implementation.

## Non-Goals

Phase 5 does not implement:

- SP1 or RISC Zero proof generation;
- user-side witness fetching or client UX;
- local or remote prover orchestration;
- Shutter, MDE, threshold-encryption, or encrypted-gossip protocols;
- direct Reth txpool or payload-builder patching;
- replay benchmark tooling, JSONL event-log artifacts, or Ethereum trace-shaped
  workload generators;
- paper artifact packaging.

Those belong to Phase 6, Phase 7, or later integration work. Phase 5 may define
the event and handoff contracts those later phases will consume.

## Starting Code Gaps

Phase 5 started from a post-admission pool that was intentionally too small:

- `ghostpool-mempool::VerifiedPool` stored `Arc<TxEnvelope>` values, not
  lifecycle entries.
- Confirmed nullifiers were an unordered `HashSet<NullifierIndex>`, so retention
  was not tied to block number, block hash, or a concrete rollback horizon.
- Confirmed nullifier pruning was size-based, not chain-horizon based.
- A new block event could mark a nullifier confirmed, but the pool did not
  revalidate opened entries against current head or current base fee before
  handoff.
- Reorg events contained nullifier vectors, but the pool had no block-indexed
  confirmation log that could roll back or prune deterministically.
- There was no opening adapter boundary, no opening state machine, and no
  distinction between admission failure and late ciphertext-opening failure.
- There was no builder-safe output API. Existing getters could expose raw
  pending envelopes regardless of opening state.

These gaps are the implementation target, not the current accepted state. The
active code now has lifecycle-aware entries, `ghostpool-opening`, central
payload-commitment rechecks, typed chain/nullifier events, block-indexed
confirmed-nullifier retention, and `BuilderReadyPayload` as the narrow
post-opening handoff surface.

## Design Principles

### Opening Is Not Admission

Admission proves that the hidden transaction statement is valid and that public
commitments are bound to the envelope. Admission cannot prove that the ciphertext
will decrypt to the committed payload.

Late opening failures must be recorded as lifecycle outcomes:

```text
proof-valid but invalid ciphertext
proof-valid but payload commitment mismatch
proof-valid but never opened before expiry
```

They must not be rewritten as proof or admission failures.

### Centralize Payload-Commitment Recheck

Concrete encryption adapters may verify transcripts, key shares, and ciphertext
authentication, but GhostPool must centrally recompute the payload commitment for
the decrypted bytes and compare it with the admitted `payload_commitment`.

This avoids trusting each adapter to remember GhostPool's commitment rule.

### No Raw Handoff

Builder and txpool handoff APIs must not return raw pending envelopes. The API
name and return type must make it clear whether data is pre-opening or
builder-ready.

### Lifecycle Events Before Client-Specific Integration

Phase 5 should define and implement a typed lifecycle-event contract. Direct
client integration, live event recorders, and replay harnesses can be built later
against that contract without changing pool semantics.

### Revalidation At Use Time

Admission-time checks are necessary but not sufficient for builder use. An entry
must be rechecked against current head, current base fee, replacement state, and
confirmed-nullifier state immediately before being returned to a builder-safe
consumer.

## Target Crate Graph

Add one new crate:

```text
ghostpool-opening -> primitives
```

Target dependency shape:

```text
ghostpool-primitives
  -> protocol wire types, commitments, anchors

ghostpool-opening
  -> opening context, transcript, adapter trait, opening state, opening errors

ghostpool-chain
  -> public chain anchors and chain/nullifier event types

ghostpool-mempool
  -> primitives, chain, verifier, opening
  -> admission, verified entries, lifecycle transitions, nullifier retention,
     builder-safe handoff

ghostpool-validator
  -> config, RPC, node lifecycle, concrete wiring only
```

Forbidden dependencies remain:

- `opening -> mempool`, `validator`, `chain`, `verifier`, `prover`, or backend
  SDK crates;
- `mempool -> verifier-backends`;
- `mempool -> prover`;
- `validator -> prover`;
- validator-side code fetching address-dependent witnesses.

## `ghostpool-opening`

The opening crate defines the boundary between GhostPool and an external
encrypted-mempool scheme. It does not define one encryption scheme.

### Core Types

```rust
pub struct OpeningContext {
    pub chain_id: u64,
    pub protocol_version: u8,
    pub encryption_header: EncryptionHeader,
    pub anchor: ChainAnchor,
    pub public_meta_commitment: PublicMetaCommitment,
    pub nullifier: NullifierIndex,
    pub payload_commitment: PayloadCommitment,
    pub ciphertext_commitment: CiphertextCommitment,
    pub ciphertext: Bytes,
}

pub struct DecryptionTranscript {
    pub scheme_id: u16,
    pub bytes: Bytes,
}

pub struct OpenedPayload {
    pub payload: Bytes,
    pub payload_commitment: PayloadCommitment,
}

pub struct LifecycleStamp {
    pub block_number: u64,
    pub observed_at_unix_ms: Option<u64>,
    pub sequence: Option<u64>,
}
```

`OpeningContext::from_envelope(envelope)` should recompute
`public_meta_commitment` and carry the exact ciphertext and commitment data that
were admitted.

### Adapter Trait

The adapter returns decrypted payload bytes. GhostPool performs the final
payload-commitment check.

```rust
#[async_trait::async_trait]
pub trait OpeningAdapter: Send + Sync {
    async fn decrypt(
        &self,
        context: &OpeningContext,
        transcript: &DecryptionTranscript,
    ) -> Result<Bytes, OpeningError>;
}
```

The opening crate should expose a helper that all pool code uses:

```rust
pub async fn open_and_authenticate<A: OpeningAdapter + ?Sized>(
    adapter: &A,
    context: &OpeningContext,
    transcript: &DecryptionTranscript,
    opened_at: LifecycleStamp,
) -> OpeningState;
```

`open_and_authenticate` must:

1. call `adapter.decrypt`;
2. map authentication/decryption failures to `OpenedInvalidCiphertext`;
3. compute `CommitmentSuite::payload_commitment(context.chain_id,
   context.protocol_version, payload)` using the admission-selected suite;
4. attach `opened_at` and a stable transcript hash to the returned state;
5. return `OpenedValid` only if the computed commitment equals
   `context.payload_commitment`;
6. return `OpenedInvalidPayloadCommitment` otherwise.

### Opening State

Opening state belongs in pool entries, but the type should live in
`ghostpool-opening` so tests and future replay tooling can use one vocabulary.

```rust
pub enum OpeningState {
    AdmittedPreDecryption,
    OpenedValid {
        payload: OpenedPayload,
        opened_at: LifecycleStamp,
        transcript_hash: B256,
    },
    OpenedInvalidPayloadCommitment {
        opened_at: LifecycleStamp,
        expected: PayloadCommitment,
        actual: PayloadCommitment,
        transcript_hash: B256,
    },
    OpenedInvalidCiphertext {
        opened_at: LifecycleStamp,
        reason: OpeningFailureKind,
        transcript_hash: B256,
    },
    ExpiredUnopened {
        expired_at: LifecycleStamp,
    },
}
```

Do not store raw decryption transcripts in pool state unless a test feature
explicitly asks for them. Store a stable transcript hash for diagnostics.

## Mempool Lifecycle Model

### Verified Entry

Replace bare envelope storage with lifecycle-aware entries:

```rust
pub struct VerifiedEntry {
    pub envelope: TxEnvelope,
    pub tx_commit: TxCommit,
    pub nullifier: NullifierIndex,
    pub admitted_at: LifecycleStamp,
    pub admitted_height: u64,
    pub opening_state: OpeningState,
    pub last_revalidated_at: Option<LifecycleStamp>,
}
```

`tx_commit` is a required correlation key. Opening events and builder handoff
must identify the current entry by `(nullifier, tx_commit)`, not by nullifier
alone. This prevents a stale opening transcript for a replaced transaction from
being applied to the replacement.

The pool may still expose explicit raw-envelope getters for RPC/debugging, but
builder-facing APIs must return dedicated builder-ready payload types.

### Final Admission

Keep proof verification outside pool locks. Re-enter the pool for a final atomic
transition after proof verification:

```text
1. deterministic envelope checks
2. confirmed/pending nullifier precheck
3. anchor and base-fee admission check
4. proof verification
5. finalization under lifecycle synchronization:
   - nullifier is still not confirmed;
   - replacement is still policy-valid;
   - capacity is still available;
   - inserted entry starts as AdmittedPreDecryption.
```

This closes the race where a nullifier becomes confirmed or replaced while proof
verification is running.

Implementation guidance:

- preserve the lock ordering `confirmed/lifecycle state -> verified map`;
- never hold a lock across proof verification or adapter decryption;
- expose finalization as a single method on `GhostPool` or an internal
  `PoolLifecycle` object;
- return a specific finalization error when a post-proof recheck fails.

### Opening Application

Opening is asynchronous and can race with replacement. Use the current
`tx_commit` to guard state updates.

```text
1. build OpeningContext from the current entry;
2. release pool guards;
3. run adapter decryption and central commitment recheck;
4. reacquire lifecycle state;
5. apply the result only if (nullifier, tx_commit) still identifies the current
   entry;
6. otherwise record or return StaleOpening.
```

Replacement resets opening state to `AdmittedPreDecryption` for the new entry.
Opening outcomes from older entries must not carry over.

### Builder-Safe Output

Builder/txpool consumers receive a narrow type:

```rust
pub struct BuilderReadyPayload {
    pub nullifier: NullifierIndex,
    pub tx_commit: TxCommit,
    pub payload: Bytes,
    pub public_meta: PublicMeta,
    pub payload_commitment: PayloadCommitment,
    pub anchor: ChainAnchor,
    pub admitted_at: LifecycleStamp,
    pub opened_at: LifecycleStamp,
}
```

The pool should expose a method such as:

```rust
pub fn builder_ready_payloads(
    &self,
) -> Result<Vec<BuilderReadyPayload>>;
```

The method must recheck every returned entry:

- opening state is `OpenedValid`;
- `(nullifier, tx_commit)` still identifies the current entry;
- nullifier is not confirmed;
- anchor is still within the configured freshness window;
- anchor block hash is still canonical;
- current base fee is compatible with public fee metadata;
- entry is not expired;
- payload commitment in `OpenedPayload` equals the envelope commitment.

Do not imply ordering or inclusion policy. The output is a safe handoff surface,
not a builder algorithm.

## Confirmed Nullifier Retention

Replace unordered confirmed-nullifier storage with block-indexed retention.

```rust
pub struct ConfirmedNullifierStore {
    by_nullifier: HashMap<NullifierIndex, ConfirmationRecord>,
    by_block: BTreeMap<BlockKey, BlockConfirmationBatch>,
    retention_policy: NullifierRetentionPolicy,
}

pub struct ConfirmationRecord {
    pub nullifier: NullifierIndex,
    pub block: BlockKey,
    pub observed_at: LifecycleStamp,
}

pub struct BlockKey {
    pub number: u64,
    pub hash: B256,
}
```

Retention has two distinct purposes:

- rollback metadata for reorg handling;
- admission rejection for stale-but-still-fresh proofs.

Therefore the effective retention lower bound must cover both:

```text
effective_retention_blocks >= max(reorg_horizon_blocks, freshness_window_blocks)
```

If the implementation prunes confirmation records earlier than the freshness
window, a stale proof anchored before confirmation can be replayed after its
nullifier record disappears but before the anchor expires.

Retention behavior:

- new block confirmation inserts records idempotently;
- matching pending entries are removed or marked non-builder-ready;
- duplicate confirmations for the same canonical block are idempotent;
- conflicting confirmations across block hashes are handled through reorg
  rollback, not by silently overwriting records;
- pruning removes only records older than the effective retention horizon and
  only after pending entries anchored in that range have been expired or
  revalidated.

## Chain and Pool Events

Phase 5 should strengthen typed event contracts. JSONL recording and timed replay
belong to Phase 7, but Phase 5 should make those artifacts easy to build later.

### Chain-Origin Events

`ghostpool-chain` should continue to own public chain-origin events:

```rust
pub struct NewBlockEvent {
    pub block: BlockInfo,
    pub confirmed_nullifiers: Vec<NullifierIndex>,
}

pub struct ReorgEvent {
    pub split_block: u64,
    pub removed: Vec<NewBlockEvent>,
    pub added: Vec<NewBlockEvent>,
}
```

Chain-origin events use typed `NullifierIndex` values directly. Provider-specific
extraction code may still begin from raw log bytes, but the conversion must
happen before emitting canonical pool lifecycle events.

### Pool-Origin Events

`ghostpool-mempool` should consume lifecycle events or expose equivalent
methods:

```rust
pub enum PoolLifecycleEvent {
    NewBlock(NewBlockEvent),
    Reorg(ReorgEvent),
    Opening {
        nullifier: NullifierIndex,
        tx_commit: TxCommit,
        transcript: DecryptionTranscript,
        observed_at: LifecycleStamp,
    },
    ExpireUnopened {
        observed_at: LifecycleStamp,
    },
}
```

Future Phase 7 event logs should add submit events and observation timestamps:

```text
submit_envelope
new_block
reorg
opening
expire_tick
```

Phase 5 should not implement the recorder or replay CLI, but its types should not
block those additions.

## Reth and Sidecar Boundary

The Reth-backed provider currently opens the Reth MDBX database read-only and
polls canonical headers. That is sufficient as a public chain-anchor source for
the research prototype.

Phase 5 should not patch Reth's production txpool or payload-builder path.

Instead:

- keep `ghostpool-chain` as the public chain-anchor abstraction;
- use mock providers for Phase 5 chain/nullifier lifecycle tests;
- keep the Reth DB-backed provider anchor-only until a GhostPool nullifier
  artifact extractor and ordered event source are implemented;
- allow future RPC/event-log providers to feed the same chain/nullifier event
  contract;
- document that confirmed nullifiers come from a GhostPool admission-domain
  artifact source, not from ordinary Ethereum blocks unless such an extension is
  implemented;
- leave live event recorders, trace-shaped workloads, timed replay, and direct
  Reth txpool experiments to Phase 7.

## Error Model

Add or refine errors so callers can distinguish:

- admission rejection;
- post-proof finalization rejection;
- stale opening for a replaced entry;
- invalid ciphertext;
- payload commitment mismatch;
- unopened expiry;
- builder handoff rejection due to freshness;
- builder handoff rejection due to current base fee;
- confirmed-nullifier rejection;
- reorg rollback/pruning invariant violation.

This distinction matters for metrics and paper claims.

## Implementation Slices and Workflow

Phase 5 should be implemented as reviewable slices. Each slice follows the same
cycle:

```text
1. plan the slice against this design note;
2. implement only that slice's scoped changes;
3. run focused tests plus the relevant workspace checks;
4. run an agent review for architecture, safety, race conditions, and doc drift;
5. record fixes or explicitly assign any remaining issue to a later slice.
```

Do not wait until the end of Phase 5 for review. The state-machine and lifecycle
code is easy to make locally plausible but globally wrong, so every slice needs a
small review checkpoint before the next slice depends on it.

### Slice 0: Design Lock

Status: this document.

Scope:

- freeze the Phase 5 goal, non-goals, crate boundaries, and lifecycle model;
- keep direct Reth txpool/builder integration out of Phase 5;
- confirm that Phase 7 owns replay/event-log artifacts and workload realism.

Review focus:

- no Phase 6 prover/client work leaked into Phase 5;
- no Phase 7 benchmarking or replay tooling leaked into Phase 5;
- Phase 5 still gives Phase 7 enough typed surfaces to build on.

### Slice 1: Opening Crate Foundation

Status: implemented.

Scope:

- add `ghostpool-opening` to the workspace;
- define `OpeningContext`, `DecryptionTranscript`, `OpenedPayload`,
  `LifecycleStamp`, `OpeningState`, `OpeningError`, and `OpeningFailureKind`;
- add `OpeningAdapter::decrypt`;
- add central `open_and_authenticate`;
- add fixture/mock adapters only behind test support.

Tests:

- valid payload opens to `OpenedValid`;
- decrypt/auth failure maps to `OpenedInvalidCiphertext`;
- payload commitment mismatch maps to `OpenedInvalidPayloadCommitment`;
- opening crate has no dependency on mempool, validator, chain, verifier, prover,
  verifier backends, or backend SDKs.

Review focus:

- payload commitment check is centralized;
- transcript bytes are not persisted except through stable hashes;
- opening crate remains scheme-neutral.

### Slice 2: Lifecycle Entry Refactor

Status: implemented.

Scope:

- replace `VerifiedPool` values with `VerifiedEntry`;
- preserve explicit raw-envelope access only for RPC/debug APIs;
- introduce `(nullifier, tx_commit)` as the entry correlation key;
- update pool stats and existing admission tests to the new storage shape.

Tests:

- existing admission, replacement, stats, and RPC tests still pass;
- replacement creates a fresh `VerifiedEntry`;
- stale entry handles cannot mutate the current entry.

Review focus:

- public APIs do not accidentally expose builder-ready semantics;
- lock/guard discipline remains simple and no async work happens under guards;
- the refactor does not change Phase 4 proof semantics.

### Slice 3: Atomic Final Admission

Status: implemented.

Scope:

- split admission into proof verification and final insertion;
- final insertion rechecks confirmed nullifiers, replacement policy, and capacity;
- add specific finalization errors for post-proof races.

Tests:

- nullifier confirmed after admission precheck but before final insertion is
  rejected;
- replacement race after proof verification is handled deterministically;
- capacity race returns a finalization error rather than corrupting stats;
- proof verifier is still not called for cheap public precheck failures.

Review focus:

- no lock is held across proof verification;
- finalization is the only place that mutates verified entry state after proof
  verification;
- rejection reason taxonomy remains useful for metrics.

### Slice 4: Opening Application

Status: implemented.

Scope:

- add pool APIs to apply opening transcripts by `(nullifier, tx_commit)`;
- build `OpeningContext` from the current entry;
- run adapter decryption outside pool guards;
- apply `OpeningState` only if the entry is still current;
- reset opening state on replacement.

Tests:

- valid opening updates the current entry;
- invalid ciphertext and payload mismatch are persisted separately;
- old `tx_commit` opening after replacement is rejected as stale;
- replacement resets opening state to `AdmittedPreDecryption`;
- late opening failure is not reported as admission failure.

Review focus:

- replacement/opening races are covered;
- opening state transitions are one-way except replacement;
- failure states retain enough evidence for metrics without retaining secrets.

### Slice 5: Builder-Safe Handoff

Status: implemented. Slice review found a stale-snapshot race and batch-abort
behavior; the implementation now rechecks current chain height from the chain
provider, filters non-ready entries, and builds the final payload snapshot only
while holding lifecycle synchronization over confirmed-nullifier state and the
current verified entry.

Scope:

- add `BuilderReadyPayload`;
- add a non-bypassable builder-safe output API;
- revalidate opening state, current head, canonical anchor, base fee, expiry,
  replacement state, payload commitment, and confirmed nullifier state at handoff.

Tests:

- unopened entries are refused;
- invalidly opened entries are refused;
- stale-anchor entries are refused;
- entries underpriced for current base fee are refused;
- confirmed-nullifier entries are refused;
- valid opened and revalidated entries are returned with the narrow output type.

Review focus:

- no raw envelope path can be confused with builder-safe output;
- the API does not imply ordering, packing, inclusion, or real builder
  integration;
- handoff claims remain scoped to a sidecar boundary.

### Slice 6: Confirmed Nullifier Store

Status: implemented.

Scope:

- replace unordered confirmed storage with `ConfirmedNullifierStore`;
- index confirmations by nullifier and block key;
- implement idempotent confirmation, rollback, and pruning;
- enforce effective retention:

```text
max(reorg_horizon_blocks, freshness_window_blocks)
```

Tests:

- new block confirmation removes or marks matching pending entries;
- duplicate confirmation is idempotent;
- reorg rollback unconfirms reverted-only nullifiers;
- pruning never removes a nullifier while an anchor that predates confirmation is
  still fresh;
- confirmed nullifier lookups remain fast enough for admission prechecks.

Review focus:

- retention semantics are tied to chain height, not set size;
- rollback and pruning cannot silently lose safety evidence;
- shared nullifier namespace assumption remains explicit.

### Slice 7: Chain/Event Wiring

Status: implemented. Chain-origin events carry typed `NullifierIndex` values
and reorg events carry removed/added block event batches so rollback can use
canonical block identity.

Scope:

- route `NewBlockEvent` and `ReorgEvent` through lifecycle methods;
- emit typed `NullifierIndex` values at the chain event boundary;
- keep validator changes limited to wiring, config, and thin forwarding;
- leave JSONL record/replay tooling to Phase 7.

Tests:

- node block events update height and confirmations;
- node reorg events roll back and apply confirmations;
- mock provider can emit all lifecycle cases used by Phase 5 tests;
- Reth-backed provider remains a public chain-anchor source and does not claim
  nullifier extraction unless implemented.

Review focus:

- Reth-specific logic does not enter mempool;
- event contract is sufficient for Phase 7 replay tooling;
- docs do not overstate real txpool or builder integration.

### Slice 8: Phase Closure

Status: completed.

Scope:

- run full relevant verification;
- update README/master/design docs with implementation evidence;
- run final multi-lens review.

Review focus:

- architecture and crate boundaries;
- state-machine completeness;
- race and reorg correctness;
- paper-claim alignment;
- Phase 6/7 handoff risks.

Exit only when all unresolved issues are fixed or explicitly assigned to Phase
6, Phase 7, or Phase 8.

Closure evidence recorded 2026-05-12:

- final multi-lens review completed across architecture, concurrency/reorg
  safety, and documentation/paper claims;
- builder-safe handoff is non-bypassable and always rechecks canonical anchor
  freshness and current base fee;
- opening state is one-way except replacement;
- final admission capacity is serialized with insertion;
- block and reorg lifecycle mutations are staged before visible height/state
  changes;
- stale post-reorg block events are ignored by canonical hash, while lower
  canonical backfill events can still apply confirmations without lowering pool
  height;
- Reth DB support is anchor-only until a GhostPool nullifier artifact extractor
  and ordered event source are implemented.

Verification:

```bash
cargo fmt --check
cargo check --workspace --all-targets
cargo check -p ghostpool-validator --features mock
cargo check -p ghostpool-validator --features reth
cargo clippy -p ghostpool-opening -p ghostpool-chain -p ghostpool-mempool -p ghostpool-validator --all-targets -- -D warnings
cargo clippy -p ghostpool-chain --features reth --all-targets -- -D warnings
cargo test --workspace --all-targets
```

The workspace test command was run with local socket permission for validator
RPC integration tests.

## Migration Steps

Recommended implementation order:

1. Create `ghostpool-opening` and add it to the workspace.
2. Add opening context, transcript, state, error, and central
   `open_and_authenticate` helper.
3. Replace `VerifiedPool` value type with `VerifiedEntry`.
4. Add final admission insertion that rechecks confirmed nullifiers, replacement,
   and capacity after proof verification.
5. Add `(nullifier, tx_commit)` guarded opening application.
6. Add `BuilderReadyPayload` and builder-safe handoff policy.
7. Replace unordered confirmed storage with `ConfirmedNullifierStore`.
8. Route new block and reorg events through the lifecycle store.
9. Add expiry/revalidation helpers for stale anchors and unopened entries.
10. Keep validator changes to wiring, config, and thin RPC/event forwarding.

## Test Plan

Required tests:

- valid opening transitions from `AdmittedPreDecryption` to `OpenedValid`;
- invalid ciphertext becomes `OpenedInvalidCiphertext`;
- payload mismatch becomes `OpenedInvalidPayloadCommitment`;
- opening a replaced entry with the old `tx_commit` is rejected as stale;
- replacement resets opening state;
- final insertion rejects a nullifier confirmed after the admission precheck but
  before finalization;
- builder-safe output refuses unopened entries;
- builder-safe output refuses invalidly opened entries;
- builder-safe output refuses stale-anchor entries;
- builder-safe output refuses entries underpriced for current base fee;
- builder-safe output refuses confirmed-nullifier entries;
- new block confirmation removes or marks matching pending entries;
- reorg unmarks nullifiers confirmed only by reverted blocks;
- confirmed nullifier pruning respects
  `max(reorg_horizon_blocks, freshness_window_blocks)`;
- unopened expiry works without dropping confirmed-nullifier evidence too early;
- pool methods do not hold guards across async proof verification or opening.

## Review Questions

- Does any builder-facing API expose pre-opening envelopes by accident?
- Is `tx_commit` used as the opening correlation key everywhere replacement can
  race?
- Can a nullifier be pruned while a proof anchored before its confirmation is
  still fresh?
- Can a confirmed nullifier be reinserted between proof verification and final
  insertion?
- Are chain events, opening events, and future replay events separated cleanly
  enough to avoid Reth-specific logic in the mempool?
- Are late opening failures represented as lifecycle outcomes, not admission
  failures?

## Exit Criteria

Phase 5 is complete when:

- `ghostpool-opening` exists and has no dependency on mempool, validator, chain,
  proof, prover, or backend SDK crates;
- pool storage uses lifecycle-aware entries instead of bare `TxEnvelope` values;
- final admission insertion is atomic with respect to confirmed nullifiers and
  replacement policy;
- opening state is persisted and guarded by `(nullifier, tx_commit)`;
- invalid ciphertext and payload mismatch are separately test-covered;
- confirmed nullifier retention is block-indexed and horizon-based;
- reorg rollback and pruning are tested;
- builder-safe handoff returns only opened and revalidated payloads;
- the implementation does not claim direct Reth txpool or production builder
  integration;
- Phase 7 can build replay/event-log tooling without changing Phase 5 pool
  semantics.

## Open Risks

- Concrete encrypted-mempool adapters remain out of scope. The paper must not
  claim threshold-encryption liveness or MEV mitigation from Phase 5 alone.
- Confirmed nullifier artifacts are still an admission-domain assumption unless a
  sidecar log, builder artifact, on-chain field, or equivalent mechanism supplies
  them.
- Reth DB polling is useful for chain anchors, but it is not a production
  transaction-pool integration.
- Phase 7 needs trace-shaped and adversarial workloads to make performance
  claims convincing.
- Positive SP1/RISC Zero proof fixtures remain a separate Phase 6/7 evidence
  blocker for zkVM proof claims.
