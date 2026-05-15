# Local Synthetic Stream Implementation Plan

Date: 2026-05-15

Status: implementation handoff plan.

Source design: [`docs/design/local-synthetic-stream-harness.md`](./local-synthetic-stream-harness.md)

This plan describes how to replace the current one-shot local harness with the
target encrypted-candidate stream architecture. It is intended for handoff to an
implementation agent or team. Each slice is independently reviewable and follows
the same workflow:

```text
slice plan -> implementation -> agent review -> verification gate
```

Compatibility with the current local one-shot lifecycle is not allowed as a
design constraint. Do not preserve legacy API names, behavior, artifact layouts,
or helper types when they conflict with the target architecture.

## Architectural Reset Rule

This work is a replacement, not a compatibility migration.

- No legacy compatibility aliases.
- No dual old/new local stream paths.
- No "temporary" compatibility shims for the current one-shot lifecycle.
- No default opened-payload builder path.
- No root or adapter API that preserves the old behavior under a new name.
- Code that does not fit the target architecture may be deleted.
- Tests that assert legacy behavior should be deleted or rewritten to assert the
  target behavior.
- Artifact files or fields that imply builder plaintext access should be removed
  or moved to explicitly restricted diagnostic outputs.
- Documentation must describe the new architecture directly, not as an
  extension of the old one-shot flow.

The only acceptable retained code is code that still has a coherent role in the
new architecture. For example, opening/decryption code may remain only as an
explicit diagnostic or negative-path workload. It must not remain as a
compatibility path for builder selection.

## Non-Negotiable Architecture

- `ChainView` owns block/head/anchor view only. It must never own account
  nonce, balance, trie, or proof state.
- Account nonce comes from exact-block account state/proof exposed by the chain
  provider for the selected anchor.
- Builder selection is over encrypted inclusion candidates only.
- Builder input must not include sender, nonce, `to`, value, calldata, signed
  transaction bytes, decrypted payload bytes, or private projection record data.
- ZK/admission is the future-nonce filter. A future-nonce transaction must not
  reach the encrypted inclusion-candidate set.
- Projection is not execution. The local synthetic chain advances only the
  minimal account state required for future GhostPool witnesses, defaulting to
  nonce-only projection.
- Confirmed nullifier artifacts are materialized after builder selection and
  emitted by canonical chain events. The builder does not publish artifacts or
  emit chain events.
- Default stream mode does not open/decrypt envelopes before builder selection.
  Opening is diagnostic or workload-specific.

## Actor Boundary Contract

Every implementation slice must preserve the following actor boundaries. These
are correctness requirements, not documentation preferences. If an API makes the
wrong actor able to observe or mutate the wrong data, redesign or delete that
API instead of wrapping it for compatibility.

### User Actor

The user actor represents local user-side intent and signing authority.

Owns:

- user label and configured address;
- signer or signer witness provider;
- transaction template and workload-local fee policy;
- pending reservation state for the user's own submitted envelopes;
- confirmed nonce history used only to skip stale anchors;
- replacement counters and submission metrics.

Reads:

- selected `ChainAnchor` from `ChainView`;
- exact-anchor account nonce/proof from `HarnessBackend`, `StateProvider`, or
  `AccountProofProvider`;
- workload and scheduler decisions from the harness runtime.

Writes:

- signed transaction input to the client preparation path;
- encrypted envelope submission to `GhostPool::submit`;
- private projection record into the harness-owned projection registry.

Must not own or decide:

- authoritative nonce counters;
- canonical chain state;
- mempool admission state;
- builder inclusion ordering;
- confirmed nullifier events.

The user may know its own plaintext transaction because it created it. That
knowledge is private local simulator state and must not become builder input.

### Mempool

The mempool represents validator-side admission and candidate exposure.

Owns:

- submitted encrypted envelope lifecycle state;
- proof/admission result;
- nullifier conflict and replacement state;
- anchor-window and base-fee revalidation for retained entries;
- encrypted inclusion-candidate surface;
- confirmed-nullifier filtering after canonical `ChainEvent`s.

Reads:

- canonical block events and anchor information;
- verifier/admission configuration;
- public envelope metadata and commitments.

Writes:

- admitted/rejected entry state;
- encrypted inclusion candidates;
- removal or filtering state after confirmed nullifiers.

Must not own or expose:

- sender address, nonce, value, calldata, signed transaction bytes, decrypted
  payload bytes, or private projection records in the builder-candidate API;
- synthetic account-state transitions;
- block production decisions;
- artifact schemas that are specific to harness experiments.

The mempool may have optional opening state only for explicit diagnostic or
opening-focused workloads. That state is not part of the default builder
selection boundary.

### Builder Policy

The local builder policy represents block inclusion choice over already admitted
encrypted candidates.

Owns:

- deterministic ordering policy such as `fifo`, `fee-desc`, or `none`;
- capacity limit for a slot;
- selected candidate references for the next projected block;
- builder-local metrics about public ordering decisions.

Reads:

- encrypted inclusion candidates from the mempool;
- public metadata and commitments carried by those candidates;
- slot-level policy configuration.

Writes:

- an ordered inclusion list of encrypted candidate identifiers.

Must not read or infer from:

- decrypted/opened payload state;
- sender address;
- account nonce;
- transfer value;
- calldata or signed transaction bytes;
- private projection registry values;
- chain account snapshots or account proofs except for public anchor identity
  already included in the candidate.

The builder does not emit `ChainEvent`s, does not mutate the chain, and does not
materialize confirmed artifacts. It only chooses encrypted candidate references.

### Chain Provider

The chain provider represents canonical block and account witness state.

Owns:

- canonical synthetic block list and head;
- block-hash and block-number indices;
- per-block account snapshots;
- state-root and account-trie/proof construction;
- exact-block account proof and account state queries;
- canonical `ChainEvent::NewBlock` publication;
- validation and append of explicit local projection transitions.

Reads:

- validated projection input from the harness confirmation materializer;
- previous canonical snapshot for the selected parent block.

Writes:

- new canonical block snapshot;
- updated account snapshot/proof data for touched accounts;
- confirmed nullifier artifacts inside emitted block events.

Must not own or decide:

- user scheduling;
- transaction signing;
- mempool admission or replacement policy;
- builder ordering or capacity policy;
- private projection registry contents beyond explicit validated transition
  input;
- full EVM execution, receipts, logs, gas refunds, storage writes, or consensus.

The chain may validate that a projected transition matches current canonical
state. It does not discover transitions by decrypting transactions or by
inspecting mempool internals.

### Boundary Review Rules

Every slice review must answer these questions for any touched API:

- Which actor owns this data?
- Which actor may read it?
- Which actor may mutate it?
- Does this API let the builder observe hidden user transaction data?
- Does this API let `ChainView` or a user-local counter become authoritative for
  account nonce?
- Does this API let the mempool produce chain state or let the chain choose
  mempool entries?
- Is diagnostic/opening data separated by type name, artifact class, and call
  path from default stream data?

If the answer is ambiguous, the slice is not complete.

## Current Code Anchors

These references define the current replacement surface:

- `crates/chain/src/ethereum/local_synthetic.rs:27` defines the synthetic
  account shape.
- `crates/chain/src/ethereum/local_synthetic.rs:68` defines per-account
  snapshot state and proof witnesses.
- `crates/chain/src/ethereum/local_synthetic.rs:77` defines one block snapshot.
- `crates/chain/src/ethereum/local_synthetic.rs:213` defines the current local
  chain provider.
- `crates/chain/src/ethereum/local_synthetic.rs:270` currently publishes a
  confirmation block using the parent state root, which must be replaced.
- `crates/chain/src/ethereum/local_synthetic.rs:375` exposes account state by
  block.
- `crates/chain/src/ethereum/local_synthetic.rs:397` exposes exact-block account
  proofs.
- `crates/mempool/src/entry.rs:93` defines the current opened
  `BuilderReadyPayload`, which is not the target default builder surface.
- `crates/mempool/src/pool.rs:143` exposes current opened-payload handoff,
  including decryption-dependent filtering.
- `crates/harness/src/runtime.rs:36` owns runtime assembly.
- `crates/harness/src/runtime.rs:91` applies chain events to `ChainView` and
  `GhostPool`.
- `crates/harness/src/runtime.rs:125` exposes current builder-ready payloads.
- `crates/harness/src/backend/mod.rs:120` defines the backend boundary.
- `crates/harness/src/scenario.rs:111` defines the current encrypted-tx
  scenario.
- `crates/harness/src/scenario.rs:268` opens every submitted envelope.
- `crates/harness/src/scenario.rs:307` asserts opened builder-ready payloads.
- `crates/harness/src/scenario.rs:325` creates confirmed artifacts for all
  submitted envelopes directly.
- `crates/harness/src/tx_source.rs:49` defines generated signed tx source.
- `crates/harness/src/tx_source.rs:109` currently uses an internal next nonce,
  which must stop being authoritative.
- `crates/harness/src/artifact.rs:44` owns current artifact recording.
- `crates/harness/src/artifact.rs:137` records current builder-ready outputs.

## Execution Model

Every slice must have:

- a short local plan before editing;
- implementation with narrow ownership;
- deletion or rewrite of architecture-incompatible legacy code in that slice's
  ownership area;
- tests or explicit test-gap documentation;
- review by at least one role-specialized agent;
- a verification gate before moving to the next slice.

The implementation leader owns integration and final correctness. Review agents
are advisory but blocking findings must be addressed before closing a slice.

Recommended roles:

- `architect`: ownership, boundary, and target-architecture conformance.
- `code-reviewer`: correctness, regressions, maintainability, API hygiene.
- `test-engineer`: coverage strategy and scenario verification.
- `verifier`: command evidence, artifact evidence, and acceptance criteria.
- `critic`: plan direction and hidden coupling, used at midpoint and final gates.

Do not delegate the immediate critical-path edit that the leader is actively
working on. Delegate bounded review or disjoint implementation lanes only.

## Slice 0: Baseline And Guardrails

### Goal

Establish current behavior and prevent accidental legacy preservation from
masking target failures.

### Scope

- Capture baseline harness and chain tests.
- Add or update documentation comments only if they clarify target-vs-current
  semantics.
- Do not implement target architecture yet.

### Implementation Notes

- Record current one-shot behavior as a known replacement target, not as a
  compatibility requirement.
- Confirm current local smoke output still works before broad changes.
- Identify any dirty worktree changes before editing.

### Verification

Run:

```text
cargo fmt --check
cargo test -p ghostpool-chain --features local-synthetic,json-rpc,test-utils
cargo test -p ghostpool-harness
```

Optional current smoke:

```text
cargo run -p ghostpool-harness -- --backend local-synthetic --workload batch-n --users generated:2 --out /tmp/ghostpool-harness-baseline
```

### Agent Review

- `verifier`: confirm baseline commands and current behavior notes.

### Exit Criteria

- Baseline commands pass or failures are recorded with exact output.
- Current one-shot assumptions are understood and not treated as target
  compatibility.

## Slice 1: Local Synthetic Projected Blocks

### Goal

Replace state-root-preserving confirmation blocks with projected block appends
that create new per-block account snapshots and exact account proofs.

### Scope

Primary files:

- `crates/chain/src/ethereum/local_synthetic.rs`
- `crates/chain/src/types.rs`, only if block event payload shape must be
  clarified.
- `crates/chain/src/error.rs`, only for projection-specific errors.

### Design

Introduce target projection types in `ghostpool-chain` under the local
synthetic module or a local synthetic submodule:

```rust
pub struct LocalSyntheticBlockProjection { ... }
pub struct LocalSyntheticIncludedCandidate { ... }
pub enum LocalSyntheticAccountTransition { ... }
pub struct LocalSyntheticProjectionReceipt { ... }
```

Use a method shaped like:

```rust
append_projected_block(parent: BlockId, projection: LocalSyntheticBlockProjection) -> Result<BlockInfo>
```

The method must:

- resolve parent canonical snapshot;
- validate parent hash/height;
- apply nonce-only transitions by default;
- optionally apply conservative balance debit behind explicit mode;
- rebuild account RLP for touched accounts;
- rebuild the full account trie root;
- regenerate proof nodes for retained accounts;
- store snapshot by block hash;
- update block number/hash maps;
- emit `ChainEvent::NewBlock` with confirmed artifacts.

The existing `publish_confirmation_block` should be removed or replaced by this
projected append boundary for local stream usage.

### Tests

Add chain tests proving:

- projected nonce `k -> k + 1` changes state root;
- account proof for parent still verifies old nonce;
- account proof for child verifies new nonce;
- `StateProvider::account_state(address, child)` returns new nonce;
- projection fails when `expected_nonce` does not match parent snapshot;
- projection fails on missing account unless account creation is explicitly
  enabled;
- block hash and block number lookup agree for every appended block.

### Agent Review

- `architect`: ensure `ghostpool-chain` owns snapshots/proofs but not scheduling,
  builder policy, or projection registry.
- `code-reviewer`: review state-root/proof generation, error handling, and lock
  safety.

### Verification

Run:

```text
cargo fmt --check
cargo test -p ghostpool-chain --features local-synthetic,test-utils
cargo test -p ghostpool-chain --features local-synthetic,json-rpc,test-utils
```

### Exit Criteria

- Local synthetic chain can append multiple projected blocks.
- Exact-block proofs are block-specific.
- No builder, scheduler, or harness-only logic enters `ghostpool-chain`.

## Slice 2: Exact-Anchor Nonce Acquisition

### Goal

Stop treating user-local nonce counters as authoritative. A user signs using the
nonce from selected-anchor account state/proof.

### Scope

Primary files:

- `crates/harness/src/backend/mod.rs`
- `crates/harness/src/backend/local.rs`
- `crates/harness/src/tx_source.rs`
- `crates/harness/src/scenario.rs` or new stream scenario module
- JSON-RPC/reth backend stubs as needed for trait conformance

### Design

Add a harness-accessible exact-anchor account state boundary. Prefer one of:

- extend `HarnessBackend` with an account state method:
  `account_state(address, anchor) -> AccountState`;
- or expose a cloneable `StateProvider` wrapper alongside `witness_provider`.

The chosen boundary must preserve this split:

```text
ChainView selects anchor
HarnessBackend/StateProvider returns account state for address at anchor
SignedTxSource signs for requested nonce
Client preparation proves the same nonce through AccountProofProvider
```

Refactor generated tx source from "next nonce owner" to "signer/template":

```rust
sign_tx(chain_id, anchor, nonce, workload_id) -> TxSourceOutput
```

`confirmed nonce history` remains user actor state for stale-anchor skip logic;
it is not the source used for signing.

### Tests

Add tests proving:

- generated user signs the nonce returned by selected-anchor account state;
- future nonce attempt fails at client/proof or admission path;
- stale anchor skip prevents signing `k + 1` against anchor nonce `k`;
- replacement workload can sign the same nonce with bumped public fee when
  enabled.

### Agent Review

- `architect`: verify `ChainView` remains account-state-free.
- `code-reviewer`: verify no hidden internal counter remains authoritative.
- `test-engineer`: verify stale anchor and future nonce paths are tested.

### Verification

Run:

```text
cargo fmt --check
cargo test -p ghostpool-harness
cargo test -p ghostpool-client
cargo test -p ghostpool-mempool
```

### Exit Criteria

- All generated stream transactions derive nonce from selected anchor state.
- Existing `GeneratedEip1559TxSource` or replacement type cannot silently
  advance nonce without anchor state.

## Slice 3: Encrypted Inclusion Candidate API

### Goal

Add a mempool builder-selection surface that does not depend on opening or
decryption.

### Scope

Primary files:

- `crates/mempool/src/entry.rs`
- `crates/mempool/src/pool.rs`
- `crates/mempool/src/verified.rs`
- `crates/mempool/src/lib.rs`
- `crates/mempool/src/error.rs`, only if new candidate errors are needed

### Design

Add `EncryptedInclusionCandidate` or equivalent:

```rust
pub struct EncryptedInclusionCandidate {
    pub nullifier: NullifierIndex,
    pub tx_commit: TxCommit,
    pub payload_commitment: PayloadCommitment,
    pub ciphertext_commitment: CiphertextCommitment,
    pub public_meta: PublicMeta,
    pub anchor: ChainAnchor,
    pub admitted_at: LifecycleStamp,
    pub candidate_sequence: u64,
}
```

Add a pool API shaped like:

```rust
pub fn encrypted_inclusion_candidates(&self) -> Result<Vec<EncryptedInclusionCandidate>>
```

It must revalidate:

- entry is admitted and proof-valid;
- anchor is canonical and inside block window;
- anchor fields match retained block;
- current base fee is covered;
- nullifier is not confirmed;
- entry is the current replacement winner;
- entry is not expired.

It must not inspect `OpeningState::OpenedValid` and must not include payload
bytes.

The current opened `BuilderReadyPayload` API may remain only as a diagnostic or
opening-focused handoff surface if it is renamed or documented as a target
diagnostic API. It must not remain as a compatibility builder API, and the
stream path must not use it. If no target diagnostic workload needs it, delete
it.

### Tests

Add mempool tests proving:

- unopened admitted entries can become encrypted candidates;
- candidate fields contain no payload bytes;
- stale anchors are excluded;
- underpriced entries are excluded;
- confirmed nullifiers are excluded;
- replacement loser is excluded and replacement winner is exposed;
- opened-invalid state does not matter for the default encrypted candidate path
  unless the entry itself was otherwise invalid.

### Agent Review

- `architect`: review privacy boundary and surface naming.
- `code-reviewer`: review replacement/current-entry handling and revalidation
  correctness.
- `security-review` or `critic`: check that no plaintext leaks into candidate
  type or artifacts.

### Verification

Run:

```text
cargo fmt --check
cargo test -p ghostpool-mempool
cargo test -p ghostpool-validator --features mock
```

### Exit Criteria

- Builder selection can operate without opening.
- No default stream code depends on `BuilderReadyPayload`.

## Slice 4: Harness Stream Core

### Goal

Introduce the local stream runtime pieces without yet optimizing artifacts or
CLI polish.

### Scope

Primary files:

- `crates/harness/src/runtime.rs`
- `crates/harness/src/scenario.rs` or a new `stream` scenario module
- `crates/harness/src/backend/mod.rs`
- `crates/harness/src/backend/local.rs`
- `crates/harness/src/lib.rs`
- `crates/harness/src/main.rs`, only for minimal routing if needed

### Components

Implement:

- stream configuration model;
- virtual clock;
- deterministic scheduler;
- local builder policy:
  - `fifo`;
  - `fee-desc`;
  - `none`;
- builder capacity;
- private projection registry;
- local confirmation materializer;
- runtime loop:

```text
observe initial block
for slot in 0..blocks:
  select anchor
  schedule eligible users
  read exact-anchor nonce
  sign and prepare encrypted tx
  submit to GhostPool
  collect encrypted candidates
  builder selects using public metadata
  materialize confirmations and transitions
  append projected synthetic block
  observe ChainEvent into ChainView and GhostPool
  record metrics
```

### Tests

Add harness tests proving:

- one user can submit across multiple blocks and nonce advances each block;
- multiple users advance independently;
- capacity less than candidate count leaves non-included candidates pending;
- `none` inclusion policy emits empty blocks and does not project nonce;
- confirmation event filters included nullifiers from the pool;
- builder policy cannot access private projection fields.

### Agent Review

- `architect`: review runtime ownership and builder/projection separation.
- `code-reviewer`: review state machine and error handling.
- `test-engineer`: review coverage for multi-block and capacity cases.

### Verification

Run:

```text
cargo fmt --check
cargo test -p ghostpool-harness
cargo test -p ghostpool-chain --features local-synthetic,json-rpc,test-utils
cargo test -p ghostpool-mempool
```

### Exit Criteria

- Local stream works in-process for virtual time.
- Multi-block nonce progression is visible through exact anchor proofs.
- Opening is not required for builder selection.

## Midpoint Multi-Agent Review

Run this after Slice 4, before artifact/CLI expansion.

### Review Inputs

- Source design document.
- This implementation plan.
- Diffs from Slices 1-4.
- Passing and failing verification logs.
- One local stream artifact sample, even if preliminary.

### Required Agents

- `architect`: decide whether ownership boundaries still match the target
  architecture.
- `critic`: challenge the direction and identify whether later slices should be
  changed.
- `test-engineer`: evaluate whether the current tests actually prove multi-block
  nonce/account-proof behavior.
- `verifier`: confirm command evidence and inspect artifact sample consistency.

### Required Questions

- Do user, mempool, builder, and chain provider still match the Actor Boundary
  Contract?
- For each new or changed data type, is the owner, reader set, writer set, and
  artifact privacy class unambiguous?
- Does any builder path see sender, nonce, value, signed tx bytes, decrypted
  payload bytes, or projection registry data?
- Does `ChainView` remain account-state-free?
- Are future nonce transactions rejected before candidate exposure?
- Does projected block append regenerate state root and exact proofs?
- Is opening still only diagnostic or workload-specific?
- Should the remaining plan change before investing in artifacts and CLI?

### Allowed Outcomes

- Continue with Slice 5 as written.
- Reorder Slices 5 and 6 if artifacts are needed earlier for debugging.
- Add a corrective slice before Slice 5 if ownership drift is found.
- Drop conservative balance debit from the current delivery if nonce-only
  projection is not yet stable.

### Gate

Do not proceed until all BLOCK findings are fixed or the plan is explicitly
revised with a clear reason.

## Slice 5: Artifact Contract And Privacy Classes

### Goal

Replace one-shot lifecycle artifacts with stream artifacts that distinguish
builder-policy-safe data from restricted diagnostics.

### Scope

Primary files:

- `crates/harness/src/artifact.rs`
- `crates/harness/src/lib.rs`
- `docs/harness-architecture.md`, only if current harness docs need alignment
- `docs/milestone-5-integration-evaluation.md`, only if claims need correction

### Artifact Sets

Builder-policy-safe:

- `outputs/inclusion_candidates.jsonl`
- `inclusions.jsonl`
- relevant block/event metadata

Restricted diagnostics:

- `scheduler.jsonl`
- `projection_links.jsonl`
- `account_state.jsonl`
- `users.jsonl`
- witness/prover records that identify local generated users

Stream metrics:

- `blocks.jsonl`
- `pool_metrics.jsonl`
- `filtering.jsonl`
- `summary.json`
- `claims.json`

### Tests

Add tests proving:

- builder-policy-safe artifacts contain no sender, nonce, value, signed tx, or
  decrypted payload fields;
- restricted artifacts are labeled as restricted diagnostics;
- line counts match block/candidate/inclusion/projection counts;
- `claims.json` does not claim live Ethereum execution, real builder
  integration, or opened-payload builder handoff for default stream runs.

### Agent Review

- `security-review` or `critic`: review artifact privacy classes and claim
  wording.
- `code-reviewer`: review serializers and backward-incompatible cleanup.
- `verifier`: inspect sample artifacts from a local run.

### Verification

Run:

```text
cargo fmt --check
cargo test -p ghostpool-harness
cargo run -p ghostpool-harness -- --backend local-synthetic --scenario local-stream --blocks 5 --users generated:3 --txs-per-block 2 --builder-capacity 1 --out /tmp/ghostpool-local-stream-artifacts
```

Exact CLI spelling may differ after implementation, but the smoke must prove
the same run shape.

### Exit Criteria

- Artifacts can reconstruct scheduler decisions, candidates, inclusions,
  projection links, projected account state, block events, and pool filtering.
- Builder-policy-safe artifacts do not leak hidden transaction data.

## Slice 6: CLI And Scenario Surface

### Goal

Expose local stream runs through a clear harness interface and remove reliance on
the current one-shot path for local multi-block experiments.

### Scope

Primary files:

- `crates/harness/src/main.rs`
- `crates/harness/src/scenario.rs` or new scenario modules
- `crates/harness/src/lib.rs`
- `docs/harness-architecture.md`

### Required Configuration

Support configuration equivalent to:

```text
scenario = local-stream
backend = local-synthetic
blocks = u64
clock = virtual | realtime
block_time_ms = u64
users = generated:N
txs_per_block = usize
builder_capacity = usize
max_in_flight_per_user = usize
opening_policy = none | post-inclusion | delayed:N | drop-rate:P | invalid-mix:P
inclusion_policy = fifo | fee-desc | none
state_projection = nonce-only
anchor_confirmations = u64
base_fee_policy = constant | schedule
seed = u64
out = path
```

Conservative balance debit may remain hidden or experimental until nonce-only
mode is fully verified.

### Tests

Add CLI/config tests proving:

- invalid `blocks = 0` is rejected;
- invalid `users = 0` is rejected;
- `builder_capacity = 0` maps to empty blocks or is rejected explicitly;
- default opening policy is `none`;
- default clock is virtual;
- default projection is nonce-only.

### Agent Review

- `code-reviewer`: review config parsing and error clarity.
- `test-engineer`: review CLI and scenario coverage.
- `architect`: verify CLI names do not bake in legacy one-shot assumptions.

### Verification

Run:

```text
cargo fmt --check
cargo test -p ghostpool-harness
cargo run -p ghostpool-harness -- --backend local-synthetic --scenario local-stream --blocks 3 --users generated:2 --txs-per-block 1 --out /tmp/ghostpool-local-stream-smoke
```

### Exit Criteria

- A user can run a deterministic local stream scenario from CLI.
- One-shot encrypted-tx behavior is not the default local stream architecture.

## Slice 7: Negative Paths And Replacement Pressure

### Goal

Prove the architecture handles realistic edge cases without builder plaintext
access.

### Scope

Primary files:

- `crates/mempool/src/pool.rs`
- `crates/mempool/src/verified.rs`
- `crates/harness/src/scenario.rs` or stream modules
- `crates/harness/src/artifact.rs`

### Cases

Implement or verify:

- future nonce tx is rejected before candidate exposure;
- stale anchor causes user skip when `anchor_confirmations > 0`;
- replacement winner is exposed, loser is not;
- invalid opening diagnostic does not affect default encrypted candidate
  selection;
- expired entry is not exposed;
- builder capacity defers candidates without confirming them;
- reorg support remains either implemented consistently or explicitly out of
  scope for this delivery.

### Agent Review

- `test-engineer`: verify each case is tested with explicit assertions.
- `critic`: challenge whether any negative path accidentally depends on
  plaintext or harness internals.
- `code-reviewer`: review replacement and expiry logic.

### Verification

Run:

```text
cargo fmt --check
cargo test -p ghostpool-mempool
cargo test -p ghostpool-harness
cargo test -p ghostpool-validator --features mock
```

### Exit Criteria

- Negative paths are recorded as data when expected.
- Invariant failures abort clearly.
- No future nonce or replacement loser reaches builder selection.

## Slice 8: Full Integration Closure

### Goal

Close the local stream architecture with full verification, documentation, and
handoff evidence.

### Scope

Primary files:

- all touched crates;
- `docs/design/local-synthetic-stream-harness.md`;
- `docs/design/local-synthetic-stream-implementation-plan.md`;
- `docs/harness-architecture.md`;
- milestone/evidence docs whose claims mention local harness behavior.

### Documentation Updates

Update docs to state:

- local stream uses encrypted inclusion candidates, not opened payloads;
- builder does not decrypt;
- local chain uses synthetic projection, not EVM execution;
- claims are local protocol-flow simulation claims;
- artifact privacy classes and claim boundaries.

### Verification

Run the full relevant matrix:

```text
cargo fmt --check
cargo check -p ghostpool-chain --features local-synthetic,json-rpc,test-utils
cargo test -p ghostpool-chain --features local-synthetic,json-rpc,test-utils
cargo test -p ghostpool-chain --features ethereum-plaintext --all-targets
cargo check -p ghostpool-client --features json-rpc
cargo test -p ghostpool-mempool
cargo test -p ghostpool-harness
cargo check -p ghostpool-harness --features json-rpc,sp1
cargo test -p ghostpool-validator --features mock
```

Run at least two stream smoke tests:

```text
cargo run -p ghostpool-harness -- --backend local-synthetic --scenario local-stream --blocks 5 --users generated:3 --txs-per-block 2 --builder-capacity 1 --out /tmp/ghostpool-local-stream-cap1
cargo run -p ghostpool-harness -- --backend local-synthetic --scenario local-stream --blocks 4 --users generated:2 --txs-per-block 2 --builder-capacity 2 --out /tmp/ghostpool-local-stream-cap2
```

Expected smoke evidence:

- block count equals configured blocks plus initial anchor event;
- confirmed count equals included count;
- account nonce increments match included count per user;
- non-included candidates remain unconfirmed until selected or expired;
- builder-policy-safe artifacts contain no hidden fields;
- `ChainView` selected anchors match emitted canonical blocks.

### Agent Review

- `architect`: final architecture conformance.
- `code-reviewer`: final code review across all touched modules.
- `test-engineer`: final test adequacy review.
- `verifier`: final evidence and command review.
- `critic`: final direction and claim-boundary review.

The final review must explicitly search for retained legacy/compatibility code.
Any old local one-shot path, opened-payload builder default, artifact
compatibility alias, or compatibility wrapper must be treated as a blocking
finding unless it has been redesigned as a named target diagnostic feature.

### Exit Criteria

- All verification commands pass or documented unsupported gaps are accepted.
- Final artifacts demonstrate multi-block nonce-aware stream behavior.
- Docs and claims match the implemented behavior.

## Final Multi-Agent Review

Run after Slice 8 and before declaring completion.

### Required Review Lanes

1. Architecture lane, `architect`
   - Check ownership boundaries.
   - Check the user/mempool/builder/chain Actor Boundary Contract for every
     touched API and artifact.
   - Check no account state leaked into `ChainView`.
   - Check builder/projection/confirmation boundaries.

2. Code quality lane, `code-reviewer`
   - Check correctness, maintainability, public API clarity, and removal of
     legacy coupling.

3. Test lane, `test-engineer`
   - Check unit, integration, CLI, negative-path, and artifact assertions.

4. Evidence lane, `verifier`
   - Check command outputs, smoke artifacts, and line-count/state consistency.

5. Direction lane, `critic`
   - Challenge whether implementation still matches the original target design
     or should be documented as a different architecture.

### Required Final Questions

- Are user, mempool, builder, and chain provider roles still disjoint by data
  ownership and mutation authority?
- Is every cross-actor handoff explicit, typed, and limited to the receiving
  actor's allowed data?
- Can a generated user submit across multiple blocks with nonce derived from
  exact anchor state each time?
- Can a future nonce transaction reach the encrypted candidate set? It must not.
- Can builder policy observe sender, nonce, value, payload, or projection data?
  It must not.
- Does projected chain state produce exact account proofs for the next block?
- Do confirmed nullifier events filter the pool through the canonical
  `ChainEvent` path?
- Are artifact claims precise and privacy-classed?
- Are live-chain, real-builder, and full-EVM-execution claims excluded?
- Is any legacy or compatibility path still present? It must be removed or
  justified as a target-architecture component.

### Final Gate

Completion requires:

- no BLOCK findings from architecture or critic lanes;
- no HIGH findings from code-reviewer;
- verifier confirms command evidence and smoke artifacts;
- test-engineer confirms coverage or explicitly accepted gaps;
- final summary states remaining risks, if any.

## Handoff Instructions

The next execution agent should:

1. Read this plan and the source design document first.
2. Run `git status --short` and protect unrelated user changes.
3. Start with Slice 0 and update the active slice status in the handoff note.
4. For each slice, write a short local plan before editing.
5. Keep edits scoped to the slice.
6. Delete or rewrite legacy code in that slice when it conflicts with the target
   architecture.
7. Do not add compatibility aliases or old-path wrappers.
8. Run the slice verification commands.
9. Launch the listed review agents for the slice.
10. Fix blocking findings before proceeding.
11. Run the midpoint review after Slice 4 and allow plan changes.
12. Run the final multi-agent review after Slice 8.

Use `$team` if executing multiple disjoint slices in parallel. Suggested split:

- Worker A: Slice 1 chain projection.
- Worker B: Slice 3 mempool encrypted candidate API.
- Worker C: Slice 5 artifacts after Slice 4 is stable.
- Leader: Slice 2 and Slice 4 integration, because they connect chain, mempool,
  client preparation, and runtime semantics.

Use `$ralph` if executing sequentially with review gates. The leader should keep
the critical path local and delegate only bounded review or disjoint file sets.

## Acceptance Criteria

The implementation is complete when all of the following are true:

- Local stream scenario runs for multiple blocks.
- Users sign using exact-anchor account nonce, not internal counters.
- Admission proof rejects future nonce transactions before candidate exposure.
- Mempool exposes encrypted inclusion candidates without opening/decryption.
- Builder selection uses only public metadata and commitments.
- User, mempool, builder, and chain provider boundaries match the Actor Boundary
  Contract.
- Every cross-actor data handoff has an explicit owner, reader set, writer set,
  and privacy class.
- Included candidates materialize confirmed nullifier artifacts.
- Projected blocks update nonce snapshots and regenerate state roots/proofs.
- `ChainView` remains account-state-free.
- Confirmed nullifier events filter the pool through `GhostPool::apply_chain_event`.
- Artifacts reconstruct blocks, candidates, inclusions, projection links,
  account-state changes, and pool metrics.
- Builder-policy-safe artifacts contain no hidden transaction fields.
- Docs do not claim live Ethereum performance, real builder integration, full
  EVM execution, exact gas accounting, or opened-payload builder handoff for the
  default stream path.
