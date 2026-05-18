# Local Synthetic Stream Harness Architecture

Date: 2026-05-15

Status: design specification.

This document defines the target architecture for the local synthetic harness as
a continuous, nonce-aware simulation environment. It is intentionally not an
implementation plan. It describes ownership, component boundaries, required
behavior, invariants, and artifact contracts.

The existing one-shot local harness may be replaced entirely. There is no
legacy compatibility requirement for current local scenario internals, current
CLI spelling, current artifact layout, or current helper type names. Public
crate boundaries should remain coherent, but transitional compatibility code is
not a design goal.

## Purpose

The local synthetic harness must simulate the GhostPool control flow over a
sequence of canonical blocks:

```text
canonical blocks advance
  -> users observe exact anchors
  -> users choose nonce from anchor state
  -> clients prepare encrypted transactions
  -> mempool admits encrypted envelopes
  -> validator state exposes encrypted inclusion candidates
  -> a local builder selects candidates using public metadata only
  -> local confirmation materializes selected-candidate artifacts
  -> synthetic chain appends a projected block
  -> confirmed nullifier artifacts are emitted in block events
  -> the mempool filters confirmed entries
  -> artifacts capture the run
```

The harness is not a full Ethereum execution engine. It models the parts of the
chain that GhostPool depends on for local experiments:

- exact-block account nonce and proof consistency;
- canonical block progression;
- EIP-1559 signed payload identity as private simulation ground truth;
- encrypted-envelope inclusion as a block-scoped event;
- confirmed nullifier publication;
- mempool filtering after canonical confirmation.

## Goals

- Drive real GhostPool user-client preparation and validator-side mempool code.
- Support many users over many blocks, not only a single batch.
- Make every generated transaction nonce derive from the selected chain anchor.
- Preserve exact-block witness semantics for every prepared transaction.
- Keep local account state, state roots, and account proofs consistent at every
  synthetic block.
- Keep builder selection independent of decrypted payloads, senders, nonces, and
  transaction values.
- Separate block inclusion projection from full EVM execution.
- Produce deterministic, auditable artifacts for experiments and regression
  tests.
- Support virtual-time runs for fast evaluation and real-time runs for demos or
  soak tests.
- Make local synthetic results clearly distinguishable from live-chain or
  production performance evidence.

## Non-Goals

- The local harness must not execute EVM bytecode.
- The local harness must not produce receipts, logs, gas refunds, storage
  writes, or contract execution traces.
- The local harness must not implement Ethereum consensus, fork choice, or
  networking.
- The local harness must not treat synthetic runs as live-chain performance
  evidence.
- The harness must not prepare transactions by hand-building `TxEnvelope`
  values. Envelopes must come from the real `ghostpool-client` preparation
  path.
- The harness must not use `latest` state for witnesses. Every witness must be
  bound to an exact anchor.
- The builder must not decrypt, open, inspect, decode, or receive the hidden
  signed transaction payload.
- The harness must not carry compatibility code for the current one-shot local
  lifecycle if that compatibility conflicts with the target architecture.

## Architectural Principles

1. **Exact anchor first.** Users do not own authoritative nonces. The selected
   chain anchor determines the account proof, and the account proof determines
   the nonce used by the signed transaction.

2. **Projection, not execution.** Local block inclusion projects only the
   account-state effects required for future GhostPool witnesses. The default
   projection is nonce-only. Conservative balance debit may be optional, but
   full EVM execution is out of scope.

3. **One shared chain, many independent users.** Chain state and witness
   providers are shared. Signing authority and pending-user policy are
   user-local.

4. **The builder sees only public selection data.** Builder inputs are encrypted
   candidate references, public metadata, commitments, anchors, and local policy
   parameters. Sender, nonce, value, and payload bytes are not builder inputs.

5. **The mempool remains validator-side.** The harness does not bypass
   `GhostPool::submit`, the encrypted inclusion-candidate surface, optional
   opening state transitions, or canonical `ChainEvent` application.

6. **Private projection is not builder authority.** The local simulator may keep
   private projection records so synthetic account state can advance after
   inclusion. Those records are not visible to builder policy and do not imply
   full Ethereum execution.

7. **The proof is the nonce eligibility filter.** A candidate is eligible only
   because admission proof verification established that the hidden signed
   transaction nonce equals the sender account nonce at the committed anchor.
   Future nonce transactions must fail before builder selection.

8. **Determinism by default.** A virtual clock, seeded scheduling, deterministic
   user generation, deterministic synthetic block hashes, and deterministic
   artifact ordering are the default.

9. **Artifacts are part of the API.** Stream experiments must be explainable
   from emitted JSONL records without reading process memory or logs.

## Ownership

### `ghostpool-chain`

`ghostpool-chain` owns chain-domain primitives and provider behavior.

For local synthetic simulation, `ghostpool-chain::ethereum::local_synthetic`
owns:

- canonical synthetic block state;
- block-number and block-hash lookup;
- per-block account snapshots;
- Ethereum account trie state-root construction;
- exact-block account proof witness construction;
- chain event publication;
- rollback-safe canonical state representation for future reorg experiments;
- validation and application of explicit account-state projections.

It must not own:

- user scheduling;
- mempool policy;
- opening or decryption policy;
- builder capacity policy;
- CLI configuration;
- artifact writing;
- full EVM execution.

The local chain API should accept projected state transitions, not raw
`TxEnvelope` values and not arbitrary replacement snapshots. The chain provider
validates that requested transitions are consistent with its current canonical
state before committing a new block.

### `ghostpool-client`

`ghostpool-client` owns:

- user-side encrypted transaction preparation;
- signed EIP-1559 transaction construction helpers;
- private witness provider traits and adapters;
- signer witness provider traits;
- encryption adapter traits;
- preparation reports.

It must not own:

- global user scheduling;
- synthetic chain progression;
- block inclusion policy;
- local simulation artifacts.

The client remains a consumer of signed transaction bytes and exact-block
witnesses. It does not become a chain nonce manager.

### `ghostpool-mempool`

`ghostpool-mempool` owns:

- admission checks;
- proof verification handoff;
- nonce eligibility enforcement through the verified leaf proof;
- nullifier conflict/replacement behavior;
- encrypted envelope lifecycle state;
- encrypted inclusion-candidate surface exposing only public metadata,
  commitments, anchors, and lifecycle stamps;
- optional opening lifecycle state for diagnostics or opening-focused workloads;
- confirmed-nullifier filtering on canonical events.

It must not own:

- builder access to decrypted payloads;
- synthetic account-state projection;
- chain block production;
- user scheduling;
- artifact schemas specific to harness experiments.

### `ghostpool-harness`

`ghostpool-harness` owns:

- simulation runtime assembly;
- user actor construction;
- workload and scheduler policy;
- local builder/inclusion policy;
- local confirmation materialization from included encrypted candidates;
- optional opening/decryption policy;
- private projection registry keyed by submitted encrypted envelopes;
- clock policy;
- run configuration;
- artifact writing;
- experiment claim boundaries.

It materializes confirmed-nullifier artifacts and account-state projection inputs
from included encrypted candidates and private local records, then asks the local
synthetic chain to append a projected block. The projection registry is not a
builder input.

## System Components

### Chain View

`ChainView` is the canonical block view shared by scenarios and backends. It
owns only block identity and anchor selection state:

```text
canonical head
block_number -> BlockInfo
block_hash -> BlockInfo
reorg history needed by AnchorPolicy
```

It must not own:

```text
account nonces
account balances
account trie nodes
account proof witnesses
per-address local simulation state
```

The runtime uses `ChainView` to choose a `ChainAnchor`. Account state for that
anchor is then fetched from the configured `AccountProofProvider` or
`StateProvider`. For local synthetic runs, those providers read from
`LocalSyntheticChainProvider` snapshots. For live backends, they read from the
corresponding exact-block JSON-RPC or database provider.

This separation is mandatory. A user-visible nonce comes from the account proof
for the selected anchor, not from `ChainView` and not from a user-local counter.

### Local Synthetic Chain

The local synthetic chain is a canonical in-process chain provider with
per-block account snapshots.

Required state:

```text
chain_id
canonical head block
blocks_by_number
blocks_by_hash
snapshots_by_hash
account snapshots per canonical block
event subscribers
finalization policy, if configured
```

Each block snapshot contains:

```text
BlockInfo
ChainAnchor
accounts[address] -> LocalSyntheticAccountSnapshot
state_root
projection journal for diagnostics
confirmed nullifier artifacts emitted by the block
```

Each account snapshot contains:

```text
balance
nonce
storage_root
code_hash
account_rlp
proof_nodes
```

The local chain must expose exact-block account witnesses:

```text
account_proof_at(chain_id, address, anchor)
```

The returned witness must be generated from the account trie whose root equals
`anchor.state_root`. If the anchor hash is unknown, non-canonical, stale beyond
the retained horizon, or inconsistent with the requested anchor fields, the
provider must fail closed.

### Account State Projection

Account state projection is the local replacement for full Ethereum execution.
Its purpose is only to keep future account witnesses coherent after local block
inclusion.

The default projection model is nonce-only:

```text
included encrypted candidate C has private projection record:
  sender address A
  anchor nonce k
current account snapshot for A has nonce k
next account snapshot for A has nonce k + 1
balance is unchanged
```

Optional conservative balance debit may be supported:

```text
debit = tx.value + tx.gas_limit * tx.max_fee_per_gas
next balance = previous balance - debit
```

The conservative debit mode is not exact Ethereum accounting. It is a
fail-closed stress model for balance exhaustion. It requires a private
projection record containing enough signed-transaction metadata to compute the
maximum debit. It must be labeled separately in artifacts and claims.

Projection records are local simulator state. They may be produced while the
user actor prepares an encrypted envelope because the harness controls generated
users and transaction templates. They must not be passed to builder selection.
The builder chooses encrypted candidates without knowing whether two candidates
share a sender or nonce.

Projection records are not the primary filter for future nonce transactions.
Future nonce transactions are invalid at admission because the leaf proof binds
the hidden signed transaction nonce to the sender account nonce in the exact
anchor account proof. Projection validation exists to catch simulator bugs,
stale private records, or inconsistent synthetic chain state.

Projection input should be explicit and validated:

```rust
pub struct LocalSyntheticBlockProjection {
    pub timestamp: u64,
    pub base_fee_per_gas: U256,
    pub included_candidates: Vec<LocalSyntheticIncludedCandidate>,
    pub account_transitions: Vec<LocalSyntheticAccountTransition>,
    pub confirmed_artifacts: Vec<ConfirmedNullifierArtifact>,
}

pub struct LocalSyntheticIncludedCandidate {
    pub nullifier: NullifierIndex,
    pub tx_commit: TxCommit,
    pub ciphertext_commitment: CiphertextCommitment,
}

pub enum LocalSyntheticAccountTransition {
    NonceAdvance {
        address: Address,
        expected_nonce: u64,
        by: u64,
    },
    ConservativeDebit {
        address: Address,
        max_amount: U256,
    },
}
```

This is a target interface sketch, not a required final spelling. The important
property is that the chain provider receives explicit, verifiable transitions
instead of raw mempool objects or unconstrained snapshots.

Projection materialization rules:

- every account transition must be backed by an included encrypted candidate and
  a private projection record;

Local chain transition validation rules:

- every account transition must reference an included encrypted candidate;
- `expected_nonce` must equal the current canonical account nonce.
- `by` must be nonzero.
- `expected_nonce + by` must not overflow.
- a transition must not create an account with code.
- conservative debit must not underflow balance.
- multiple transitions for the same address in one block must be ordered and
  sequential.
- if the initial account is missing, the projection must fail unless the
  simulation explicitly supports account creation.

### Private Projection Registry

The private projection registry is harness-owned local simulation state. It
connects an encrypted envelope identifier to the account transition that must be
applied if that envelope is selected for synthetic inclusion.

Registry key material:

```text
nullifier
tx_commit
ciphertext_commitment
payload_commitment
```

Private registry value:

```text
user_label
sender_address
anchor
anchor_nonce
optional max_debit metadata
record_status
```

The registry lifecycle is:

```text
prepared
  -> submitted
  -> admitted
  -> candidate_exposed
  -> selected
  -> projected
  -> confirmed_applied
```

Alternative terminal or rollback states:

```text
submit_rejected
admission_rejected
expired
replaced
projection_rejected
reorg_rolled_back
```

Only records in a state compatible with the mempool's encrypted candidate
surface may be used for projection. If a selected candidate has no matching
registry record, or if the registry record is not in the expected lifecycle
state, the run must fail closed. This is a simulator consistency failure, not a
builder policy decision.

The registry must not be consulted by builder ordering, filtering, or capacity
logic. It is used only after builder selection to materialize local confirmation
artifacts and state transitions.

### User Actors

A user actor represents one independent user-side GhostPool client boundary.

User actor state:

```text
label
address
signing provider
transaction template
pending reservations
confirmed nonce history
submission counters
replacement counters
skip counters
```

The actor must not use an internal nonce counter as the source of truth. For
each candidate transaction, the actor uses the selected anchor to query the
chain-side account state or account proof. The account nonce at that exact
anchor is the candidate signed transaction nonce.

Default pending rule:

```text
max_in_flight_per_user = 1
```

If a user already has an unconfirmed transaction, that user is not eligible to
create a higher-nonce transaction. Replacement workloads may create a new
transaction with the same nonce and a higher fee, subject to mempool replacement
rules.

Confirmed nonce rule:

- If the selected anchor is stale and still reports a nonce that the actor
  already knows was confirmed, the actor must skip. This can happen when
  `AnchorPolicy.confirmations > 0`.
- A user becomes eligible for the next nonce only when the selected anchor
  includes the projected nonce advance.

This rule is essential. The harness must not silently sign nonce `k + 1`
against an anchor whose account proof still says nonce `k`.

### Scheduler

The scheduler decides which eligible users attempt to prepare transactions in a
block slot.

Scheduler inputs:

```text
block slot
selected anchor
user actor states
target txs per block
seeded randomness
pending limits
workload policy
```

Scheduler outputs:

```text
selected users
skipped users with reason
replacement candidates, if workload enables replacements
```

Required scheduler policies:

- deterministic round-robin;
- seeded random;
- fixed txs-per-block cap.

Additional policies may include fee distribution, bursty arrivals, per-user
rate limits, and replacement pressure.

### Client Preparation

For every scheduled user:

```text
selected anchor
  -> account nonce at exact anchor
  -> signed EIP-1559 tx with that nonce
  -> GhostPoolClient::prepare_encrypted_transaction
  -> GhostPool::submit
```

The harness must record both preparation success and failure. A failed
preparation is a simulation event, not a process crash, unless the failure
violates a hard invariant.

Preparation must continue to use:

- shared `PrivateWitnessProvider` backed by the local synthetic chain;
- user-local `LocalSignerWitnessProvider`;
- configured `LeafProver`;
- configured encryption adapter.

For local synthetic runs, preparation also records a private projection record:

```text
nullifier
tx_commit
ciphertext_commitment
user label
sender address
anchor
anchor nonce
optional signed-transaction metadata for conservative debit
```

This record is required for synthetic nonce projection, but it is not exposed to
builder selection. Public artifacts may record its existence and projection
result; they must not describe it as data available to the builder.

### Encrypted Inclusion Candidate Surface

The mempool exposes builder-selectable encrypted candidates through a dedicated
surface. This surface is distinct from any opened-payload diagnostic handoff and
is the only builder-selection input in the default stream path.

Target candidate shape:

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

This is a target interface sketch, not a required final spelling. The required
property is that the candidate contains enough public information for builder
ordering and capacity policy while containing no hidden transaction fields.

Candidate generation must revalidate:

- the envelope is admitted and proof-valid;
- the leaf proof was checked against the current verifier manifest;
- the anchor is still canonical and inside the configured block window;
- the envelope anchor fields still match the retained block;
- the envelope is not underpriced for the current base fee;
- the nullifier has not been confirmed;
- the entry is the current replacement winner for its nullifier;
- the entry has not expired under local pool policy.

Candidate generation must not require opening or decryption. Opened payload
state may exist for diagnostic workloads, but it is not an input to the default
candidate surface.

The candidate surface must not expose:

```text
sender
nonce
to
value
calldata
signed transaction bytes
decrypted payload bytes
private projection record fields
```

### Opening and Decryption Policy

Opening policy determines whether admitted envelopes are opened for diagnostics,
negative-path testing, or a workload that explicitly studies opened-payload
handoff. It is not on the default builder-selection path.

Required policies:

- `none`: do not open encrypted envelopes during ordinary stream inclusion.
- `post-inclusion`: open included envelopes after synthetic confirmation for
  diagnostics.
- `delayed`: open after a configured number of blocks.
- `drop-rate`: probabilistically skip openings with a deterministic seed.
- `invalid-mix`: produce controlled invalid openings for negative-path tests.

The default stream experiment should use `none` because builder selection must
not depend on plaintext availability. If a workload opens payloads before
inclusion, that workload must be labeled as an opening-focused handoff test and
must not claim encrypted builder selection.

### Builder and Inclusion Policy

The local builder chooses which encrypted inclusion candidates are included in
the next synthetic block. It cannot decrypt candidates and must not receive
decrypted payload bytes, sender addresses, nonces, values, or projection
records.

Builder inputs:

```text
encrypted_inclusion_candidates()
block capacity
inclusion policy
public fee/gas metadata
nullifier and transaction commitments
anchor fields
base fee
```

Builder outputs:

```text
included encrypted candidate references
not-included candidate references with reason
```

Required inclusion policies:

- `fifo`: deterministic insertion/order based inclusion.
- `fee-desc`: sort by public fee metadata, highest fee first.
- `none`: produce empty blocks for baseline tests.

The builder must only include candidates returned by the mempool's encrypted
inclusion-candidate API.

The builder does not execute the transaction, decode the signed transaction, or
derive account projection transitions. After builder selection, the harness
resolves private projection records for the included candidates and passes
validated transitions to the local synthetic chain.

The builder does not need to enforce sender nonce order. Future nonce candidates
must fail proof verification before they become inclusion candidates, and
same-sender same-nonce candidates share the same slot nullifier and are handled
by mempool conflict/replacement policy. Projection-time nonce validation remains
mandatory as a fail-closed consistency check, not as the normal future-nonce
filter.

### Local Confirmation Materialization

Local confirmation materialization is harness-owned. It runs after builder
selection and before the local chain appends the next projected block.

Inputs:

```text
builder selection
encrypted inclusion candidates
private projection registry
domain binding
commitment suite identifiers
parent synthetic block
```

Outputs:

```text
confirmed nullifier artifacts for selected candidates
account projection transitions
projection diagnostics
```

The materializer must not change the builder selection. It must fail closed if:

- an included candidate is no longer inclusion-eligible;
- a candidate has no private projection record;
- a projection record does not match the candidate identifiers;
- the projection record was not admitted or was replaced, expired, or already
  confirmed;
- the projected account nonce does not match the parent synthetic snapshot.

The confirmed artifacts are then passed to the local synthetic chain as part of
the block projection. The chain owns canonical event publication; the builder
does not emit `ChainEvent`s and does not publish confirmed artifacts.

### Clock

The simulation clock has two modes.

`virtual`:

- no wall-clock sleeping;
- every block slot advances immediately;
- deterministic and suitable for CI, regression, and experiments.

`realtime`:

- uses a configured interval such as 12 seconds;
- emits blocks on a timer;
- suitable for demos, long-running observation, or soak tests.

The clock must not change semantics. A virtual run and a realtime run with the
same seed and configuration should produce the same logical block sequence,
apart from wall-clock timestamps and elapsed-time measurements.

### Runtime Loop

The local stream scenario has one canonical runtime order:

```text
initialize genesis synthetic state
observe genesis block event

for each configured block slot:
  select anchor from observed ChainView
  schedule eligible users
  prepare and submit scheduled transactions
  collect encrypted inclusion candidates
  choose included candidates using public metadata only
  materialize confirmations and projection transitions
  append projected synthetic block
  observe the emitted block event
  optionally apply opening/decryption diagnostics
  record stream metrics
```

The loop may emit empty blocks. Empty blocks still advance block number,
timestamp, base fee policy, and canonical head.

`observe the emitted block event` is mandatory. The runtime must update
`ChainView` and `GhostPool` through the same `ChainEvent` path used by live
backends.

## Configuration Surface

The local stream configuration should describe the experiment without embedding
implementation choices:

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
state_projection = nonce-only | conservative-balance-debit
anchor_confirmations = u64
base_fee_policy = constant | schedule
seed = u64
out = path
```

Default values should favor deterministic, fast local closure:

```text
clock = virtual
block_time_ms = 12000
max_in_flight_per_user = 1
opening_policy = none
inclusion_policy = fifo
state_projection = nonce-only
anchor_confirmations = 0
base_fee_policy = constant
```

The delivered default stream exposes `opening_policy = none` and
`state_projection = nonce-only` on the main CLI. Opening-focused policies and
conservative balance debit remain separate future workload surfaces because the
default builder path must not depend on opened payloads or synthetic balance
debits.

## Artifact Contract

Stream artifacts must be stable enough for paper evidence, regression testing,
and replay.

Artifacts have two privacy classes:

- **Builder-visible simulation artifacts** contain only data that builder policy
  is allowed to use: commitments, public metadata, anchor fields, candidate
  sequence, inclusion decisions, and block identifiers.
- **Restricted diagnostic artifacts** may contain generated-user labels,
  addresses, nonces, balances, projection record identifiers, and private
  projection outcomes. These records are local-run diagnostics and must never be
  described as builder inputs.

The current one-shot artifact layout may be replaced. The stream layout should
preserve the same kinds of evidence while avoiding builder-visible plaintext
claims:

- `manifest.json`
- `summary.json`
- `claims.json`
- `events.jsonl`
- `txs.jsonl`
- `witnesses.jsonl`
- `openings.jsonl`, only when an opening policy is configured
- `filtering.jsonl`
- `outputs/inclusion_candidates.jsonl`
- `projection_links.jsonl`
- `users.jsonl`

The stream architecture requires additional files.

### `blocks.jsonl`

One record per synthetic block:

```text
block_number
block_hash
parent_hash
state_root
timestamp
base_fee_per_gas
scheduled_count
prepared_count
submitted_count
opened_count
candidate_count
included_count
confirmed_count
pool_size_after
projection_mode
```

### `scheduler.jsonl`

Restricted diagnostic record per scheduler decision:

```text
block_number
user_label
address
decision = selected | skipped
reason
anchor_block_number
anchor_block_hash
anchor_nonce
pending_count
```

### `inclusion_candidates.jsonl`

Builder-policy-safe simulation record per candidate considered by the encrypted
candidate surface:

```text
block_number
nullifier
tx_commit
ciphertext_commitment
payload_commitment
anchor_block_number
anchor_block_hash
gas_limit
max_fee_per_gas
max_priority_fee_per_gas
candidate_status = exposed | filtered
filter_reason
```

This file must not contain plaintext payload bytes, sender addresses, nonces, or
transaction values.

### `inclusions.jsonl`

Builder-visible simulation record per included encrypted candidate:

```text
block_number
block_hash
nullifier
tx_commit
ciphertext_commitment
inclusion_policy
confirmation_artifact_hash
```

### `projection_links.jsonl`

Restricted diagnostic record connecting inclusion to private projection state:

```text
block_number
nullifier
tx_commit
ciphertext_commitment
projection_record_id
projection_status
```

### `account_state.jsonl`

Restricted diagnostic record per projected account change:

```text
block_number
address
previous_nonce
next_nonce
previous_balance
next_balance
projection_mode
reason
```

### `pool_metrics.jsonl`

One record per block slot:

```text
block_number
verified_count
candidate_count
opened_valid_count
confirmed_applied_count
rejected_count
expired_count
replacement_count
```

### Error and Rejection Records

Failures must be recorded as data when they are expected workload outcomes:

```text
block_number
phase
user_label
address
anchor
error_kind
error_message
fatal = bool
```

Fatal invariant failures may abort the run after writing the error record.

## Claim Boundaries

A local stream run may claim:

- client-path encrypted transaction preparation occurred;
- exact-block account witnesses were used;
- user nonces were anchor-derived;
- local synthetic account proofs were state-root-consistent;
- mempool admission and encrypted inclusion-candidate lifecycle executed;
- local builder policy selected encrypted candidates using only public metadata;
- private local projection records advanced account state for selected
  candidates;
- confirmed nullifier artifacts filtered the mempool;
- synthetic nonce projection enabled multi-block user activity.

A local stream run must not claim:

- live Ethereum performance;
- real network propagation;
- real builder integration;
- a builder decrypted, opened, or inspected hidden transaction payloads;
- opened-payload builder handoff, unless the workload explicitly opts into and
  labels that separate handoff mode;
- full Ethereum transaction execution;
- exact gas accounting;
- production chain reorg behavior unless a reorg scenario explicitly injects
  and records it;
- admission-grade ZK proof evidence unless the selected prover mode actually
  provides that evidence.

## Required Invariants

These invariants define correctness of the architecture.

### Anchor and Witness

- Every prepared transaction uses an explicit `ChainAnchor`.
- `ChainView` selects anchors but never stores account nonce, balance, or proof
  material.
- Every account proof is fetched for the same anchor used in the transaction
  envelope.
- The account proof witness verifies against the anchor state root.
- The harness never uses `latest` as a witness target.

### Nonce

- A generated signed transaction nonce equals the sender account nonce at the
  selected anchor.
- A user cannot generate a higher-nonce transaction while a lower nonce is
  pending, unless the configured workload explicitly models replacement.
- A confirmed nonce cannot be reused even if a stale anchor still reports it.
- If `anchor_confirmations > 0`, a user waits until the selected anchor includes
  the projected nonce advance before generating the next nonce.
- A block projection that includes nonce `k` for address `A` produces a next
  canonical account snapshot where `A.nonce == k + 1`.

### Inclusion

- Only encrypted inclusion candidates may be included.
- Builder selection input contains no decrypted payload bytes, sender addresses,
  nonces, transaction values, or private projection records.
- Future nonce transactions never become inclusion candidates because admission
  proof verification rejects them.
- Included candidates produce confirmed nullifier artifacts.
- Confirmed artifacts correspond to included candidate nullifiers and transaction
  commitments.
- Same-slot replacement is mediated by the nullifier/replacement policy before
  builder selection.

### Chain State

- Every appended block has a parent equal to the previous canonical head.
- Every appended block has a state root derived from its account snapshot.
- Every canonical block hash maps to exactly one retained snapshot.
- Account state lookup by block hash and by block number agree.
- Reorg-capable state must retain enough block journal data to rollback
  confirmed artifacts and account snapshots consistently.

### Mempool

- All submitted envelopes pass through `GhostPool::submit`.
- All configured openings pass through `GhostPool::apply_opening`.
- Builder candidates come from the mempool's encrypted inclusion-candidate API.
- The encrypted inclusion-candidate API revalidates anchor freshness, current
  base fee, replacement winner status, expiry, and confirmed-nullifier exclusion.
- Default candidate generation does not require opening or decryption.
- Confirmed nullifiers are applied through canonical `ChainEvent` handling.
- After a confirmed artifact is applied, the corresponding nullifier is no
  longer inclusion-eligible.

### Determinism

- With the same seed and virtual-clock configuration, a run produces the same
  logical sequence of scheduler decisions, inclusions, block hashes, account
  roots, and nullifier confirmations.
- Wall-clock timing fields are diagnostic and must not be part of deterministic
  replay identity.

## Failure Semantics

The simulator distinguishes expected workload failures from invariant failures.

Expected workload failures are recorded and do not necessarily abort:

- user skipped because pending limit is reached;
- user skipped because selected anchor is stale for that user's next nonce;
- optional opening dropped by configured policy;
- builder did not include an eligible encrypted candidate due to capacity;
- replacement rejected by mempool policy, if replacement workload is enabled.

Invariant failures abort the run:

- generated tx nonce differs from anchor account nonce;
- local chain projection nonce check fails;
- account proof does not match anchor state root;
- a future nonce transaction reaches the encrypted inclusion-candidate set;
- included candidate was not inclusion-eligible;
- included candidate has no matching private projection record;
- builder selection consumed plaintext, sender, nonce, value, or private
  projection data;
- confirmed artifact does not match included candidate;
- post-event pool state still exposes a confirmed nullifier as inclusion-eligible;
- synthetic block parent/state-root consistency fails.

## Extensibility

### Reorg Experiments

Reorg support should build on the same canonical state model. A reorg event
must rollback both:

- confirmed nullifier history;
- synthetic account snapshots and nonce projections.

Reorg experiments are separate scenarios or workload modes. They must not be
implicitly enabled in ordinary stream runs.

The current default `local-stream` delivery records reorg handling as
`out-of-scope` in `claims.json`. Mempool and validator reorg behavior remains
covered by their focused tests, but the local synthetic stream does not inject
reorg events as part of its default scenario.

### Replay

Replay should consume the artifact contract, not internal Rust objects. A replay
backend should reconstruct:

- chain events;
- user decisions;
- submitted transaction records;
- inclusion-candidate records;
- opening records, when configured;
- inclusion records;
- account projection records.

Replay must be able to detect divergence from the recorded run.

### JSON-RPC and Reth

Live backends should share the scenario/runtime shape but replace local
synthetic components:

- chain events come from polling or node integration;
- account witnesses come from exact-block provider backends;
- confirmed nullifiers come from backend-specific extractors.

Live backends do not use local account-state projection. A live builder or
txpool integration must define its own encrypted candidate transport and
confirmation extraction boundary; it must not inherit local private projection
semantics.

### SP1

SP1 compressed proving can be used in local stream mode when configured. The
stream architecture must not assume insecure-native proofs. Artifact claims must
continue to distinguish insecure-native, SP1 compressed, and any future
admission-grade proof modes.

## Terminology

- **Anchor:** exact block hash/number/state-root/base-fee tuple used by a
  prepared transaction.
- **Head:** latest canonical block known to the harness `ChainView`.
- **Selected anchor:** block chosen from the observed chain view using
  `AnchorPolicy`.
- **Inclusion candidate:** encrypted envelope reference plus public metadata,
  commitments, anchor fields, and lifecycle stamps exposed to builder policy.
- **Inclusion:** local builder decision to place an encrypted candidate into a
  synthetic block.
- **Projection:** minimal local account-state update caused by inclusion,
  normally nonce advance.
- **Private projection record:** harness-owned local record connecting a
  submitted encrypted envelope to the sender and anchor nonce needed for
  synthetic state projection. It is not builder-visible.
- **Confirmed artifact:** block-scoped `ConfirmedNullifierArtifact` emitted by
  the chain event after inclusion.
- **Pending reservation:** user-local record that a nonce has been submitted but
  not yet confirmed by the selected anchor.
