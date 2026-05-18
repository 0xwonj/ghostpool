# GhostPool Harness Architecture

This document is the canonical design for `ghostpool-harness`. Its purpose is
to make the harness implementable without rediscovering the system boundaries.

The harness is not a production daemon and not a detached benchmark crate. It
is a reusable execution environment that drives real GhostPool components under
swappable chain, transaction, proving, opening, and replay sources. A local CI
run, a JSON-RPC live run, a Reth-backed run, and a recorded paper replay should
all use the same scenario state machines.

## Goals

- Exercise the real GhostPool client and validator-side path end to end.
- Make local synthetic tests, live runs, and recorded replay runs differ
  only by injected sources and backends.
- Preserve exact-block witness semantics: account witnesses must come from the
  same block hash selected as the anchor.
- Treat canonical block data and confirmed-nullifier artifacts as one ordered
  event stream.
- Produce paper-grade artifact bundles with enough metadata to audit what was
  actually measured and what cannot be claimed.
- Keep proof-mode limitations explicit. Insecure-native, SP1 compressed, and
  future admission-grade ZK modes must not be conflated.

## Non-Goals

- The harness is not the long-running production sidecar or validator process.
- The harness must not hand-build `TxEnvelope` values for scenarios that claim
  client-path coverage.
- The harness must not use `latest` state for private witnesses.
- The harness must not treat synthetic local chain data as real-chain
  performance evidence.
- The harness must not treat insecure native proofs or SP1 compressed proofs as
  admission-grade ZK proof evidence.

## Concept Model

The top-level concepts are intentionally separate:

| Concept | Role | Examples |
| --- | --- | --- |
| Scenario | Protocol situation or path being exercised. | `local-stream`, `plaintext-tx`, `reorg` |
| Workload | Input scale, distribution, and repetition for a scenario. | `stream-duration`, `replay-range`, `invalid-opening-mix`, `replacement-mix` |
| User | One user-side GhostPool client boundary. | generated user, static-key user, recorded user |
| Event source | Ordered canonical chain events. | `local-synthetic`, `json-rpc-live`, `reth-live`, `replay-jsonl` |
| Chain backend | Public anchor provider plus private witness provider. | local synthetic, JSON-RPC exact-block, Reth-backed |
| Transaction source | User-scoped signed EIP-1559 transaction input. | generated, static, JSONL corpus, external feed |
| Prover | Leaf proof generation mode. | insecure-native, SP1 compressed, future admission ZK |
| Opening source | Decryption/opening transcript source. | echo, local decryptor, recorded openings |
| Artifact sink | Reproducible evidence output. | JSONL bundle, SQLite/event store |

`scenario` is not a workload. A scenario defines what protocol flow is being
exercised and what invariants must hold. A workload defines how much input, what
mix, and what timing to use while running that scenario.

## Crate Ownership

`ghostpool-harness` is an assembler and runtime only. It owns scenario/workload
selection, backend selection, user assembly, artifact writing, and run metadata.

Functional ownership lives in the domain crates:

- `ghostpool-chain` owns chain anchors, event providers, exact-block account
  proof providers, JSON-RPC block/proof calls, Reth-backed chain access, and
  local-synthetic Ethereum account trie construction.
- `ghostpool-client` owns user-side preparation, transaction signing helpers,
  signer witness providers, and adapters from chain-owned account proof
  providers into `PrivateWitnessProvider`.
- `ghostpool-statement` owns witness types and statement verification. It does
  not own production account proof fetching or chain state construction.
- `ghostpool-prover-backends` owns concrete prover implementations, including
  `InsecureNativeProver` and SP1 modes.
- `ghostpool-verifier-backends` owns matching verifier implementations and
  manifest-aware insecure proof helpers.

## Mental Model

The harness should model the target deployment as one shared chain and validator
environment with many independent user clients:

```text
single chain / validator side
  - ChainBackend
  - ChainEventSource
  - ChainAnchorProvider
  - PrivateWitnessProvider
  - GhostPool validator/mempool

multiple user/client side
  - User A: GhostPoolClient + user tx source + signer provider A
  - User B: GhostPoolClient + user tx source + signer provider B
  - User C: GhostPoolClient + user tx source + signer provider C
```

The shared `PrivateWitnessProvider` reads chain state and returns exact-block
account witnesses for whichever user address is being prepared. A user signing
secret is not shared through that provider. Each user has its own
`LocalSignerWitnessProvider`, and that provider is the only component that can
produce the signing scalar for that user.

This gives the harness the same boundary shape as the intended system:

```text
User client
  -> shared PrivateWitnessProvider.account_proof(user address, exact anchor)
  -> user-local LocalSignerWitnessProvider.signing_witness(...)
  -> GhostPoolClient::prepare_encrypted_transaction
  -> shared GhostPool::submit
```

The local, JSON-RPC, replay, and Reth backends should change only the shared
chain/witness/event implementations. They should not change the user-client
model.

## Required Main Path

The implemented default scenario is `local-stream`. It covers the encrypted
transaction stream path:

```text
ChainEventSource
  -> ChainView update
  -> exact ChainAnchor selection
  -> stream scheduler selects one or more users
  -> each selected user's SignedTxSource
  -> selected user's GhostPoolClient::prepare_encrypted_transaction
       -> shared PrivateWitnessProvider
       -> user-local LocalSignerWitnessProvider
       -> LeafProver
  -> GhostPool::submit
  -> GhostPool::encrypted_inclusion_candidates
  -> local builder policy selects encrypted candidates only
  -> restricted projection materializer
  -> local synthetic nonce-only block projection
  -> confirmed-nullifier application
  -> artifact bundle
```

The invariant is strict: the submitted `TxEnvelope` must come from
`GhostPoolClient::prepare_encrypted_transaction`. The harness may build test
accounts, signed transactions, witnesses, or events, but it must not bypass the
client preparation path by constructing envelopes directly.

## Event-Driven Runtime

Execution should be event-driven. Blocks and confirmed nullifiers must arrive
as one canonical event, not as unrelated streams.

`ghostpool-chain` owns the canonical event model:

```rust
enum ChainEvent {
    NewBlock(NewBlockEvent),
    Reorg(ReorgEvent),
}

struct NewBlockEvent {
    block: BlockInfo,
    confirmed_nullifier_artifacts: Vec<ConfirmedNullifierArtifact>,
}

struct ReorgEvent {
    split_block: u64,
    removed: Vec<NewBlockEvent>,
    added: Vec<NewBlockEvent>,
}
```

Harness-only observation data such as timestamps, cursors, and source labels
belongs in artifact records, not in the canonical chain event type.

The runtime applies an event atomically:

```text
NewBlock:
  1. validate parent/canonical ordering where possible
  2. update ChainView
  3. pool.apply_chain_event(chain_event)
  4. append event artifact

Reorg:
  1. update ChainView rollback/addition state
  2. pool.apply_chain_event(chain_event)
  3. append event artifact
```

This is important because confirmed-nullifier artifacts are block-scoped. If
block updates and nullifier artifacts arrive separately, replay, ordering, and
reorg semantics become ambiguous.

## Runtime Interfaces

The runtime owns sources and shared state:

```rust
struct HarnessRuntime {
    domain: DomainBinding,
    chain_view: ChainView,
    backend: Arc<dyn HarnessBackend>,
    event_source: Box<dyn ChainEventSource>,
    users: Vec<HarnessUser>,
    pool: GhostPool,
    verifier: Arc<dyn LeafVerifier>,
    opening_source: Box<dyn OpeningSource>,
    artifact_sink: Box<dyn ArtifactSink>,
}

struct HarnessUser {
    label: String,
    address: Address,
    tx_source: Box<dyn SignedTxSource>,
    signer_provider: Arc<dyn LocalSignerWitnessProvider>,
    client: GhostPoolUserClient,
}
```

The precise Rust shape can differ, but these responsibilities must remain
separate.

### `HarnessUser`

A user is one client boundary, not just an address. The harness should be able
to run many users against one shared chain and one shared validator pool.

Each user owns:

- a stable label for artifact grouping;
- an address;
- a transaction source and nonce plan;
- a user-local signing witness provider;
- a `GhostPoolClient` configured with the shared witness backend and the
  user-local signer provider.

Heavy resources should be shared where the implementation allows it. Multiple
user clients should not imply one SP1 prover process per user unless the chosen
prover backend requires that. Use shared handles or a prover pool for expensive
provers.

### `GhostPoolClient`

The harness must use the real user client preparation path:

```text
GhostPoolClient::prepare_encrypted_transaction(
  signed EIP-1559 tx,
  exact ChainAnchor,
  encryption context
)
```

The client is responsible for:

- recovering the sender from the signed transaction;
- asking the shared `PrivateWitnessProvider` for the sender's exact-block
  account witness;
- asking the user's `LocalSignerWitnessProvider` for the signing witness;
- building public inputs;
- invoking the selected prover;
- returning the prepared `TxEnvelope`.

Scenarios must not construct `TxEnvelope` values directly when they claim
client-path coverage.

### `ChainEventSource`

```rust
#[async_trait]
trait ChainEventSource {
    async fn next_event(&mut self) -> Result<Option<ChainEvent>>;
}
```

Implementations:

- `LocalSyntheticEventSource`: emits deterministic local block events and
  optional synthetic confirmed-nullifier artifacts.
- `JsonRpcLiveEventSource`: polls or subscribes to a JSON-RPC endpoint,
  completes nullifier extraction for the same block, then emits one event.
- `RethLiveEventSource`: follows Reth canonical updates and extracts
  block-scoped artifacts.
- `ReplayJsonlEventSource`: reads recorded events and replays them.

### `ChainView`

`ChainView` is the runtime's coherent canonical view. It should implement or
feed `ChainAnchorProvider` so the mempool sees the same block data the runtime
received from events.

Responsibilities:

- current head height;
- recent canonical blocks by number and hash;
- finalized height when available;
- anchor selection by policy;
- reorg rollback and addition;
- canonical hash-number cross-checks.

### `HarnessBackend`

The backend should bundle public chain access and private witness access:

```rust
#[async_trait]
trait HarnessBackend {
    fn kind(&self) -> BackendKind;
    fn label(&self) -> &str;
    fn domain(&self) -> DomainBinding;

    fn capabilities(&self) -> BackendCapabilities;
    fn chain_event_source(&self) -> Result<Box<dyn ChainEventSource>>;
    fn witness_provider(&self) -> SharedWitnessProvider;
}
```

`ChainAnchorProvider` is validator-facing public data. `PrivateWitnessProvider`
is client/prover-facing address-dependent witness data. A harness backend must
make sure those two views are pinned to the same block identity.

The `PrivateWitnessProvider` must be multi-account:

```text
(chain_id, address, exact anchor) -> AccountProofWitness
```

It is shared by all users. It must not contain or expose user signing secrets.

### `SignedTxSource`

```rust
#[async_trait]
trait SignedTxSource {
    async fn next_tx(&mut self, ctx: TxSourceContext) -> Result<Option<SignedTx>>;
}

struct TxSourceContext {
    domain: DomainBinding,
    anchor: ChainAnchor,
    user_label: String,
    user_address: Address,
    workload_id: String,
}

struct SignedTx {
    bytes: Bytes,
    sender: Address,
    nonce: u64,
    label: String,
}
```

Sources:

- generated deterministic transactions;
- generated per-user nonce plans;
- a static single transaction;
- JSONL corpus replay;
- external feed;
- future RPC/mempool capture.

A user-scoped transaction source must only emit transactions whose recovered
sender matches that user.

### `OpeningSource`

```rust
#[async_trait]
trait OpeningSource {
    async fn opening_for(&mut self, envelope: &TxEnvelope, payload: &[u8])
        -> Result<Option<DecryptionTranscript>>;
}
```

The local implementation may echo the signed transaction bytes. Real encrypted
mempool experiments should inject an opening source that reflects the concrete
encryption/decryption scheme.

### `Scenario`

```rust
#[async_trait]
trait Scenario {
    async fn run(
        &mut self,
        runtime: &mut HarnessRuntime,
        workload: Workload,
    ) -> Result<ScenarioReport>;
}
```

The scenario owns protocol-flow invariants. It should not know whether the
event source is live, replayed, or local.

## Implemented Scenario: `local-stream`

`local-stream` is the default local synthetic scenario. It checks encrypted
candidate admission, builder-visible encrypted candidate selection, synthetic
nonce projection, and confirmed-nullifier filtering across multiple local
blocks:

```text
1. Observe local synthetic ChainEvent blocks into ChainView and GhostPool.
2. Select exact ChainAnchor from ChainView using AnchorPolicy.
3. Read account state/proof for the selected anchor from the chain backend.
4. Select users according to blocks, txs_per_block, and pending limits.
5. Ask each selected user's SignedTxSource for a signed EIP-1559 transaction
   using the exact anchor account nonce.
6. Run that user's GhostPoolClient::prepare_encrypted_transaction.
7. Inside client preparation, request exact-block account witness from the
   shared PrivateWitnessProvider.
8. Inside client preparation, request signing witness from the user-local
   LocalSignerWitnessProvider.
9. Submit each prepared envelope to GhostPool.
10. Ask GhostPool for encrypted inclusion candidates. This surface contains
    commitments, public metadata, anchor fields, and candidate sequence only.
11. Select candidates with the local builder policy without opening or
    decryption.
12. Materialize selected candidates into restricted private projection records.
13. Append a local synthetic nonce-only projected block with confirmed
    nullifier artifacts.
14. Observe the emitted ChainEvent through ChainView and GhostPool.
15. Write privacy-classed stream artifacts and claim boundaries.
```

The local-stream command surface sizes the stream directly:

```text
scenario = local-stream
backend = local-synthetic
blocks = u64
users = generated:N
txs_per_block = usize
builder_capacity = usize
max_in_flight_per_user = usize
inclusion_policy = fifo | fee-desc | none
clock = virtual | realtime
block_time_ms = u64
opening_policy = none
state_projection = nonce-only
anchor_confirmations = u64
base_fee_policy = constant | schedule
seed = u64
```

The current native statement requires the proved account nonce to match the
signed transaction nonce. Therefore, same-user sequences advance only through
canonical projected blocks whose exact account snapshots are then used as later
anchors. The harness does not maintain a user-local nonce counter.

## Future Scenarios

These are separate scenarios because they change the protocol-flow state
machine, not just the workload size:

- `plaintext-tx`: visible EIP-1559 transaction plus DLEQ certificate
  enters the shared confirmed-nullifier namespace.
- `reorg`: confirmed nullifier rollback/re-application across chain
  reorganizations.
- `builder-handoff`: focused opening and builder-safe handoff behavior,
  including current-base-fee rechecks.
- `proof-backend`: compare prover/verifier modes over a fixed witness/input
  corpus.
- `compatibility-tax`: isolate Ethereum-forced costs from GhostPool-owned
  design costs. This is analysis evidence, not production-line evidence.

## Backend Design

### Local Synthetic Backend

Purpose: CI, regression tests, and fast local artifacts.

Components:

```text
LocalBackend
  - ghostpool-chain::ethereum::LocalSyntheticChainProvider
  - ghostpool-chain::ethereum::LocalSyntheticSnapshotBuilder
  - ghostpool-client::ChainAccountWitnessProvider adapter
  - generated per-user tx sources
  - synthetic block-scoped confirmed-nullifier source
```

Behavior:

1. Choose a deterministic chain ID, block number, timestamp, base fee, and a
   deterministic set of user accounts.
2. For each user account, choose signing secret, address, starting nonce, and
   balance.
3. Build one Ethereum account trie containing all selected accounts.
4. Retain a proof for every account key in that trie.
5. Set `ChainAnchor.state_root` to the generated multi-account trie root.
6. Emit a canonical block event containing that anchor block.
7. Return account proof only if `chain_id`, `address`, and exact `anchor`
   match a stored block snapshot.
8. Generate synthetic confirmed-nullifier artifacts from actual prepared
   envelopes, never from arbitrary random nullifiers.
9. Put those artifacts in a later canonical block event.

This backend is deterministic and Ethereum-rule-valid, but not real-chain evidence.

Local snapshots should be shaped like this:

```text
ghostpool-chain::ethereum::LocalSyntheticChainState
  block_hash -> LocalSyntheticBlockSnapshot

LocalSyntheticBlockSnapshot
  block: BlockInfo
  state_root: B256
  accounts: address -> LocalSyntheticAccountSnapshot

LocalSyntheticAccountSnapshot
  state: AccountState
  witness: AccountProofWitness
```

The local witness provider lookup is:

```text
account_proof(chain_id, address, anchor):
  require chain_id == domain.chain_id
  snapshot = snapshots[anchor.block_hash]
  require snapshot.block.number == anchor.block_number
  require snapshot.state_root == anchor.state_root
  require snapshot.accounts contains address
  return snapshot.accounts[address].witness
```

The local trie generation should use the same basic representation as Ethereum
account proofs:

```text
HashBuilder.with_proof_retainer(all account keys)

for each account:
  key = keccak256(address)
  account = TrieAccount {
    nonce,
    balance,
    storage_root: EMPTY_ROOT_HASH,
    code_hash: KECCAK_EMPTY,
  }
  account_rlp = rlp(account)
  HashBuilder.add_leaf(key, account_rlp)

HashBuilder.root() -> state_root
HashBuilder.take_proof_nodes() -> per-account proof_nodes
```

For one confirmation block:

```text
prepared envelopes:
  tx A -> nullifier A, tx_commit A
  tx B -> nullifier B, tx_commit B

block #N+1:
  parent_hash = block #N hash
  state_root = block #N state_root, unless the scenario advances account state
  confirmed_nullifiers = [
    encrypted_envelope_artifact(nullifier A, tx_commit A),
    encrypted_envelope_artifact(nullifier B, tx_commit B),
  ]
```

If the workload advances the same user across multiple transactions, the local
backend must create rolling snapshots where that account nonce advances and the
next transaction uses the corresponding later anchor.

### Recorded Backend

Purpose: deterministic replay from previously captured artifacts.

The recorded backend should provide the same shared chain/witness shape as live
backends, but from files or a database:

```text
RecordedBackend
  - ReplayJsonlEventSource
  - recorded ChainView / ChainAnchorProvider
  - recorded exact-block PrivateWitnessProvider
  - recorded tx/opening sources
```

Client-path replay requires enough material to run the user clients again:

- user metadata and addresses;
- signed transactions;
- exact-block account witnesses keyed by `(block_hash, address)`;
- user-local signer providers supplied by the replay config.

If the replay artifact does not include or re-provide signer access, the
harness may replay prepared envelopes, but that must be a different scenario
mode or claim label because it no longer exercises
`GhostPoolClient::prepare_encrypted_transaction`.

### JSON-RPC Backend

Purpose: live devnet or Ethereum-compatible node experiments.

Components:

```text
JsonRpcBackend
  - JsonRpcLiveEventSource or polling ChainEventSource
  - RpcChainAnchorProvider / ChainView cache
  - JsonRpcWitnessProvider
```

Required RPC:

```text
eth_chainId
eth_blockNumber
eth_getBlockByNumber
eth_getBlockByHash
eth_getProof
eth_getLogs or external confirmed-nullifier extractor
```

Anchor selection:

```text
latest = eth_blockNumber
anchor_number = latest - confirmations
block = eth_getBlockByNumber(anchor_number, false)
anchor = ChainAnchor {
  block_hash: block.hash,
  block_number: block.number,
  state_root: block.stateRoot,
  base_fee_per_gas: block.baseFeePerGas
}
```

Canonical check for hash lookups:

```text
block_by_hash = eth_getBlockByHash(hash, false)
block_by_number = eth_getBlockByNumber(block_by_hash.number, false)
require block_by_number.hash == hash
```

Private witness invariant:

```text
eth_getProof(
  sender,
  [],
  { blockHash: anchor.block_hash, requireCanonical: true }
)
```

The witness provider must reject chain-ID mismatch, missing exact block hash,
or non-canonical witness responses.

Confirmed-nullifier extraction can initially be `none` or an externally supplied
artifact file, but it must be labeled as such. Do not claim live extraction
until block-scoped extraction exists.

### Reth Backend

Purpose: closest path to the target sidecar environment.

Possible stages:

1. Reth public anchor provider plus JSON-RPC `eth_getProof` witness provider.
2. Reth canonical update/event source.
3. Reth receipt/log/artifact extractor for confirmed nullifiers.
4. Optional direct txpool/payload-builder integration.

The scenario runner should not change across these stages. Only backend and
source implementations should change.

## Exact-Block Invariants

Every implementation must preserve these invariants:

1. `ChainAnchor.block_hash`, `block_number`, `state_root`, and
   `base_fee_per_gas` come from the same canonical block.
2. `PrivateWitnessProvider` queries by exact `block_hash`, not `latest`.
3. The signed transaction's `chain_id` matches `DomainBinding.chain_id`.
4. The signed transaction's recovered sender matches the selected harness user.
5. The selected user's signer provider returns a signing scalar for that same
   recovered sender.
6. The private witness provider returns the account proof for the recovered
   sender at the exact selected anchor.
7. The proof manifest's domain, suite IDs, and encryption binding match the
   client config.
8. The mempool's `ChainAnchorProvider` sees the same block data used by the
   client witness path.
9. Confirmed-nullifier artifacts are applied with the block that produced them.
10. Reorgs roll back block-scoped confirmed artifacts and chain view state
   together.

Violating these invariants should be a hard scenario failure, not a warning.

## Live, Record, And Replay

The harness should support the same runtime through three modes:

### Live

```text
ChainEventSource polls/subscribes
  -> fetch complete block data
  -> extract confirmed nullifiers for that block
  -> emit ChainEvent::NewBlock
```

The event must be complete before the runtime sees it.

### Record

Live runs may append all observed inputs and events:

```text
traces/<run-id>/
  events.jsonl
  users.jsonl
  txs.jsonl
  witnesses.jsonl
  openings.jsonl
  config.json
  manifest.json
```

This creates a replayable paper artifact input, not just an output summary.
`users.jsonl` must not contain live private keys. If replay needs to exercise
the full `GhostPoolClient` path, the replay configuration must provide
user-local signer providers separately. If no signer providers are available,
the replay must be labeled as prepared-envelope or post-client replay instead
of client-path replay.

### Replay

Replay sources read the same JSONL or DB event stream:

```rust
enum ReplayTiming {
    AsFastAsPossible,
    RecordedWallClock,
    Scaled { factor: f64 },
}
```

Replay must use the same `Scenario` and `HarnessRuntime` as live mode.
Client-path replay must still use user clients, signer providers, and a
recorded or live exact-block witness provider. Replaying prepared envelopes
directly is allowed only under a separate claim label because it bypasses user
client preparation.

## Artifact Contract

Each harness run should write:

```text
target/harness/<run-id>/
  manifest.json
  summary.json
  claims.json
  events.jsonl
  blocks.jsonl
  scheduler.jsonl
  users.jsonl
  steps.jsonl
  txs.jsonl
  witnesses.jsonl
  openings.jsonl
  errors.jsonl
  inclusions.jsonl
  projection_links.jsonl
  account_state.jsonl
  pool_metrics.jsonl
  filtering.jsonl
  outputs/
    inclusion_candidates.jsonl
    opened_payload_diagnostics.jsonl
```

`manifest.json` must include:

- git revision;
- dirty worktree flag;
- command line;
- feature flags;
- host CPU/OS/Rust metadata;
- scenario name;
- workload config;
- user set, including user label, address, transaction source label, and nonce
  plan label;
- event source label;
- chain backend label;
- transaction source label;
- prover label;
- opening source label;
- confirmation source label;
- proof backend manifest hash;
- proof mode;
- commitment suite ID;
- nullifier H2C suite ID;
- encryption binding suite ID;
- admission domain ID;
- fork ruleset ID.

`claims.json` must explicitly state limitations. Required limitation labels:

- local synthetic chain data is not real-chain performance evidence;
- synthetic confirmation is not live confirmed-nullifier extraction;
- insecure-native proof is not ZK proof evidence;
- SP1 compressed proof is not admission-grade ZK proof evidence;
- replay evidence is not live liveness evidence;
- direct Reth txpool/payload-builder claims require a Reth integration artifact.

## CLI Shape

The local synthetic stream CLI exposes stream sizing directly rather than the
old one-shot workload aliases:

```bash
cargo run -p ghostpool-harness -- \
  --backend local-synthetic \
  --scenario local-stream \
  --blocks 5 \
  --users generated:3 \
  --txs-per-block 2 \
  --builder-capacity 1 \
  --prover insecure-native \
  --out target/harness/local-stream
```

Recorded, JSON-RPC, and Reth modes are intentionally fail-fast until they can
execute the full event/witness/transaction/opening lifecycle. Current smoke
commands for those gates are:

```bash
cargo run -p ghostpool-harness -- \
  --scenario local-stream \
  --backend recorded \
  --prover insecure-native \
  --out target/harness/recorded-fail-fast

cargo run -p ghostpool-harness --features json-rpc -- \
  --scenario local-stream \
  --backend json-rpc \
  --prover insecure-native \
  --out target/harness/json-rpc-fail-fast
```

SP1 compressed:

```bash
cargo run -p ghostpool-harness --features sp1 -- \
  --scenario local-stream \
  --backend local-synthetic \
  --users generated:1 \
  --prover sp1-compressed \
  --sp1-elf target/sp1/ghostpool-sp1-leaf \
  --out target/harness/local-stream-sp1-compressed
```

## Implementation Phases

### Phase 1: Local synthetic stream

- Implement `ChainEventSource` for local synthetic events.
- Implement multi-account synthetic block snapshots in `ghostpool-chain`.
- Implement chain-owned exact account proof provider keyed by `(block_hash, address)`.
- Implement generated user set and per-user signed transaction sources.
- Run multi-block `local-stream` with encrypted inclusion candidates.
- Verify builder policy consumes only encrypted candidate commitments and public
  metadata.
- Verify projected synthetic blocks regenerate state roots and exact account
  proofs.
- Write full artifact bundle.
- Verify that no scenario hand-builds envelopes.

### Phase 2: JSONL record/replay

- Define stable JSONL schemas for users, chain events, txs, witnesses,
  openings, and outputs.
- Implement replay source with deterministic and wall-clock timing modes.
- Implement recorded exact-block witness lookup.
- Add replay tests with fixed trace files.

### Phase 3: JSON-RPC live backend

- Implement live block polling/subscription.
- Implement canonical hash-number cross-checks.
- Wire exact-block `eth_getProof`.
- Support externally supplied confirmed-nullifier artifacts until live
  extraction exists.

### Phase 4: Prover modes

- Keep `insecure-native` for fast local control-flow checks.
- Add SP1 compressed as real zkVM integration evidence with explicit
  non-admission labeling.
- Leave admission-grade ZK as a future custom-circuit/prover mode.

### Phase 5: Reth backend and artifact extraction

- Add Reth canonical event source.
- Add block-scoped confirmed-nullifier extraction.
- Add direct txpool/payload-builder integration only after the sidecar boundary
  is explicit.

### Phase 6: Experiment workloads

- Add `invalid-opening-mix`, `replacement-mix`, and `replay-range`.
- Add throughput and latency summaries derived from step/event data.
- Keep claim labels tied to source/prover/backend labels.

## Review Checklist

Before considering the harness complete for a milestone:

- Does the scenario use `GhostPoolClient::prepare_encrypted_transaction`?
- Does each selected user run through its own user-client boundary?
- Are user signing secrets isolated to user-local signer providers?
- Are block data and confirmed nullifiers emitted as one event?
- Does the witness provider use exact block hash and address, not latest?
- Can the same scenario run under local and replay sources?
- Does the artifact include enough metadata to reproduce and audit the run?
- Are insecure-native/SP1/replay/local limitations explicit in `claims.json`?
- Are direct Reth or production-admission ZK claims avoided unless the artifact
  actually proves them?
