# GhostPool Architecture

Privacy-preserving DoS-resistant encrypted mempool using recursive STARKs and reference-set membership proofs.

## 1. Design Philosophy

### 1.1 Role-Aligned Crate Boundaries

Crate boundaries follow the protocol roles defined in `protocol.md` Section 2.1:

| Protocol Role | Crate | Responsibility |
|---------------|-------|----------------|
| — (shared) | `primitives` | Protocol types, crypto, domain binding |
| — (shared) | `proof` | Prover + Verifier traits, backends |
| Chain/State Provider | `chain` | Blockchain data access traits + implementations |
| Mempool Node | `mempool` | Pool engine: admission, storage, eviction |
| User/Wallet | `client` | Transaction creation SDK, key management |
| Mempool Node + Aggregator | `validator` | Node assembly: mempool + chain + [aggregator] + [network] |
| Builder/Proposer | `builder` | Block building: selection, inclusion processing |

Each binary maps to one entity crate. A developer working on "how does the builder select transactions?" opens `crates/builder/`. A developer debugging "why was my tx rejected?" follows `crates/mempool/src/admission.rs`.

### 1.2 Dependency Inversion

Heavy crates (chain, proof) are injected via traits. `mempool` never imports `chain` — the caller (validator) feeds chain data into the pool. This keeps the pool engine pure and testable without any blockchain dependency.

### 1.3 Validation Inside the Pool (differs from reth)

In reth, `TransactionValidator` is a separate trait from the pool — stateful validation (nonce, balance, sender recovery) happens before pool insertion. GhostPool intentionally merges validation into the admission pipeline because:

- **Sender/nonce/balance checks happen inside ZK proofs**, not as explicit stateful queries.
- The admission pipeline's "validation" is proof verification + freshness + domain binding.
- There is no separate "state-dependent revalidation" like reth's nonce-gap detection.

The `AdmissionPipeline` IS the validator. A separate `TransactionValidator` trait is unnecessary.

### 1.5 Feature Gates Over Conditional Compilation

Optional capabilities (aggregator, network, reth integration, proof backends) are controlled via Cargo feature gates, not `#[cfg]` scattered through code. Each feature gate corresponds to a well-defined protocol capability.

### 1.6 Phased Implementation

The architecture supports incremental delivery:

| Phase | Capability | Crates Affected |
|-------|-----------|----------------|
| 1 | Basic admission (leaf proof only) | All except builder |
| 2 | Future transactions (dep proof, orphan pool) | proof, mempool, client |
| 3 | Tick aggregation (recursive STARK) | proof, mempool, validator |
| 4 | Block builder | builder |
| 5 | Production (Plonky3, reth-db, P2P) | proof, chain, validator |

Each phase is additive. Phase 1 produces a working, testable system.

---

## 2. Crate Structure

```
crates/
├── primitives/    ghostpool-primitives    Protocol types + crypto
├── proof/         ghostpool-proof         Prover/Verifier traits + backends
├── chain/         ghostpool-chain         Chain data access
├── mempool/       ghostpool-mempool       Pool engine
├── client/        ghostpool-client        User SDK
├── validator/     ghostpool-validator     Node assembly
└── builder/       ghostpool-builder       Block building
```

### 2.1 Dependency Graph

```
                    primitives
                   /    |     \
                proof  chain   (independent of each other)
               /    \
          mempool   client
          /     \
    validator   builder
    (+ chain)
```

Key constraint: **no cycles.** `mempool` depends on `proof` (verifier traits) but not on `chain`. `validator` is the only crate that combines `mempool` + `chain`.

### 2.2 Dependency Matrix

| Crate | primitives | proof | chain | mempool |
|-------|-----------|-------|-------|---------|
| primitives | — | | | |
| proof | ✓ | — | | |
| chain | ✗ | ✗ | — | |
| mempool | ✓ | ✓ | ✗ | — |
| client | ✓ | ✓ | ✗ | ✗ |
| validator | ✓ | ✓ | ✓ | ✓ |
| builder | ✓ | ✓ | ✗ | ✓ |

Note: `chain` has zero internal dependencies. `mempool` does not depend on `chain`.

---

## 3. Crate Details

### 3.1 `primitives` — Protocol Types

All types that cross crate boundaries live here. This is the foundation every other crate imports.

```
primitives/src/
├── lib.rs           Module root + re-exports
├── nullifier.rs     Nullifier(B256) — privacy-preserving tx identifier
├── envelope.rs      TxEnvelope + TxEnvelopeBuilder
├── proof.rs         LeafProof, DepProof, TickProof, TxCommit
├── reference.rs     RefDigest, EpochId, ProducerId, RefSnapshot, RefDelta
├── tick.rs          TickId, TickArtifact, TickSummary
├── meta.rs          PublicMeta, GasBucket
├── binding.rs       DomainBinding, PurposeTag
├── commitment.rs    SetCommitment trait + MerkleSetCommitment
└── hash.rs          Domain-separated hashing functions
```

**Public API categories:**

| Category | Types |
|----------|-------|
| Identity | `Nullifier`, `TxKey` (= Nullifier) |
| Container | `TxEnvelope`, `TxEnvelopeBuilder` |
| Proofs | `LeafProof`, `DepProof`, `TickProof`, `TxCommit` |
| Reference | `RefDigest`, `EpochId`, `ProducerId`, `RefSnapshot`, `RefDelta` |
| Aggregation | `TickId`, `TickArtifact`, `TickSummary` |
| Metadata | `PublicMeta`, `GasBucket` |
| Crypto | `DomainBinding`, `PurposeTag`, `SetCommitment`, `MerkleSetCommitment` |
| Hashing | `hash_with_domain`, `derive_nullifier`, `compute_tx_commit`, `compute_batch_commit` |

**Design decisions:**

- All types implement `Serialize`/`Deserialize` for wire format flexibility.
- Newtype wrappers (`Nullifier(B256)`, `RefDigest(B256)`, `EpochId(u64)`) prevent type confusion.
- `TxEnvelopeBuilder` uses the builder pattern for ergonomic construction.
- `SetCommitment` is a trait, not a concrete type — backends can swap Merkle trees for vector commitments or accumulators.

---

### 3.2 `proof` — Prover + Verifier

Both proof generation and verification live here. This crate defines what must be proven/verified (traits) and how (backends).

```
proof/src/
├── lib.rs           Module root + re-exports
├── traits.rs        Verifier traits (LeafVerifier, DepVerifier, TickVerifier)
├── statement.rs     Public inputs (LeafPublicInputs, DepPublicInputs, TickPublicInputs)
├── prover.rs        Prover traits (LeafProver, DepProver, TickProver) [Phase 2+]
├── witness.rs       Witness types for provers [Phase 2+]
└── stub.rs          StubBackend — deterministic test implementation
```

**Verification traits** (existing):

```rust
#[async_trait]
pub trait LeafVerifier: Send + Sync {
    async fn verify(&self, proof: &LeafProof, inputs: &LeafPublicInputs) -> VerifyResult<bool>;
}

#[async_trait]
pub trait DepVerifier: Send + Sync {
    async fn verify(&self, proof: &DepProof, inputs: &DepPublicInputs) -> VerifyResult<bool>;
}

#[async_trait]
pub trait TickVerifier: Send + Sync {
    async fn verify(&self, proof: &TickProof, inputs: &TickPublicInputs) -> VerifyResult<bool>;
}

pub trait ProofBackend: LeafVerifier + DepVerifier + TickVerifier {
    fn backend_id(&self) -> &'static str;
    fn version(&self) -> u8;
    fn max_aggregation_size(&self) -> usize;
    fn supports_recursion(&self) -> bool;
}
```

**Proof generation trait** (Phase 1 — minimal interface for client crate):

```rust
/// Generates proofs for transaction submission.
/// StubBackend implements this for testing; Plonky3Backend for production.
#[async_trait]
pub trait ProofGenerator: Send + Sync {
    async fn generate_leaf_proof(&self, inputs: &LeafPublicInputs) -> ProveResult<LeafProof>;
    async fn generate_dep_proof(&self, inputs: &DepPublicInputs) -> ProveResult<DepProof>;
}
```

**Prover traits** (Phase 2+ — witness-based, for real ZK backends):

```rust
#[async_trait]
pub trait LeafProver: Send + Sync {
    async fn prove(&self, witness: &LeafWitness, inputs: &LeafPublicInputs) -> ProveResult<LeafProof>;
}

#[async_trait]
pub trait DepProver: Send + Sync {
    async fn prove(&self, witness: &DepWitness, inputs: &DepPublicInputs) -> ProveResult<DepProof>;
}
```

Phase 1 uses `ProofGenerator` (hash-based, no witness). Phase 2+ adds `LeafProver`/`DepProver` with witness types for real ZK circuits. `StubBackend` implements both.

**Feature gates:**

| Feature | Backend | Capability |
|---------|---------|-----------|
| `stub` (default) | `StubBackend` | Deterministic hash-based proofs for testing |
| `plonky3` | `Plonky3Backend` | Real STARK proofs (Phase 5) |

**StubBackend** implements both prover and verifier using `Keccak256("STUB_LEAF_PROOF" || inputs.hash())`. This is not cryptographically secure but enables full pipeline testing.

---

### 3.3 `chain` — Chain Data Access

Trait-based abstraction for blockchain data. The validator injects a concrete implementation.

```
chain/src/
├── lib.rs           Module root + re-exports
├── traits.rs        ChainProvider, StateProvider, ChainNotifier, ChainAccess
├── types.rs         BlockInfo, AccountState, BlockId, NewBlockEvent, ReorgEvent
├── error.rs         Chain-specific errors
└── mock.rs          MockChainProvider [test-utils feature]
```

**Core traits:**

```rust
pub trait ChainProvider: Send + Sync + 'static {
    fn current_height(&self) -> u64;
    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>>;
    fn is_canonical_within_window(&self, hash: B256, window: u64) -> Result<bool>;
    fn finalized_height(&self) -> Result<Option<u64>>;
}

pub trait StateProvider: Send + Sync + 'static {
    fn account_state(&self, address: Address, at_block: BlockId) -> Result<Option<AccountState>>;
}

pub trait ChainNotifier: Send + Sync + 'static {
    type BlockReceiver: BlockEventReceiver;
    type ReorgReceiver: ReorgEventReceiver;
    fn subscribe_new_blocks(&self) -> Self::BlockReceiver;
    fn subscribe_reorgs(&self) -> Self::ReorgReceiver;
}

pub trait ChainAccess: ChainProvider + StateProvider + ChainNotifier {}
```

**Implementation strategy (reth-db reader):**

GhostPool is a sidecar to Ethereum, not a replacement. The chain crate reads from an external reth node's MDBX database:

```
[reth node] --syncs--> [MDBX DB] <--reads-- [GhostPool validator]
```

Rationale:
- Separation of concerns: reth handles consensus/sync, GhostPool handles privacy mempool.
- Build size: embedding reth would add 100MB+ to the binary.
- Operational independence: upgrade/restart reth and GhostPool separately.
- reth-db gives direct, fast access without RPC overhead.

**Feature gates:**

| Feature | Implementation | Use |
|---------|---------------|-----|
| `test-utils` | `MockChainProvider` | Unit/integration tests |
| `reth` | `RethChainProvider` | Production (Phase 5) |

---

### 3.4 `mempool` — Pool Engine

Core pool logic extracted from the current `ghostpool` crate. Pure library — no I/O except injected proof verifiers.

```
mempool/src/
├── lib.rs            Module root + re-exports
├── pool.rs           GhostPool struct — main entry point
├── config.rs         PoolConfig
├── error.rs          Pool-specific errors
├── verified.rs       VerifiedPool — DashMap + priority heap
├── orphan.rs         OrphanPool — timeout + cascade eviction [Phase 2]
├── reference.rs      ReferenceManager — windowed snapshots [Phase 2]
├── admission.rs      AdmissionPipeline — Section 9.1 ordered checks
├── best.rs           BestTransactionsIter [Phase 4]
├── maintain.rs       PoolMaintainer — background eviction task
└── traits.rs         TransactionPool, BestTransactions traits
```

**Key design: mempool does NOT depend on chain.**

The pool receives chain data via method calls from the validator:

```rust
impl GhostPool {
    /// Validator calls this when a new block arrives.
    pub fn set_block_height(&self, height: u64) -> CascadeEvictionResult;

    /// Validator calls this when transactions are confirmed on-chain.
    pub fn mark_included(&self, nullifiers: &[Nullifier]);
}
```

This keeps the pool engine testable without any chain setup.

**Admission pipeline** (Section 9.1, ordered cheapest → most expensive):

| Step | Check | Cost | Phase |
|------|-------|------|-------|
| 1 | Envelope sanity + size caps | O(1) | 1 |
| 2 | Domain/version binding | O(1) | 1 |
| 3 | Nullifier conflict precheck | O(1) | 1 |
| 4 | Anchor/epoch freshness | O(1) | 1 |
| 5 | Verify leaf proof | Expensive | 1 |
| 6 | Verify dep proof | Expensive | 2 |

**Concurrency model:**

| Component | Data Structure | Rationale |
|-----------|---------------|-----------|
| VerifiedPool | `DashMap<Nullifier, Arc<TxEnvelope>>` | Sharded concurrent reads/writes |
| OrphanPool | `parking_lot::RwLock<HashMap>` | Lower contention, simpler eviction |
| ReferenceManager | `parking_lot::RwLock<HashMap>` | Infrequent writes, frequent reads |
| Confirmed Set | `parking_lot::RwLock<HashSet>` | Append-mostly |

**DashMap safety rules** (critical — DashMap is sharded-lock, not lock-free):

1. **Never hold `Ref`/`RefMut` guards across `.await`.** The admission pipeline is async — extract values and drop guards before any `.await` point.
2. **Never call other DashMap methods while holding a guard** (deadlock risk with same-shard access).
3. **Keep guard lifetimes minimal** — clone/Arc the value out immediately.

**Atomic ordering conventions:**

| Field | Ordering | Rationale |
|-------|----------|-----------|
| `size_bytes: AtomicUsize` | `Relaxed` | Stats counter, no ordering dependency |
| `current_height: AtomicU64` | `Release` (store) / `Acquire` (load) | Height publishes freshness for admission checks |
| `pool_count: AtomicUsize` | `Relaxed` | Stats counter |

**Error handling:**

```rust
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]                     // required for library crate evolution
pub enum Error {
    // Pool errors
    #[error("pool full: {current}/{max}")]
    PoolFull { current: usize, max: usize },
    #[error("duplicate transaction: {0}")]
    DuplicateTransaction(Nullifier),

    // Proof errors — preserve source chain
    #[error("invalid leaf proof for {0}")]
    InvalidLeafProof(Nullifier),
    #[error("proof verification failed")]
    ProofVerification(#[source] ghostpool_proof::VerifyError),

    // Freshness errors
    #[error("stale leaf anchor")]
    StaleLeafAnchor { anchor: B256, current_height: u64, window: u64 },

    // Validation errors
    #[error("envelope too large: {size} > {max}")]
    EnvelopeTooLarge { size: usize, max: usize },
    // ... remaining variants
}
```

Rules:
- All public error enums use `#[non_exhaustive]` for forward compatibility.
- Wrap lower-level errors with `#[source]` (not `String`) to preserve error chains.
- No `anyhow`/`eyre` in library crates — only in binary entry points.
- Each error implements `is_retriable()` and `should_drop()` for caller decision-making.

---

### 3.5 `client` — User SDK

Transaction creation and key management for end users.

```
client/src/
├── lib.rs            Module root + re-exports
├── tx.rs             TxBuilder — fluent builder for TxEnvelope
├── wallet.rs         Wallet — secret key + nonce management
└── error.rs          Client-specific errors
```

**TxBuilder flow:**

```rust
let envelope = TxBuilder::new()
    .ciphertext(payload)
    .price(1_000_000_000u64)
    .gas_limit(21_000)
    .anchor(block_hash)
    .build(&wallet, &prover)      // generates proofs internally
    .await?;
```

**Wallet responsibilities:**
- Holds secret key material.
- Tracks current nonce.
- Derives nullifiers: `derive_nullifier(domain, sk, nonce)`.
- Provides parent nullifier for dependency proofs (Phase 2).

**Binary:** `ghost-cli` — CLI for wallet creation, tx submission, pool stats.

---

### 3.6 `validator` — Node Assembly

Thin assembly crate that wires mempool + chain + optional aggregator + optional networking.

```
validator/src/
├── lib.rs            Module root + re-exports
├── node.rs           Node struct — wires components together
├── config.rs         NodeConfig — assembles all sub-configs
├── error.rs          Node-level errors
└── main.rs           ghostpool binary entry point
```

**Node struct:**

```rust
pub struct Node<C: ChainProvider> {
    pool: Arc<GhostPool>,
    chain: Arc<C>,
    config: NodeConfig,
    // tick_aggregator: Option<TickAggregator>,  // Phase 3, feature: aggregator
}

impl<C: ChainProvider> Node<C> {
    pub async fn run(self, shutdown: CancellationToken) -> eyre::Result<()> {
        // Spawn maintenance task (retain JoinHandle for shutdown)
        let maintain_cancel = shutdown.child_token();
        let (maintain_handle, maintain_join) = spawn_maintainer(
            Arc::clone(&self.pool),
            maintain_cancel,
        );

        // Main loop: react to chain events
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                // Feed chain events into pool
            }
        }

        // Graceful shutdown: cancel children, join with timeout
        shutdown.cancel();
        tokio::time::timeout(
            Duration::from_secs(5),
            maintain_join,
        ).await??;

        Ok(())
    }
}
```

The validator is deliberately thin. The "fat" logic lives in `mempool`. The validator's job is:
1. Connect mempool to chain data (push model: validator → pool).
2. React to chain events (new blocks → `pool.set_block_height()`).
3. Own the lifecycle of spawned tasks (maintainer, aggregator, network).

**Feature gates:**

| Feature | Capability |
|---------|-----------|
| `aggregator` | Enable TickAggregator (Phase 3) |
| `network` | Enable P2P gossip (Phase 5) |

**Binary:** `ghostpool` — main node process.

---

### 3.7 `builder` — Block Building (Phase 4)

Block builder interface for constructing blocks from tick artifacts and verified transactions.

```
builder/src/
├── lib.rs            Module root + re-exports
├── interface.rs      BuilderInterface — artifact management
├── selector.rs       TransactionSelector — price-ordered selection
├── processor.rs      PostInclusionProcessor — confirmation handling
└── error.rs          Builder-specific errors
```

**Binary:** `ghost-builder` — block builder process.

---

## 4. Cross-Cutting Concerns

### 4.1 Error Handling Strategy

Each crate defines its own `Error` enum and `Result<T>` type alias. Higher-level crates wrap lower-level errors:

```
primitives::CommitmentError
    ↓ (wrapped by)
proof::VerifyError
    ↓ (wrapped by)
mempool::Error
    ↓ (wrapped by)
validator::Error
```

All errors use `thiserror` for `Display`/`Error` derivation. No `anyhow` or `eyre` in library crates — those are reserved for binary entry points.

### 4.2 Async Strategy

- **Runtime:** Tokio (multi-threaded).
- **Trait async:** `#[async_trait]` for all traits that require `dyn` dispatch (`TransactionPool`, `LeafVerifier`, etc.). Rust 2024 RPITIT works for static dispatch but not `dyn Trait`.
- **Cancellation:** `tokio_util::sync::CancellationToken` for cooperative cancellation.
- **Channels:** `tokio::sync::mpsc` for commands/events, `tokio::sync::watch` for shared state.
- **Shutdown:** Every spawned task must have: (1) `CancellationToken` for signaling, (2) `JoinHandle` retained for joining, (3) timeout on shutdown cleanup. No fire-and-forget spawns.
- **DashMap in async:** Never hold `Ref`/`RefMut` guards across `.await`. Clone values out before awaiting.

### 4.3 Testing Strategy

- **Unit tests:** `#[test]` and `#[tokio::test]` in each module.
- **Property tests:** `proptest!` for type invariants (nullifier uniqueness, hash determinism).
- **Integration tests:** Cross-crate tests in `tests/` directories.
- **Test utilities:** `StubBackend` (proof), `MockChainProvider` (chain), `MockPool` (mempool) behind `test-utils` features.
- **Target:** 80%+ coverage per crate.

### 4.4 Configuration

Each crate owns its config:

| Crate | Config Type | Key Fields |
|-------|-----------|-----------|
| mempool | `PoolConfig` | max_verified_size, max_orphan_size, block_window, max_envelope_size |
| validator | `NodeConfig` | pool, domain, tick, network configs |
| client | — | Domain binding only |
| builder | — | max_per_block |

The validator's `NodeConfig` assembles sub-configs. Config loading: TOML file → CLI overrides → defaults.

### 4.5 Observability

- **Tracing:** `tracing` crate with structured logging.
- **Metrics:** Pool stats (`PoolStats`) exposed via methods (future: Prometheus).
- **Events:** `TransactionEvent` enum for pool lifecycle tracking.

---

## 5. Protocol Mapping

How protocol concepts (from `protocol.md`) map to code:

| Protocol Concept | Section | Code Location |
|-----------------|---------|--------------|
| TxEnvelope | 5.1 | `primitives/envelope.rs` |
| Nullifier N | 5.2 | `primitives/nullifier.rs` |
| Public metadata | 5.3 | `primitives/meta.rs` |
| RefSnapshot, RefDelta | 5.4 | `primitives/reference.rs` |
| LeafPublicInputs | 5.5 | `proof/statement.rs` |
| DepPublicInputs | 5.5 | `proof/statement.rs` |
| TickPublicInputs | 5.5 | `proof/statement.rs` |
| S_epoch (reference set) | 6.1 | `mempool/reference.rs` |
| Domain separation | 3.2 | `primitives/binding.rs`, `primitives/hash.rs` |
| Admission pipeline | 9.1 | `mempool/admission.rs` |
| VerifiedPool | 3.1 | `mempool/verified.rs` |
| OrphanPool | 3.1 | `mempool/orphan.rs` |
| TickArtifact | 10 | `primitives/tick.rs` |
| Tick aggregation | 10 | `mempool/tick.rs` |
| ChainProvider | 2.1 | `chain/traits.rs` |

---

## 6. Invariants

These must hold at all times, enforced by the architecture:

1. **Identity privacy:** No crate ever requires sender address or nonce as input for admission.
2. **Dependency unlinkability:** Dependency proofs bind to `(producer_id, epoch_id, ref_digest)`, never to a specific parent nullifier.
3. **DoS resistance:** Admission checks are ordered cheapest-first. Pool sizes are bounded. Stale entries expire via windowing.
4. **No chain coupling in pool:** `mempool` crate has zero dependency on `chain`. Chain data flows through the validator.
5. **Trait-based extensibility:** Proof backends, chain providers, and set commitments are all traits. Implementations are swappable without changing consumers.
