# Phase 1: Basic Admission

Goal: encrypted tx submission → leaf proof verification → verified pool storage.

A user can create a `TxEnvelope`, submit it to a validator node, which verifies the leaf proof and stores it. No dependency chains, no aggregation, no block building.

## 1. Scope

### 1.1 What's IN

| Capability | Description |
|-----------|-------------|
| TxEnvelope submission | User creates and submits encrypted transaction |
| Leaf proof verification | StubBackend verifies leaf proof validity |
| Verified pool storage | Accepted transactions stored in concurrent pool |
| Nullifier dedup | Reject duplicate nullifiers, support replacement (RBF) |
| Freshness checks | Anchor block must be within window W |
| Domain binding | Protocol/version/chain_id separation |
| Size caps | Envelope size limits, pool capacity limits |
| Pool maintenance | Background task for stats, height updates |
| Mock chain | MockChainProvider for testing |
| CLI | Basic ghost-cli for wallet + tx creation |
| Configuration | TOML config loading with defaults |

### 1.2 What's OUT (deferred)

| Deferred | Phase | Rationale |
|----------|-------|-----------|
| DepProof verification | 2 | Requires OrphanPool + ReferenceManager |
| OrphanPool | 2 | Only needed for future transactions |
| ReferenceManager | 2 | Only needed for dependency proof reference sets |
| TickAggregator / TickValidator | 3 | Aggregation is an optimization layer |
| Builder crate | 4 | Block building depends on aggregation |
| BestTransactionsIter | 4 | Builder-specific ordering |
| Plonky3 backend | 5 | Real ZK proofs |
| RethChainProvider | 5 | Reth DB integration |
| P2P networking | 5 | Gossip protocol |
| RPC server | 5 | JSON-RPC endpoints |

### 1.3 Admission Pipeline (Phase 1 subset)

Steps 1–5 of Section 9.1. Step 6 (dep proof) is skipped — `dep_proof` field exists on `TxEnvelope` but is not verified.

```
TxEnvelope
  │
  ├─ 1. Envelope sanity + size ─── reject if too large
  ├─ 2. Domain/version binding ─── reject if wrong chain/version
  ├─ 3. Nullifier conflict ─────── reject if duplicate (or replace if higher priority)
  ├─ 4. Anchor freshness ───────── reject if anchor_hash outside window
  ├─ 5. Verify leaf proof ──────── reject if invalid (expensive)
  │
  └─ ✓ Insert into VerifiedPool
```

---

## 2. Crate-by-Crate Plan

### 2.1 `primitives` — Minimal Changes

The existing primitives crate is already well-designed. Changes:

**Keep as-is:**
- All types: `Nullifier`, `TxEnvelope`, `TxEnvelopeBuilder`, `LeafProof`, `DepProof`, `TickProof`, `TxCommit`
- All reference types: `RefDigest`, `EpochId`, `ProducerId`, `RefSnapshot`, `RefDelta`
- All tick types: `TickId`, `TickArtifact`, `TickSummary`
- `PublicMeta`, `GasBucket`, `DomainBinding`, `PurposeTag`
- `SetCommitment` trait + `MerkleSetCommitment`
- All hash functions

Types that aren't used in Phase 1 (TickArtifact, RefDelta, etc.) remain defined but unused. This avoids breaking changes when Phase 2+ adds features.

**No structural changes.** The primitives crate stays exactly where it is.

### 2.2 `proof` — Add ProofGenerator Trait

**Keep as-is:**
- `LeafVerifier`, `DepVerifier`, `TickVerifier` traits
- `ProofBackend` trait
- `LeafPublicInputs`, `DepPublicInputs`, `TickPublicInputs`
- `StubBackend` (all three verifier implementations)
- `VerifyError`, `VerifyResult`

**Add:**
- `ProofGenerator` trait — minimal proof generation interface for client crate
- `ProveError`, `ProveResult` — error types for proof generation
- `StubBackend` implements `ProofGenerator` (wraps existing `generate_*_proof` static methods)

```rust
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProveError {
    #[error("proof generation failed: {0}")]
    GenerationFailed(String),
    #[error("invalid inputs: {0}")]
    InvalidInputs(String),
}

pub type ProveResult<T> = std::result::Result<T, ProveError>;

/// Generates proofs for transaction submission.
/// Separates proof generation from verification (different concerns, different callers).
#[async_trait]
pub trait ProofGenerator: Send + Sync {
    async fn generate_leaf_proof(&self, inputs: &LeafPublicInputs) -> ProveResult<LeafProof>;
    async fn generate_dep_proof(&self, inputs: &DepPublicInputs) -> ProveResult<DepProof>;
}
```

Phase 1 only uses `LeafVerifier` (mempool) and `ProofGenerator` (client). All other traits stay defined but unused.

### 2.3 `chain` — Add MockChainProvider

The existing trait definitions stay. Add a test implementation.

```
chain/src/
├── lib.rs           (update: add mock module)
├── traits.rs        (keep as-is)
├── types.rs         (keep as-is)
├── error.rs         (keep as-is)
└── mock.rs          (NEW — MockChainProvider)
```

**`mock.rs`** — MockChainProvider for testing:

```rust
pub struct MockChainProvider {
    height: AtomicU64,
    blocks: RwLock<HashMap<u64, BlockInfo>>,
    blocks_by_hash: RwLock<HashMap<B256, u64>>,
    finalized: AtomicU64,
}

impl MockChainProvider {
    pub fn new(initial_height: u64) -> Self;
    pub fn add_block(&self, info: BlockInfo);
    pub fn advance_height(&self, new_height: u64);
}

impl ChainProvider for MockChainProvider { ... }
impl StateProvider for MockChainProvider { ... }  // returns empty accounts
impl ChainNotifier for MockChainProvider { ... }  // channel-based
```

Feature gate: `test-utils`.

### 2.4 `mempool` — New Crate (Core of Phase 1)

Extract and rewrite pool logic from the current `ghostpool` crate.

```
mempool/src/
├── lib.rs            Module root + re-exports
├── pool.rs           GhostPool struct
├── config.rs         PoolConfig
├── error.rs          Pool errors
├── verified.rs       VerifiedPool
├── admission.rs      AdmissionPipeline (steps 1–5 only)
├── maintain.rs       PoolMaintainer
└── traits.rs         TransactionPool trait
```

#### `lib.rs`

```rust
//! Pool engine for GhostPool.

pub mod admission;
pub mod config;
pub mod error;
pub mod maintain;
pub mod pool;
pub mod traits;
pub mod verified;

pub use config::PoolConfig;
pub use error::{Error, Result};
pub use pool::{GhostPool, PoolStats, SubmitResult};
pub use traits::{TransactionOrigin, TransactionPool};
```

#### `config.rs`

```rust
pub struct PoolConfig {
    pub max_verified_size: usize,       // default: 4096
    pub max_envelope_size: usize,       // default: 131_072 (128KB)
    pub block_window: u64,              // default: 64
    pub min_price_bump: u64,            // default: 10 (10% bump for replacement)
}
```

Simplified from the current config — no orphan/tick/network settings in Phase 1.

#### `error.rs`

Phase 1 errors only. `#[non_exhaustive]` for library crate evolution. `#[source]` to preserve error chains.

```rust
use ghostpool_proof::VerifyError;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    #[error("pool full: {current}/{max}")]
    PoolFull { current: usize, max: usize },

    #[error("duplicate transaction: {0}")]
    DuplicateTransaction(Nullifier),

    #[error("transaction not found: {0}")]
    TransactionNotFound(Nullifier),

    #[error("invalid leaf proof for {0}")]
    InvalidLeafProof(Nullifier),

    #[error("proof verification failed")]
    ProofVerification(#[source] VerifyError),

    #[error("stale leaf anchor {anchor} at height {current_height} (window {window})")]
    StaleLeafAnchor { anchor: B256, current_height: u64, window: u64 },

    #[error("envelope too large: {size} > {max}")]
    EnvelopeTooLarge { size: usize, max: usize },

    #[error("invalid domain binding: expected chain {expected_chain}, got {got_chain}")]
    InvalidDomainBinding { expected_chain: u64, got_chain: u64 },

    #[error("version mismatch: expected {expected}, got {got}")]
    VersionMismatch { expected: u8, got: u8 },

    #[error("nullifier already used on-chain: {0}")]
    NullifierUsed(Nullifier),

    #[error("replacement rejected: price {new_price} < {existing_price} + {min_bump}%")]
    ReplacementRejected { existing_price: U256, new_price: U256, min_bump: u64 },

    #[error("invalid config: {0}")]
    InvalidConfig(String),
}

impl Error {
    pub fn is_retriable(&self) -> bool;
    pub fn should_drop(&self) -> bool;
}
```

#### `traits.rs`

`NullifierChecker` trait also lives here (used by both admission.rs and pool.rs).

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionOrigin {
    Local,       // submitted by this node's user — never evicted
    External,    // received from P2P
    Private,     // submitted via private channel
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitResult {
    Verified,
    Replaced { old_nullifier: Nullifier },
}

/// Checks nullifier conflicts against pool and confirmed sets.
pub trait NullifierChecker: Send + Sync {
    fn contains(&self, nullifier: &Nullifier) -> bool;
    fn is_confirmed(&self, nullifier: &Nullifier) -> bool;
}

/// Core pool interface. Uses #[async_trait] for dyn dispatch compatibility.
#[async_trait]
pub trait TransactionPool: Send + Sync + 'static {
    async fn add_transaction(&self, origin: TransactionOrigin, tx: TxEnvelope)
        -> Result<SubmitResult>;
    fn get(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>>;
    fn remove(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>>;
    fn contains(&self, id: &Nullifier) -> bool;
    fn pool_size(&self) -> usize;
    fn stats(&self) -> PoolStats;
}
```

#### `verified.rs`

Concurrent verified transaction storage.

**DashMap guard discipline:** All public methods extract values (via `Arc::clone`) and drop guards immediately. No guard is ever returned or held across function boundaries.

**Atomic ordering:** `size_bytes` uses `Relaxed` (stats counter). See architecture.md §3.4 for full ordering table.

```rust
pub struct VerifiedPool {
    txs: DashMap<Nullifier, Arc<TxEnvelope>>,
    size_bytes: AtomicUsize,  // Relaxed ordering — stats only
    config: PoolConfig,
}

impl VerifiedPool {
    pub fn new(config: PoolConfig) -> Self;
    pub fn insert(&self, tx: TxEnvelope) -> Result<()>;
    pub fn get(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>>;  // clones Arc, drops guard
    pub fn remove(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>>;
    pub fn contains(&self, id: &Nullifier) -> bool;
    pub fn try_replace(&self, new_tx: TxEnvelope) -> Result<Option<Nullifier>>;
    pub fn len(&self) -> usize;
    pub fn size_bytes(&self) -> usize;
    pub fn is_full(&self) -> bool;
}
```

#### `admission.rs`

Steps 1–5 of Section 9.1. `NullifierChecker` trait is defined in `traits.rs`.

**DashMap safety:** `process()` is async. The caller (GhostPool) must ensure no DashMap guards are held when calling `process()`. All nullifier conflict checks use `NullifierChecker` (which clones/copies values out of the map, never holding guards).

```rust
pub struct AdmissionPipeline {
    domain: DomainBinding,
    config: PoolConfig,
    leaf_verifier: Arc<dyn LeafVerifier>,
}

impl AdmissionPipeline {
    pub fn new(
        domain: DomainBinding,
        config: PoolConfig,
        leaf_verifier: Arc<dyn LeafVerifier>,
    ) -> Self;

    /// Run all admission checks in order (cheapest first).
    /// No DashMap guards are held during this call.
    pub async fn process(
        &self,
        envelope: &TxEnvelope,
        nullifier_checker: &impl NullifierChecker,
        current_height: u64,
    ) -> Result<()>;

    // Individual checks (private, called by process)
    fn check_size(&self, envelope: &TxEnvelope) -> Result<()>;
    fn check_domain(&self, envelope: &TxEnvelope) -> Result<()>;
    fn check_nullifier(&self, envelope: &TxEnvelope, checker: &impl NullifierChecker) -> Result<()>;
    fn check_freshness(&self, envelope: &TxEnvelope, current_height: u64) -> Result<()>;
    async fn verify_leaf(&self, envelope: &TxEnvelope) -> Result<()>;
}
```

#### `pool.rs`

Main pool struct combining all components.

**Lock ordering** (when acquiring multiple locks): `confirmed` → `verified` (never reverse).

```rust
pub struct GhostPool {
    config: PoolConfig,
    domain: DomainBinding,
    verified: VerifiedPool,
    confirmed: RwLock<HashSet<Nullifier>>,
    admission: AdmissionPipeline,
    current_height: AtomicU64,  // Release/Acquire — publishes freshness for admission
}

impl GhostPool {
    pub fn new(
        config: PoolConfig,
        domain: DomainBinding,
        leaf_verifier: Arc<dyn LeafVerifier>,
    ) -> Self;

    pub async fn submit(&self, origin: TransactionOrigin, envelope: TxEnvelope)
        -> Result<SubmitResult>;

    pub fn get(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>>;
    pub fn remove(&self, id: &Nullifier) -> Option<Arc<TxEnvelope>>;
    pub fn contains(&self, id: &Nullifier) -> bool;

    pub fn stats(&self) -> PoolStats;
    pub fn set_block_height(&self, height: u64);
    pub fn mark_included(&self, nullifiers: &[Nullifier]);
}

impl TransactionPool for GhostPool { ... }

pub struct PoolStats {
    pub verified_count: usize,
    pub verified_size_bytes: usize,
    pub current_height: u64,
}
```

#### `maintain.rs`

Background pool maintenance task. Returns `JoinHandle` for proper shutdown (no fire-and-forget).

```rust
pub struct PoolMaintainer<P: TransactionPool> {
    pool: Arc<P>,
    stats_interval: Duration,
}

pub struct MaintainHandle {
    tx: mpsc::Sender<MaintainCommand>,
    join: JoinHandle<()>,  // retained for shutdown join
}

impl MaintainHandle {
    /// Send command to maintainer.
    pub async fn send(&self, cmd: MaintainCommand) -> Result<()>;

    /// Shutdown: cancel token + join with timeout.
    pub async fn shutdown(self, timeout: Duration) -> Result<()>;
}

/// Spawns maintenance task. Caller must retain the handle for shutdown.
pub fn spawn_maintainer<P: TransactionPool>(
    pool: Arc<P>,
    cancel: CancellationToken,
) -> MaintainHandle;
```

Simplified from the current implementation — no orphan eviction in Phase 1.

### 2.5 `client` — New Crate

Transaction creation SDK extracted from the current `ghostpool/client/`.

```
client/src/
├── lib.rs
├── tx.rs             TxBuilder
├── wallet.rs         Wallet
└── error.rs
```

#### `tx.rs`

```rust
pub struct TxBuilder {
    ciphertext: Option<Bytes>,
    price: U256,
    gas_limit: u64,
    anchor_hash: Option<B256>,
    ref_producer: ProducerId,
    ref_epoch: EpochId,
    ref_digest: RefDigest,
}

impl TxBuilder {
    pub fn new() -> Self;
    pub fn ciphertext(self, data: impl Into<Bytes>) -> Self;
    pub fn price(self, price: impl Into<U256>) -> Self;
    pub fn gas_limit(self, gas_limit: u64) -> Self;
    pub fn anchor(self, hash: B256) -> Self;
    pub fn reference(self, producer: ProducerId, epoch: EpochId, digest: RefDigest) -> Self;

    /// Build envelope with leaf proof only (Phase 1).
    /// Uses ProofGenerator trait (not LeafVerifier — generation != verification).
    /// dep_proof is set to DepProof::empty().
    pub async fn build(self, wallet: &Wallet, generator: &dyn ProofGenerator)
        -> Result<TxEnvelope>;
}
```

Phase 1 note: `ProofGenerator` trait is defined in the proof crate. `StubBackend` implements it. `build()` calls `generator.generate_leaf_proof(&inputs)` and sets `dep_proof` to `DepProof::empty()`.

#### `wallet.rs`

```rust
pub struct Wallet {
    secret_key: Vec<u8>,
    nonce: u64,
    domain: DomainBinding,
}

impl Wallet {
    pub fn new(secret_key: Vec<u8>, domain: DomainBinding) -> Self;
    pub fn random(domain: DomainBinding) -> Self;  // feature: rand
    pub fn nonce(&self) -> u64;
    pub fn set_nonce(&mut self, nonce: u64);
    pub fn increment_nonce(&mut self);
    pub fn current_nullifier(&self) -> Nullifier;
    pub fn nullifier_at(&self, nonce: u64) -> Nullifier;
    pub fn domain(&self) -> &DomainBinding;
}
```

### 2.6 `validator` — New Crate

Thin assembly crate that wires mempool + chain.

```
validator/src/
├── lib.rs
├── node.rs           Node struct
├── config.rs         NodeConfig
├── error.rs
└── main.rs           Binary entry point
```

#### `node.rs`

Phase 1 bounds on `ChainProvider` only (no `ChainNotifier` needed yet — height updates are manual/polled). Phase 2+ can tighten to `ChainAccess`.

```rust
pub struct Node<C: ChainProvider> {
    pool: Arc<GhostPool>,
    chain: Arc<C>,
    config: NodeConfig,
    maintain: Option<MaintainHandle>,
}

impl<C: ChainProvider> Node<C> {
    pub fn new(pool: Arc<GhostPool>, chain: Arc<C>, config: NodeConfig) -> Self;
    pub fn pool(&self) -> &Arc<GhostPool>;

    /// Start the node: spawn maintenance, enter main loop.
    /// Owns all spawned tasks and joins them on shutdown.
    pub async fn run(self, shutdown: CancellationToken) -> eyre::Result<()>;
}
```

#### `config.rs`

```rust
pub struct NodeConfig {
    pub domain: DomainBinding,
    pub pool: PoolConfig,
}

impl NodeConfig {
    pub fn local() -> Self;
    pub fn mainnet() -> Self;
    pub fn from_file(path: &Path) -> Result<Self>;
}
```

#### `main.rs`

```rust
#[tokio::main]
async fn main() -> eyre::Result<()> {
    // Parse CLI args
    // Load config
    // Initialize tracing
    // Create StubBackend
    // Create GhostPool
    // Create MockChainProvider (or RethChainProvider when available)
    // Create Node
    // Run until Ctrl+C
}
```

---

## 3. Cargo Workspace Changes

### 3.1 Workspace Root `Cargo.toml`

```toml
[workspace]
resolver = "2"
members = ["crates/*"]
```

Add new internal crate dependencies to `[workspace.dependencies]`:
```toml
ghostpool-mempool = { path = "crates/mempool" }
ghostpool-client = { path = "crates/client" }
ghostpool-validator = { path = "crates/validator" }
```

Also fix `ghostpool-chain` to use workspace conventions:
```toml
# crates/chain/Cargo.toml — align to workspace
[package]
name = "ghostpool-chain"
version.workspace = true
edition.workspace = true

[dependencies]
alloy-primitives.workspace = true   # was "1.0", should use workspace
thiserror.workspace = true           # was "2", should use workspace
```

### 3.2 New `Cargo.toml` Files

**`crates/mempool/Cargo.toml`:**
```toml
[package]
name = "ghostpool-mempool"
description = "Transaction pool engine for GhostPool"

[dependencies]
ghostpool-primitives.workspace = true
ghostpool-proof.workspace = true
alloy-primitives.workspace = true
sha3.workspace = true
tokio.workspace = true
tokio-util = { version = "0.7", features = ["rt"] }
async-trait.workspace = true
parking_lot.workspace = true
dashmap.workspace = true
thiserror.workspace = true
tracing.workspace = true
bytes.workspace = true

[dev-dependencies]
tokio = { workspace = true, features = ["test-util", "macros"] }
proptest.workspace = true

[features]
default = []
test-utils = []
```

**`crates/client/Cargo.toml`:**
```toml
[package]
name = "ghostpool-client"
description = "Transaction creation SDK for GhostPool"

[[bin]]
name = "ghost-cli"
path = "src/bin/ghost-cli.rs"

[dependencies]
ghostpool-primitives.workspace = true
ghostpool-proof.workspace = true
alloy-primitives.workspace = true
sha3.workspace = true
async-trait.workspace = true
bytes.workspace = true
thiserror.workspace = true
rand = { workspace = true, optional = true }
hex = "0.4"
clap.workspace = true
tracing.workspace = true
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
eyre = "0.6"
color-eyre = "0.6"
tokio.workspace = true

[dev-dependencies]
tokio = { workspace = true, features = ["test-util", "macros"] }

[features]
default = ["rand"]
rand = ["dep:rand"]
```

**`crates/validator/Cargo.toml`:**
```toml
[package]
name = "ghostpool-validator"
description = "Validator node for GhostPool"

[[bin]]
name = "ghostpool"
path = "src/main.rs"

[dependencies]
ghostpool-primitives.workspace = true
ghostpool-proof.workspace = true
ghostpool-chain.workspace = true
ghostpool-mempool.workspace = true
alloy-primitives.workspace = true
tokio.workspace = true
tokio-util = { version = "0.7", features = ["rt"] }
async-trait.workspace = true
thiserror.workspace = true
tracing.workspace = true
tracing-subscriber = { version = "0.3", features = ["env-filter"] }
clap.workspace = true
toml.workspace = true
serde.workspace = true
eyre = "0.6"
color-eyre = "0.6"

[dev-dependencies]
tokio = { workspace = true, features = ["test-util", "macros"] }

[features]
default = []
```

---

## 4. Implementation Order

Step-by-step, each step produces a compiling + passing state.

### Step 1: Workspace Setup

1. Add `mempool`, `client`, `validator` to workspace members.
2. Add workspace dependency entries for new internal crates.
3. Create directory structure for all three new crates.
4. Create minimal `Cargo.toml` + `lib.rs` for each (empty modules).
5. Verify: `cargo check` passes.

### Step 2: proof — Add ProofGenerator Trait

1. Add `ProveError`, `ProveResult` to `proof/src/traits.rs` (or new `proof/src/generator.rs`).
2. Add `ProofGenerator` trait.
3. Implement `ProofGenerator` for `StubBackend` (wrap existing static methods).
4. Write tests: generate leaf proof, generate dep proof, roundtrip (generate → verify).
5. Verify: `cargo test -p ghostpool-proof` passes.

### Step 3: chain — Add MockChainProvider

1. Add `mock.rs` to `crates/chain/src/`.
2. Implement `MockChainProvider` with `ChainProvider` + `StateProvider` + `ChainNotifier`.
3. Write tests: height tracking, block lookup, freshness window, block events.
4. Verify: `cargo test -p ghostpool-chain` passes.

### Step 4: mempool — Error + Config

1. Write `error.rs` with Phase 1 error variants.
2. Write `config.rs` with `PoolConfig`.
3. Verify: `cargo check -p ghostpool-mempool` passes.

### Step 5: mempool — VerifiedPool

1. Write `verified.rs` — DashMap-based storage with capacity checks.
2. Write tests: insert, get, remove, capacity limit, replacement, size tracking.
3. Verify: `cargo test -p ghostpool-mempool` passes.

### Step 6: mempool — AdmissionPipeline

1. Write `admission.rs` — steps 1–5.
2. Write `NullifierChecker` trait.
3. Write tests for each check: size, domain, nullifier conflict, freshness, leaf proof.
4. Verify: `cargo test -p ghostpool-mempool` passes.

### Step 7: mempool — GhostPool + Traits

1. Write `traits.rs` — `TransactionOrigin`, `SubmitResult`, `TransactionPool` trait.
2. Write `pool.rs` — `GhostPool` struct combining VerifiedPool + AdmissionPipeline.
3. Write tests: submit flow (valid, invalid, duplicate, replacement), stats.
4. Verify: `cargo test -p ghostpool-mempool` passes.

### Step 8: mempool — PoolMaintainer

1. Write `maintain.rs` — background maintenance task.
2. Write tests: shutdown, height updates, stats reporting.
3. Verify: `cargo test -p ghostpool-mempool` passes.

### Step 9: client — Wallet + TxBuilder

1. Write `wallet.rs` — key management, nullifier derivation.
2. Write `tx.rs` — TxBuilder with leaf proof generation (via StubBackend).
3. Write `error.rs`.
4. Write tests: wallet creation, nullifier derivation, envelope building.
5. Verify: `cargo test -p ghostpool-client` passes.

### Step 10: client — ghost-cli Binary

1. Write `src/bin/ghost-cli.rs` — CLI for wallet creation and tx creation.
2. Verify: `cargo build -p ghostpool-client` produces `ghost-cli` binary.

### Step 11: validator — Node + Config

1. Write `config.rs` — `NodeConfig` assembling sub-configs.
2. Write `node.rs` — `Node` struct wiring pool + chain.
3. Write `error.rs`.
4. Write tests: node creation, chain event handling.
5. Verify: `cargo test -p ghostpool-validator` passes.

### Step 12: validator — ghostpool Binary

1. Write `main.rs` — CLI entry point.
2. Verify: `cargo build -p ghostpool-validator` produces `ghostpool` binary.

### Step 13: Integration Tests

1. End-to-end test: create wallet → build tx → submit to pool → verify acceptance.
2. Rejection tests: invalid proof, stale anchor, wrong domain, pool full.
3. Replacement test: submit tx, submit higher-price tx with same nullifier.
4. Verify: all tests pass, check coverage.

### Step 14: Remove Old ghostpool Crate

1. Remove `crates/ghostpool/` entirely.
2. Remove from workspace members.
3. Update any remaining references.
4. Final `cargo test --workspace` — all green.

---

## 5. Test Plan

### 5.1 Per-Crate Unit Tests

**proof (ProofGenerator):**
- `test_generate_leaf_proof` — StubBackend generates valid proof
- `test_generate_dep_proof` — StubBackend generates valid dep proof
- `test_generate_verify_roundtrip` — generated proof passes verification
- `test_generate_different_inputs` — different inputs produce different proofs

**chain (MockChainProvider):**
- `test_initial_height` — height starts at configured value
- `test_add_block` — block retrievable by hash and number
- `test_advance_height` — height updates correctly
- `test_canonical_within_window` — freshness check works
- `test_block_not_found` — returns None for unknown blocks
- `test_subscribe_new_blocks` — channel receives events

**mempool (VerifiedPool):**
- `test_insert_and_get` — basic roundtrip
- `test_pool_full` — rejects when at capacity
- `test_remove` — removes and updates size
- `test_replacement` — higher price replaces
- `test_replacement_rejected` — insufficient price bump
- `test_size_tracking` — byte size accurate

**mempool (AdmissionPipeline):**
- `test_oversized_envelope` — rejects too-large
- `test_wrong_domain` — rejects mismatched chain_id
- `test_wrong_version` — rejects version mismatch
- `test_duplicate_nullifier` — rejects known nullifier
- `test_confirmed_nullifier` — rejects on-chain nullifier
- `test_stale_anchor` — rejects expired anchor
- `test_valid_leaf_proof` — accepts valid stub proof
- `test_invalid_leaf_proof` — rejects invalid proof

**mempool (GhostPool):**
- `test_submit_verified` — successful submission
- `test_submit_duplicate` — rejects duplicate
- `test_submit_replacement` — replaces lower-price tx
- `test_mark_included` — moves to confirmed
- `test_set_block_height` — updates height
- `test_stats` — returns correct counts

**client (Wallet):**
- `test_nullifier_determinism` — same key+nonce = same nullifier
- `test_nullifier_uniqueness` — different nonce = different nullifier
- `test_nonce_increment` — nonce advances

**client (TxBuilder):**
- `test_build_root_tx` — builds nonce-0 tx with empty dep proof
- `test_build_with_all_fields` — all fields set correctly

### 5.2 Integration Tests

**`tests/admission_flow.rs`:**
- Full pipeline: wallet → TxBuilder → GhostPool.submit() → verify in pool
- Invalid proof rejection
- Stale anchor rejection
- Pool full rejection with replacement

### 5.3 Coverage Target

80%+ per crate. Focus on admission pipeline and pool logic.

---

## 6. Acceptance Criteria

Phase 1 is complete when:

- [ ] `cargo check --workspace` passes with no warnings
- [ ] `cargo clippy --workspace -- -D warnings` passes
- [ ] `cargo test --workspace` — all tests pass
- [ ] `ghost-cli new-wallet` — generates wallet with nullifier
- [ ] `ghost-cli create-tx` — produces valid TxEnvelope
- [ ] `ghostpool` binary — starts, loads config, creates pool, waits for shutdown
- [ ] Old `crates/ghostpool/` is fully removed
- [ ] No reth dependencies required for Phase 1 (all feature-gated)
- [ ] Test coverage ≥ 80% for mempool crate
