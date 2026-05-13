# Phase 2: Chain Anchor Boundary and Admission Skeleton

Date: 2026-05-09

Status: implemented and verified.

Primary references:

- [`../implementation-master-plan.md`](../implementation-master-plan.md)
- [`../protocol-spec.md`](../protocol-spec.md)
- [`../rust-architecture.md`](../rust-architecture.md)

## Goal

Tighten validator-side admission around public chain anchors:

- block hash must be canonical and fresh;
- envelope block number must match the canonical block;
- envelope state root must match the canonical block;
- envelope base fee must match the canonical block;
- mempool admission should consume public anchor data only.

## Non-Goals

Phase 2 does not remove the legacy `StateProvider` trait entirely because the
mock and Reth adapters still expose it for archived and later client/prover
work. The important boundary for this phase is that mempool admission no longer
needs address-dependent state access.

Phase 2 does not implement EIP-1186 witness fetching or native statement
verification. Those remain Phase 3 work.

## Current Code Gaps

- `BlockInfo` lacks `base_fee_per_gas`.
- Admission checks anchor freshness by block hash but does not compare the
  envelope's `anchor_state_root` or `anchor_base_fee_per_gas` against chain
  data.
- The pool accepts a `ChainProvider` trait object even though it only needs
  public anchor data.
- Tests cover unknown anchors, but not state-root or base-fee mismatch.

## Target API

Add `base_fee_per_gas` to `BlockInfo`:

```rust
pub struct BlockInfo {
    pub number: u64,
    pub hash: B256,
    pub state_root: B256,
    pub parent_hash: B256,
    pub timestamp: u64,
    pub base_fee_per_gas: U256,
}
```

Add a validator-facing public anchor provider:

```rust
pub trait ChainAnchorProvider: Send + Sync + 'static {
    fn current_height(&self) -> u64;
    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>>;
    fn block_hash(&self, number: u64) -> Result<Option<B256>>;
    fn finalized_height(&self) -> Result<Option<u64>>;
    fn is_canonical_within_window(&self, hash: B256, window: u64) -> Result<bool>;
}
```

`ChainProvider` can remain as the concrete lower-level provider for now, with a
blanket implementation of `ChainAnchorProvider` for all `ChainProvider`
implementors.

## Admission Check Order

The admission pipeline keeps the cheap-first order:

1. size;
2. chain ID and protocol version;
3. ciphertext commitment;
4. transaction commitment;
5. confirmed nullifier;
6. chain anchor freshness and anchor field consistency;
7. leaf proof verification.

Anchor consistency checks happen after commitment checks because invalid
commitments are local deterministic failures, while anchor checks require chain
provider access.

## Test Plan

- valid fresh envelope admitted;
- unknown anchor rejected;
- stale anchor rejected;
- anchor block number mismatch rejected;
- anchor state root mismatch rejected;
- anchor base fee mismatch rejected;
- wildcard chain ID remains rejected;
- invalid ciphertext commitment remains rejected;
- invalid transaction commitment remains rejected;
- confirmed nullifier readmission remains rejected;
- RPC submit/stats/health still pass.

## Review Questions

Gate B:

- Does mempool admission require only public chain data?
- Does validator-side code avoid address-dependent witness fetching?
- Is `ghostpool-validator` still independent from client/prover code?

Admission review:

- Are anchor block hash, number, state root, and base fee checked against the
  same canonical block?
- Does a stale or unknown anchor remain a distinct rejection class?
- Are commitment checks still deterministic and independent from chain I/O?

## Implementation Review

Date: 2026-05-09

Outcome: Phase 2 implemented.

Implemented:

- added `BlockInfo.base_fee_per_gas`;
- added `ChainAnchorProvider` as the mempool-facing public chain trait;
- migrated `GhostPool` and `AdmissionPipeline` to `ChainAnchorProvider`;
- added anchor block number, state-root, and base-fee consistency checks;
- updated mock/Reth block construction;
- added admission tests for anchor block-number, state-root, and base-fee
  mismatch.

Verification:

```bash
cargo fmt --check
cargo check --workspace --all-targets
cargo test --workspace --all-targets
```

Notes:

- Full removal of validator-visible `StateProvider` is deferred until the
  client/prover witness path exists.
- Exact base-fee policy beyond equality with the anchor block remains part of
  later statement/admission policy work.

## Open Risks

- The Reth adapter currently maps missing pre-London base fee to zero. This is
  acceptable for local scaffolding but should be revisited before mainnet
  evaluation assumptions are written.
- `ChainAnchorProvider` is currently blanket-implemented over `ChainProvider`.
  If future code starts depending on `StateProvider` through the same concrete
  object, the crate graph should split validator and client/provider adapters
  more aggressively.
