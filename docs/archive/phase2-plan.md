# Phase 2: Production-Grade Proof System

> Status: Planning
> Prerequisite: Phase 1 complete (389 tests, 0 clippy warnings)
> Goal: Cryptographically sound STARK proofs with full constraint enforcement

## Current State Assessment

### What Works (Phase 1 Complete)

| Component | Status | Details |
|-----------|--------|---------|
| Poseidon2 sponge | Real | `primitives/poseidon2.rs` — domain-separated hashing |
| ECDSA signature | Real (witness) | `chips/ecdsa/witness.rs` — secp256k1 verify + ecrecover |
| Keccak256 | Real (witness) | `chips/keccak/witness.rs` — full Keccak-f\[1600\] |
| Nullifier derivation | Real (witness) | ECDSA sign → Poseidon2(r ‖ s) → nullifier |
| MPT verification | Real (witness) | `chips/mpt/witness.rs` — RLP decode + hash chain |
| GP02 proof format | Real | bincode STARK blob + 58 BabyBear public values |
| STARK prove/verify | Real | `p3_uni_stark::prove()/verify()` pipeline |
| Composed leaf circuit | Real | 7 chips × 264 columns |

### What's Missing (Phase 2 Scope)

| Gap | Severity | Impact |
|-----|----------|--------|
| **AIR constraints** for crypto ops | CRITICAL | Poseidon2/Keccak/ECDSA outputs unverified by STARK |
| **Cross-chip LogUp bus** | CRITICAL | Chips operate in isolation, no inter-chip proofs |
| **Public input binding** | CRITICAL | STARK doesn't commit to public values |
| **MPT hash chaining** in AIR | HIGH | Account inclusion is a placeholder |
| **Solvency constraint** in AIR | HIGH | Balance check is witness-only |
| **Dep circuit Poseidon2** | HIGH | Merkle membership not constrained |
| **Account proof data flow** | HIGH | Client can't fetch `eth_getProof` data |
| **TickVerifier** | MEDIUM | Recursive aggregation stub |

---

## Architecture Decision: openvm-stark-backend

### Why Migrate

The single biggest blocker is **LogUp cross-chip verification**. Without it, every chip
operates in isolation — a malicious prover can fill arbitrary values for crypto outputs.

Two options were evaluated:

| | Build from scratch | Adopt `openvm-stark-backend` |
|-|--------------------|------------------------------|
| LogUp | ~4 weeks, error-prone | Battle-tested, audited |
| Multi-AIR | N/A (single composed trace) | Each chip owns its trace height |
| Keccak integration | 2633 cols in single trace (impractical) | Separate AIR, own trace |
| Poseidon2 AIR | Write from scratch | Reference `openvm-poseidon2-air` |
| Proof format | Keep GP02 + `p3_uni_stark::Proof` | New multi-AIR `Proof<SC>` → GP03 |
| Risk | Lower dependency risk | `=0.4.1` pin, git dependency |

**Decision: Adopt `openvm-stark-backend`.**

The multi-AIR model eliminates the 264-column composition hack and makes
Keccak's 2633-column AIR practical (it gets its own trace, not concatenated).
LogUp comes free. The p3 version pin (`=0.4.1` vs our `0.4.2`) is a minor
patch difference resolvable by pinning.

### Key Dependencies

```toml
# New workspace dependencies (openvm foundation)
openvm-stark-backend      = { git = "https://github.com/openvm-org/stark-backend", tag = "v1.3.0" }
openvm-stark-sdk          = { git = "https://github.com/openvm-org/stark-backend", tag = "v1.3.0" }
openvm-circuit-primitives = { git = "https://github.com/openvm-org/openvm", tag = "v1.3.0" }
openvm-poseidon2-air      = { git = "https://github.com/openvm-org/openvm", tag = "v1.3.0" }

# Existing (pin to =0.4.1 for compatibility with openvm)
p3-air          = "=0.4.1"
p3-keccak-air   = "=0.4.1"
p3-poseidon2    = "=0.4.1"
# ... all p3 crates pinned to =0.4.1
```

### What Changes

| Before (Phase 1) | After (Phase 2) |
|-------------------|-----------------|
| `p3_uni_stark::prove/verify` | `StarkEngine::prove_then_verify` |
| Single 264-col composed `LeafAir` | Multi-AIR: each chip is a separate `Rap<AB>` |
| Custom `BusId`/`Interaction` (unused) | `openvm::interaction::{BusIndex, InteractionBuilder}` |
| Manual `LeafCircuit::compose()` | `MultiStarkKeygenBuilder::add_air()` per chip |
| GP02 with `bincode(p3_uni_stark::Proof)` | GP03 with `bincode(openvm::Proof<SC>)` |

---

## Reusable External Code

### Reusability Boundary

The key boundary is `openvm-circuit` + `openvm-instructions`. Everything **below** this
boundary (3 crates) is cleanly decoupled and usable as direct dependencies. Everything
**above** (all VM extensions) is tightly coupled to RISC-V instruction decode, VM memory,
and register adapters — we cannot use them.

```
                    ┌─────────────────────────────────┐
  VM-COUPLED        │  openvm-bigint-circuit           │
  (NOT usable)      │  openvm-ecc-circuit              │  All depend on openvm-circuit +
                    │  openvm-keccak256-circuit         │  openvm-instructions + rv32im
                    │  openvm-mod-circuit-builder       │
                    └──────────────┬──────────────────┘
                                   │ depends on
                    ┌──────────────▼──────────────────┐
  BOUNDARY          │  openvm-circuit                  │  RISC-V adapter, memory bus,
  (NOT usable)      │  openvm-instructions             │  instruction columns
                    └──────────────┬──────────────────┘
                                   │ depends on
                    ┌──────────────▼──────────────────┐
  DECOUPLED         │  openvm-stark-backend            │  Multi-AIR STARK, LogUp, Rap<AB>
  (YES, use as      │  openvm-circuit-primitives       │  SubAir, range checks, bigint carry
   dependency)      │  openvm-poseidon2-air            │  Full Poseidon2 AIR for BabyBear
                    └─────────────────────────────────┘
```

### Per-Chip Strategy

| Chip | Strategy | Source | What We Get |
|------|----------|--------|-------------|
| **Poseidon2** | Direct dependency | `openvm-poseidon2-air` | Full AIR (~157 cols), S-box x^7, MDS, round constants, BabyBear-specific `BabyBearPoseidon2LinearLayers` |
| **Keccak** | Direct dependency | `p3-keccak-air` (already in deps) | Complete Keccak-f[1600] AIR (2633 cols), θ/ρ/π/χ/ι, 24 rounds, cross-row state |
| **RangeCheck** | Direct dependency | `openvm-circuit-primitives` → `VariableRangeCheckerChip` | Bus-based lookup range checks, preprocessed table |
| **NonNative carry** | Direct dependency | `openvm-circuit-primitives` → `OverflowInt<T>`, `CheckCarryModToZeroSubAir` | Limb carry propagation, mod-reduce constraints |
| **Solvency comparison** | Direct dependency | `openvm-circuit-primitives` → `is_less_than`, `assert_less_than` SubAir | Proven `balance >= total_cost` via range-check decomposition |
| **ECDSA** | Write ourselves | Reference: SP1 secp256k1 precompile, OpenVM ecc extension | Use `openvm-circuit-primitives/bigint` for field arithmetic |
| **Secp256k1** | Write ourselves | Reference: OpenVM `weierstrass_chip/` formulas | Use `openvm-circuit-primitives/bigint` for modular arithmetic |
| **MPT** | Write ourselves | No external match | Custom for our Ethereum state proof use case |
| **LogUp bus** | Direct dependency | `openvm-stark-backend` → `InteractionBuilder`, `PermutationCheckBus` | Automatic LogUp permutation trace generation |

### Direct Dependencies (Add to Cargo.toml)

| Crate | What It Provides | Notes |
|-------|-----------------|-------|
| [`openvm-stark-backend`](https://github.com/openvm-org/stark-backend) | LogUp, multi-AIR, `Rap<AB>`, `InteractionBuilder`, `StarkEngine` | Replaces `p3_uni_stark`. Production-ready, audited. |
| [`openvm-stark-sdk`](https://github.com/openvm-org/stark-backend) | Testing utilities, `config::baby_bear_poseidon2::default_engine()` | Test helpers for prove/verify |
| [`openvm-circuit-primitives`](https://github.com/openvm-org/openvm/tree/main/crates/circuits/primitives) | `SubAir<AB>`, `OverflowInt<T>`, `CheckCarryToZeroSubAir`, `CheckCarryModToZeroSubAir`, `VariableRangeCheckerChip`, `is_less_than`, `assert_less_than` | No VM coupling. Pure arithmetic primitives. |
| [`openvm-poseidon2-air`](https://github.com/openvm-org/openvm/tree/main/crates/circuits/poseidon2-air) | Full Poseidon2 AIR (~157 cols), BabyBear-specific linear layers | Depends on `openvm-stark-backend` |
| [`p3-keccak-air`](https://github.com/Plonky3/Plonky3) v0.4.1 | Complete Keccak-f[1600] AIR (2633 cols), full permutation constraints | Already in our deps |

### Reference Only (Code Patterns, Not Dependencies)

| Source | What to Reference | Our Target |
|--------|-------------------|------------|
| [SP1 secp256k1 precompile](https://github.com/succinctlabs/sp1) | EC point operations + ECDSA in STARK, LogUp bus patterns | ECDSA/Secp256k1 chip constraint layout |
| [OpenVM `ecc` extension](https://github.com/openvm-org/openvm/tree/main/extensions/ecc) | `weierstrass_chip/`: point add/double formulas over generic curves | EC geometric constraint equations |
| [OpenVM `bigint` extension](https://github.com/openvm-org/openvm/tree/main/extensions/bigint) | Multi-limb multiplication, carry propagation patterns | NonNative chip improvements (though we already have carry constraints) |
| [OpenVM `interaction/`](https://github.com/openvm-org/stark-backend/tree/main/crates/stark-backend/src/interaction) | LogUp send/receive API usage examples | Bus wiring patterns for our chips |

---

## Phase 2 Implementation Plan

### Stage 0: Foundation Migration (Pre-req for everything)

#### 0.1 — Pin p3 to =0.4.1, add openvm-stark-backend

```
Files: Cargo.toml (workspace), crates/proof/Cargo.toml
```

- Pin all `p3-*` dependencies to `=0.4.1`
- Add `openvm-stark-backend` and `openvm-stark-sdk` as git dependencies
- `cargo check` — fix any 0.4.1 vs 0.4.2 API differences
- Run existing 389 tests — all must pass

#### 0.2 — Convert chips from `Air<AB>` to `Rap<AB>`

```
Files: All chips/{chip}/air.rs, circuits/leaf/air.rs, circuits/dep/air.rs
```

Each standalone chip AIR becomes a `Rap<AB>` implementation:

```rust
// Before
impl<AB: AirBuilder<F = Val>> Air<AB> for RangeCheckAir { fn eval(&self, builder: &mut AB) { ... } }

// After
impl<AB: InteractionBuilder<F = Val>> Rap<AB> for RangeCheckAir { fn eval(&self, builder: &mut AB) { ... } }
```

All existing constraints preserved — just trait migration.

#### 0.3 — Replace `p3_uni_stark` with `StarkEngine` in prover/backend

```
Files: prover.rs, backend.rs
```

- `LeafProver::prove()`: Use `MultiStarkKeygenBuilder` to register each chip AIR, then `StarkEngine::prove()`
- `Plonky3Backend::verify_leaf_stark()`: Use `MultiTraceStarkVerifier::verify()`
- Each chip gets its own trace with its own height (no more `compose()`)
- Existing `LeafCircuit::compose()` becomes obsolete — remove

#### 0.4 — GP03 proof format

```
Files: proof_format.rs, prover.rs, backend.rs
```

New format supporting multi-AIR proofs:

```
Offset | Size  | Content
0      | 4     | Magic: "GP03"
4      | 1     | Proof type: 0x01=leaf, 0x02=dep
5      | 2     | Public values count (u16 BE)
7      | N*4   | Public values (BabyBear canonical, BE)
7+N*4  | 4     | STARK proof length (u32 BE)
11+N*4 | var   | bincode(openvm::Proof<SC>)
```

Keep GP02 deserialization for backward compatibility (reject with clear error).

**Verification gate**: `cargo test --workspace` — all 389 tests pass with new engine.

---

### Stage 1: Chip AIR Constraints

These stages can proceed **in parallel** once Stage 0 is complete.

#### 1.1 — Poseidon2 AIR (Full Round Constraints) — USE `openvm-poseidon2-air`

```
Files: chips/poseidon2/ (thin wrapper around openvm-poseidon2-air)
Dep:   openvm-poseidon2-air (direct dependency)
```

Replace the 33-column boolean-only chip with `openvm-poseidon2-air`:

- **Import directly**: `Poseidon2Air<BabyBearParameters>` from `openvm-poseidon2-air`
- **Columns**: ~157 (WIDTH=16, SBOX_REGISTERS=0, 4+4 full rounds, 13 partial rounds)
- **All constraint enforcement comes from the dependency** — S-box x^7, external/internal MDS, round constants
- Our wrapper: register as a chip in `MultiStarkKeygenBuilder`, wire Poseidon2 bus interactions
- Trace generation: use `openvm-poseidon2-air`'s trace gen or adapt our `poseidon2_compress()` output

**Tests**:
- Permutation output matches `p3_poseidon2::Permutation::permute()`
- STARK prove/verify with random inputs
- Wrong output trace rejected

#### 1.2 — Keccak AIR (Use p3-keccak-air directly)

```
Files: chips/keccak/mod.rs (refactor), circuits/leaf/trace_builder.rs
Ref:   p3-keccak-air (2633 cols, already in deps)
```

Replace our 5-column sponge overlay with `p3_keccak_air::KeccakAir`:

- Register `KeccakAir` as a separate chip via `MultiStarkKeygenBuilder`
- Trace generation: Pass `Vec<[u64; 25]>` (permutation inputs) to `p3_keccak_air::generate_trace_rows()`
- Keep sponge overlay (5 cols) as metadata chip for hash_id/perm_idx tracking
- Wire sponge ↔ KeccakAir via KECCAK bus (Stage 2)

With multi-AIR, Keccak's 2633 columns are in their own trace — no composition bloat.

**Tests**:
- Single hash: prove/verify
- Multi-block hash: prove/verify
- Wrong state trace rejected

#### 1.3 — ECDSA/Secp256k1 AIR (Arithmetic Constraints) — WRITE, using `openvm-circuit-primitives`

```
Files: chips/ecdsa/air.rs, chips/secp256k1/air.rs
Deps:  openvm-circuit-primitives → OverflowInt, CheckCarryModToZeroSubAir (for field ops)
Ref:   SP1 secp256k1 precompile, OpenVM ecc extension (weierstrass_chip/ formulas)
```

**Secp256k1 chip**: Add EC geometric constraints (currently boolean-only):
- Point addition: `λ = (y₂ - y₁) · inv(x₂ - x₁)`, `x₃ = λ² - x₁ - x₂`, `y₃ = λ(x₁ - x₃) - y₁`
- Point doubling: `λ = 3x₁² · inv(2y₁)`, same x₃/y₃
- All mod p operations use `OverflowInt<T>` + `CheckCarryModToZeroSubAir` from `openvm-circuit-primitives`
- Point-on-curve check: `y² = x³ + 7 (mod p)`

**ECDSA chip**: Add signature verification constraints:
- `s · s_inv ≡ 1 (mod n)` → `CheckCarryModToZeroSubAir` (mod secp256k1 order)
- `u₁ = z · s_inv mod n`, `u₂ = r · s_inv mod n` → same
- `R = u₁·G + u₂·Q` → Secp256k1 bus
- `R.x mod n == r` → final equality

**Tests**:
- Valid signature proves/verifies
- Wrong message hash rejected
- Wrong public key rejected

#### 1.4 — RangeCheck AIR (LogUp Lookup) — USE `openvm-circuit-primitives`

```
Files: chips/range_check/ (replace with openvm wrapper)
Dep:   openvm-circuit-primitives → VariableRangeCheckerChip
```

Replace our 6-column RangeCheck chip with `openvm-circuit-primitives::var_range`:

- **Import directly**: `VariableRangeCheckerChip` — bus-based lookup range check
- Preprocessed table for byte range [0, 256), configurable max bits
- Consumers (NonNative carries, Keccak bytes, limbs) send to RANGE_CHECK bus automatically
- Also use `is_less_than` / `assert_less_than` SubAir for solvency (Stage 3)

**Tests**:
- Valid decomposition proves
- Out-of-range value rejected by LogUp

---

### Stage 2: Cross-Chip Bus Wiring

#### 2.1 — Define Bus Indices

```
Files: air/bus.rs (rewrite)
```

Replace current unused `BusId` enum with `openvm` bus indices:

```rust
pub const RANGE_CHECK_BUS: BusIndex = 0;
pub const KECCAK_BUS: BusIndex = 1;
pub const NONNATIVE_BUS: BusIndex = 2;
pub const POSEIDON2_BUS: BusIndex = 3;
pub const SECP256K1_BUS: BusIndex = 4;
```

#### 2.2 — Wire Bus Interactions

Add `push_interaction()` calls in each chip's `Rap::eval()`:

| Sender | Bus | Receiver | Message |
|--------|-----|----------|---------|
| NonNative (limbs) | RANGE_CHECK | RangeCheck | `[limb_value]` |
| Keccak sponge (state) | KECCAK | KeccakAir | `[u64_limbs × 25]` |
| ECDSA (mulmod args) | NONNATIVE | NonNative | `[a, b, modulus, result]` |
| ECDSA (msg hash) | POSEIDON2 | Poseidon2 | `[input_state]` |
| ECDSA (point ops) | SECP256K1 | Secp256k1 | `[P, Q, R]` |
| MPT (node hash) | KECCAK | KeccakAir | `[node_rlp → hash]` |
| Leaf witness (commits) | POSEIDON2 | Poseidon2 | `[tag, data → digest]` |

#### 2.3 — Public Input Binding

```
Files: circuits/leaf/air.rs (or new leaf_rap.rs)
```

Bind AIR trace values to public inputs using `AirBuilderWithPublicValues`:

```rust
// Poseidon2 output row for nullifier derivation → public_input.nullifier
builder.assert_eq(poseidon2_output[0..8], public_values.nullifier_limbs);

// Keccak output for address derivation → used in ECDSA message
// MPT root row → public_values.anchor_hash
// etc.
```

**Verification gate**: All chip constraints + bus interactions + public input bindings pass.

---

### Stage 3: MPT + Solvency

#### 3.1 — MPT Trace Builder (Real Trie Path)

```
Files: circuits/leaf/trace_builder.rs (build_mpt_nodes)
Ref:   chips/mpt/witness.rs (existing verify_mpt_proof logic)
```

Replace the placeholder (`expected_hash = computed_hash = anchor_hash`) with real trie decomposition:

1. Walk proof nodes from root to leaf
2. For each node: RLP decode → determine type (branch/extension/leaf)
3. `computed_hash = Keccak256(node_rlp)` → send to KECCAK bus
4. Extract child pointer → next row's `expected_hash`
5. At leaf: extract account RLP → decode (nonce, balance, storage_root, code_hash)

#### 3.2 — MPT AIR (Cross-Row Hash Chaining)

```
Files: chips/mpt/air.rs, chips/mpt/columns.rs
```

Add real constraints (currently only single-row hash equality):

- **Root binding**: `row[0].expected_hash == public_input.anchor_hash`
- **Hash chaining**: `row[N+1].expected_hash == row[N].child_hash`
- **Leaf termination**: last row `is_terminal == 1`
- **Key path**: `key_offset` increases correctly per node type
- **Keccak bus**: `computed_hash` verified via KECCAK bus interaction

New columns needed: account data (balance as 9 limbs, nonce as 3 limbs).

#### 3.3 — Solvency Constraint — USE `openvm-circuit-primitives` comparison

```
Files: circuits/leaf/air.rs (new eval_solvency section)
Deps:  openvm-circuit-primitives → assert_less_than SubAir, OverflowInt
Depends: MPT AIR (balance extraction), NonNative bus (U256 arithmetic)
```

Prove `balance >= value + gas_limit * gas_price`:

1. Extract `balance` from MPT leaf row (9 × 29-bit limbs)
2. Compute `gas_cost = gas_limit * gas_price` via `OverflowInt` multiplication + `CheckCarryModToZeroSubAir`
3. Compute `total_cost = value + gas_cost` via `OverflowInt` addition
4. Prove `balance >= total_cost` via `assert_less_than` SubAir from `openvm-circuit-primitives`
   - Decomposes `balance - total_cost` into range-checked limbs, sends to RANGE_CHECK bus

Balance stays private (not in public inputs). The STARK proves solvency
without revealing the balance.

---

### Stage 4: Dep Circuit + Integration

#### 4.1 — Dep Circuit Poseidon2 Constraint

```
Files: circuits/dep/air.rs
```

Currently only constrains hash-chain topology. Add:

- `parent = Poseidon2_compress(left, right)` via POSEIDON2 bus
- Leaf binding: `row[0].current == public_input.tx_commit`
- Root binding: `last_row.parent == public_input.ref_digest`

#### 4.2 — Admission Dep Proof Verification

```
Files: mempool/src/admission.rs
```

Add Step 6 to admission pipeline: verify dep proof for non-root transactions.

#### 4.3 — Client Account Proof Flow

```
Files: client/tx.rs, chain/src/lib.rs (trait), chain/src/mock.rs
```

- Extend `ChainProvider` trait: `fn get_account_proof(address, block_id) -> Vec<Vec<u8>>`
- `TxBuilder::with_chain_provider()` — fetches account proof during `build()`
- `MockChainProvider`: Return synthetic MPT proofs for testing

#### 4.4 — RethChainProvider Historical State + MPT Proof

```
Files: chain/src/reth.rs
```

- Historical state via `AccountsHistory` / `ChangeSet` tables
- MPT proof generation from reth's state trie
- Behind `reth` feature flag

---

### Stage 5: Tick Circuit (Recursive Aggregation)

#### 5.1 — TickCircuit Design

```
Files: New circuits/tick/ module
```

Aggregates N leaf/dep proofs into one recursive proof:
- Inner verifier circuit: verify STARK proof inside a STARK
- Public input: `batch_commit = Poseidon2(all_tx_commits)`
- Uses Plonky3 recursion or folding scheme

#### 5.2 — TickVerifier Implementation

```
Files: backend.rs (replace stub)
```

Full verification of recursive tick proofs.

---

## Dependency Graph

```
Stage 0: Foundation
  0.1 Pin p3 + add openvm-stark-backend
  0.2 Convert Air → Rap
  0.3 Replace p3_uni_stark → StarkEngine
  0.4 GP03 proof format
         │
         ├──────────────────────────┬────────────────────┐
         ▼                          ▼                    ▼
Stage 1: Chip AIR                Stage 2: Bus       Stage 3 (partial)
  1.1 Poseidon2 (157 cols)        2.1 Bus indices    3.1 MPT trace builder
  1.2 Keccak (p3-keccak-air)      2.2 Bus wiring     3.3 Solvency (after 3.2)
  1.3 ECDSA/Secp256k1             2.3 Public input
  1.4 RangeCheck LogUp            binding
         │                          │
         └────────────┬─────────────┘
                      ▼
              Stage 3: MPT + Solvency
                3.2 MPT AIR (needs Keccak bus)
                3.3 Solvency (needs NonNative bus + MPT)
                      │
                      ▼
              Stage 4: Integration
                4.1 Dep Poseidon2 constraint
                4.2 Admission dep verification
                4.3 Client account proof flow
                4.4 Reth historical state
                      │
                      ▼
              Stage 5: Tick Circuit
                5.1 TickCircuit design
                5.2 TickVerifier
```

**Critical path**: 0.1 → 0.2 → 0.3 → 1.4 → 2.2 → 3.2 → 3.3

---

## Column Budget (After Migration)

With multi-AIR, each chip has its **own trace** — no single-trace width limit.

| Chip | Columns | Rows/tx | Source |
|------|---------|---------|--------|
| **RangeCheck** | varies | ~2^16 (many lookups) | `openvm-circuit-primitives` (direct dep) |
| **KeccakAir** | **2633** | 24 × #perms | `p3-keccak-air` (direct dep) |
| Keccak sponge | 5 | #hashes | Our impl (overlay for hash_id tracking) |
| NonNative | 55 | #mulmods (~20) | Our impl + `openvm-circuit-primitives` carry SubAir |
| Secp256k1 | 67 | #EC_ops (~5) | Our impl + `openvm-circuit-primitives` bigint |
| ECDSA | 74 | 1 | Our impl + `openvm-circuit-primitives` bigint |
| MPT | ~100+ | #trie_nodes | Our impl |
| **Poseidon2** | **~157** | #perms (~15) | `openvm-poseidon2-air` (direct dep) |

With multi-AIR, each chip's trace height is independent. RangeCheck might need
2^16 rows while ECDSA needs 2^3 — no wasted padding.

---

## Proof Size Estimate

| Component | Size |
|-----------|------|
| GP03 header | ~16 bytes |
| Public values (58 × 4) | 232 bytes |
| Multi-AIR STARK proof | ~50-100 KB (FRI, 8 AIRs) |
| **Total** | **~50-100 KB** |

Current GP02 (single-AIR) is ~20-40 KB. Multi-AIR adds overhead from
multiple FRI commitments but gains efficiency from per-chip trace heights.

---

## Test Strategy

### Per-Stage Gates

Each stage must pass before the next begins:

| Stage | Gate Criteria |
|-------|--------------|
| 0 | All 389 existing tests pass with new engine |
| 1 | Each chip: standalone prove/verify test with full constraints |
| 2 | Cross-chip: bus interaction tests, wrong-chip-output rejection |
| 3 | MPT + solvency: real trie path prove/verify, insufficient balance rejected |
| 4 | E2E: client → prover → mempool → verifier full pipeline |
| 5 | Batch: N transactions aggregated and verified |

### New Test Categories

- **Soundness tests**: Tampered trace values must cause STARK verification failure
- **Bus balance tests**: Mismatched send/receive counts must fail LogUp
- **Cross-chip tests**: Wrong Keccak output in MPT must fail
- **Solvency rejection**: Insufficient balance must fail proof generation

---

## Risk Mitigation

| Risk | Mitigation |
|------|------------|
| p3 0.4.1 vs 0.4.2 API diff | Pin to =0.4.1; test early in Stage 0.1 |
| openvm-stark-backend API instability | Pin to tag `v1.3.0`; wrap in thin adapter layer |
| Proof size increase (multi-AIR) | Monitor; consider FRI parameter tuning |
| Keccak 2633 cols = slow proving | Multi-AIR means small trace height; profile |
| Migration breaks existing tests | Stage 0 gate: all 389 tests must pass |
| Poseidon2 round constants mismatch | Cross-validate with `primitives/poseidon2.rs` output |

---

## References

- [Plonky3 (p3-keccak-air, p3-poseidon2)](https://github.com/Plonky3/Plonky3)
- [OpenVM STARK Backend (LogUp, multi-AIR)](https://github.com/openvm-org/stark-backend)
- [OpenVM Poseidon2 AIR](https://github.com/openvm-org/openvm/tree/main/crates/circuits/poseidon2-air)
- [SP1 zkVM (chip patterns, ECDSA)](https://github.com/succinctlabs/sp1)
- [Awesome Plonky3 (ecosystem)](https://github.com/Plonky3/awesome-plonky3)
- [LogUp* paper (lookup arguments)](https://eprint.iacr.org/2025/946)
