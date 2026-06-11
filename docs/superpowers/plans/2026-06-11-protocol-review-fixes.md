# Protocol Review Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement all review findings from the 2026-06-11 protocol review: in-circuit anchor-header binding, stale-entry eviction, live Reth height, DoS-claim rewrite, plus all minor fixes (EncryptionContext unification, pinned vectors, MPT fixtures, admission order, feature hygiene, zeroization, adversarial opening test, RPC body limit, spec normativity).

**Architecture:** The big change is M3: `LeafWitness` gains `anchor_header_rlp`; the statement asserts `keccak(header_rlp) == anchor.block_hash` and that decoded `number/state_root/base_fee` equal the public anchor fields, making the anchor tuple proof-internal. This ripples: statement → sp1-leaf-types (witness codec v2) → client (provider supplies header; fail-fast verification) → test fixtures everywhere (anchors must be real `alloy_consensus::Header` hashes) → new harness env. Everything else is local.

**Tech Stack:** Rust workspace; alloy-consensus/alloy-trie/alloy-rlp; k256; SP1 guest = shared `ghostpool-statement` crate.

**Constraints:**
- Do NOT commit (worktree has an unrelated uncommitted harness rewrite; user has not asked for commits).
- `LeafPublicInputs` schema must NOT change (no envelope/admission ripple). Only the witness changes.
- `statement_limits_hash` changes (new limit field) → manifest hash / protocol_hash change. Nothing is deployed; pinned commitment-suite vectors in `crates/commitments/src/tests.rs` use raw inputs and stay green. The SP1 guest ELF at `target/sp1/ghostpool-sp1-leaf` becomes stale → attempt rebuild; otherwise record in the task notes.
- Verify after each task: `cargo test -p <crate>`; at the end `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --all-targets`.

---

## Task 1 (M3a): Statement — anchor header witness

**Files:**
- Create: `crates/statement/src/header.rs`
- Modify: `crates/statement/src/witness.rs` (add field), `crates/statement/src/error.rs` (6 variants), `crates/statement/src/config.rs` (limit + encoding), `crates/statement/src/native.rs` (limit check + verify call), `crates/statement/src/lib.rs` (exports), `crates/statement/src/test_utils.rs` (header fixture helper), `crates/statement/src/tests.rs` (all anchors become real headers + negative tests)

- [ ] Add to `LeafWitness`: `pub anchor_header_rlp: Bytes` (after `account_proof`).
- [ ] New errors in `StatementError`: `AnchorHeaderHashMismatch`, `AnchorHeaderRlpInvalid`, `AnchorBlockNumberMismatch`, `AnchorStateRootMismatch`, `AnchorBaseFeeMissing`, `AnchorBaseFeeMismatch` (messages in kind).
- [ ] `StatementLimits` gains `max_anchor_header_bytes: usize` (default `4_096`); append `encode_u64` in `encode_statement_limits` (LAST, to keep a stable prefix order).
- [ ] `crates/statement/src/header.rs`:

```rust
use alloy_consensus::Header;
use alloy_primitives::{U256, keccak256};
use alloy_rlp::Decodable;
use ghostpool_primitives::LeafPublicInputs;

use crate::error::StatementError;

pub(crate) fn verify_anchor_header(
    header_rlp: &[u8],
    inputs: &LeafPublicInputs,
) -> Result<(), StatementError> {
    if keccak256(header_rlp) != inputs.anchor.block_hash {
        return Err(StatementError::AnchorHeaderHashMismatch);
    }
    let mut raw = header_rlp;
    let header = Header::decode(&mut raw).map_err(|_| StatementError::AnchorHeaderRlpInvalid)?;
    if !raw.is_empty() {
        return Err(StatementError::AnchorHeaderRlpInvalid);
    }
    if header.number != inputs.anchor.block_number {
        return Err(StatementError::AnchorBlockNumberMismatch);
    }
    if header.state_root != inputs.anchor.state_root {
        return Err(StatementError::AnchorStateRootMismatch);
    }
    let base_fee = header
        .base_fee_per_gas
        .ok_or(StatementError::AnchorBaseFeeMissing)?;
    if U256::from(base_fee) != inputs.anchor.base_fee_per_gas {
        return Err(StatementError::AnchorBaseFeeMismatch);
    }
    Ok(())
}
```

- [ ] In `native.rs::check`: limit check in `check_limits` (`anchor_header_rlp.len() > limits.max_anchor_header_bytes` → `LimitExceeded("anchor_header_rlp")`), and call `verify_anchor_header(&witness.anchor_header_rlp, inputs)?` immediately after `check_limits`.
- [ ] Test-fixture helper (test_utils, also used by client/prover/harness):

```rust
/// Build a consistent (anchor, header_rlp) pair for tests.
pub fn anchor_with_header(number: u64, state_root: B256, base_fee: u64) -> (ChainAnchor, Bytes) {
    let header = Header {
        number,
        state_root,
        base_fee_per_gas: Some(base_fee),
        ..Default::default()
    };
    let hash = header.hash_slow();
    let rlp = alloy_rlp::encode(&header);
    (
        ChainAnchor::new(hash, number, state_root, U256::from(base_fee)),
        Bytes::from(rlp),
    )
}
```

- [ ] TDD: first add negative tests (wrong hash / tampered rlp / wrong number / wrong state root / wrong base fee / missing base fee / oversized header) + update the existing positive fixture; run `cargo test -p ghostpool-statement` → fail; implement; pass.

## Task 2 (M3b): sp1-leaf-types witness codec v2

**Files:** `crates/prover-backends/sp1-leaf-types/src/lib.rs`

- [ ] Bump `SP1_LEAF_WITNESS_DOMAIN` to `b"ghostpool/sp1-leaf-witness/v2"`.
- [ ] Encode/decode `anchor_header_rlp` between account-proof nodes and signing scalar; decode with `read_bounded_bytes(limits.max_anchor_header_bytes, "anchor_header_rlp")`.
- [ ] Add `MAX_ANCHOR_HEADER_BYTES: usize = 4_096` decoder cap + entry in `validate_decoder_statement_limits` + term in `max_sp1_leaf_witness_size`.
- [ ] Tests: round-trip includes header bytes; v1-encoded witness (old domain) rejected with `DomainMismatch`.

## Task 3 (M3c): prover-backends fixtures + guest ELF

**Files:** `crates/prover-backends/src/test_utils.rs`, `crates/prover-backends/src/insecure.rs` (if it builds witnesses), guest unchanged (shared crate).

- [ ] Update witness fixtures to use `anchor_with_header`; `cargo test -p ghostpool-prover-backends`.
- [ ] Attempt guest rebuild: check `cargo prove --version`; if present run the repo's guest build path (see `crates/prover-backends/guests/sp1-leaf/`); else record "ELF stale, ignored SP1 production tests need rebuild" in final notes.

## Task 4 (M3d): client — header provisioning + fail-fast witness verification + transport check

**Files:** `crates/client/src/witness.rs`, `crates/client/src/prepare.rs`, `crates/client/src/error.rs`, `crates/statement/src/lib.rs` (+`account.rs` pub wrapper), callers of `StaticWitnessProvider`.

- [ ] `PrivateWitnessProvider` gains:

```rust
/// Fetch the RLP-encoded anchor block header for in-statement anchor binding.
async fn anchor_header(&self, request: &AnchorHeaderRequest) -> ClientResult<AnchorHeaderResponse>;

pub struct AnchorHeaderRequest { pub chain_id: u64, pub anchor: ChainAnchor }
pub struct AnchorHeaderResponse { pub header_rlp: bytes::Bytes, pub report: WitnessProviderReport }
```

- [ ] Implement for `StaticWitnessProvider` (constructor gains `header_rlp`), `ChainAccountWitnessProvider` (inspect its backing source; supply header from the chain side — the local mock chain must construct real `Header`s), `JsonRpcWitnessProvider` (`eth_getBlockByHash` → alloy rpc header → `.inner` consensus header → RLP; verify `keccak == anchor.block_hash` fail-closed).
- [ ] Expose `ghostpool_statement::verify_account_proof_witness(sender, &AccountProofWitness, state_root) -> Result<TrieAccount, StatementError>` (public wrapper over `account::verify_account_proof`).
- [ ] `prepare.rs`: after fetching witnesses and BEFORE proving: (1) verify header (`keccak(header_rlp) == anchor.block_hash`, decoded number/state_root/base_fee equal anchor fields — reuse statement's `verify_anchor_header` via a public wrapper `verify_anchor_header_witness`), (2) verify account proof against `anchor.state_root`. New `ClientError::WitnessVerification(&'static str)`. Put `anchor_header_rlp` into `LeafWitness`.
- [ ] Transport check (json-rpc feature): witness/chain JSON-RPC constructors reject non-HTTPS URLs unless host is loopback (`127.0.0.1`, `::1`, `localhost`); `new_allowing_insecure_transport` escape hatch. Tests for https-ok / http-loopback-ok / http-remote-err.
- [ ] Update client tests (use `anchor_with_header`), add fail-fast tests: bad header → `WitnessVerification` *before* prover runs (assert prover not called via counting prover); bad account witness likewise.

## Task 5 (M3e): harness + remaining workspace compile

**Files:** `crates/harness/src/execution/*.rs` (and any env/types building anchors), mempool/validator test fixtures only if they build `LeafWitness` (they don't — envelope-level only).

- [ ] Make the harness local-synthetic environment construct real headers (`Header { number, state_root, base_fee, .. } → hash_slow()`) so anchors verify; implement the new provider method where it implements `PrivateWitnessProvider`.
- [ ] `cargo check --workspace --all-targets` then `cargo test -p ghostpool-harness`.

## Task 6 (M2): stale-entry eviction wired into block lifecycle

**Files:** `crates/mempool/src/pool.rs`

- [ ] Private `fn evict_stale_entries(&self, current_height: u64)`: `min_height = current_height.saturating_sub(config.block_window)`; first `verified.expire_unopened_before(min_height, LifecycleStamp::at_block(current_height))`, then remove every entry with `anchor_block_number() < min_height` via `remove_entry_if_current`; `tracing::debug!` counts.
- [ ] Call at the end of `record_canonical_block` and `record_canonical_reorg` (after height update).
- [ ] TDD test `new_block_events_evict_stale_anchor_entries`: submit at height H (window W), apply NewBlock events to H+W+1, assert `pool_size() == 0`; plus test that a fresh entry survives.

## Task 7 (M4): Reth live height

**Files:** `crates/chain/src/ethereum/reth.rs`

- [ ] `current_height()` re-reads the canonical tip per call (`refresh_height()` storing into the atomic; on DB error fall back to last cached value). `finalized_height` uses the refreshed value.
- [ ] Extend `opens_minimal_reth_canonical_header_db`: after `open()`, write canonical block 8 in a second write tx; assert `provider.current_height() == 8` without reopening.
- [ ] Keep the validator `--reth-db` lifecycle fence (no change in validator main).

## Task 8 (m5+notes): admission order + dead variants + RPC body limit

**Files:** `crates/mempool/src/admission/mod.rs`, `crates/mempool/src/error.rs`, `crates/mempool/src/traits.rs`, `crates/validator/src/rpc.rs`, `crates/validator/src/config.rs`, `crates/validator/Cargo.toml`

- [ ] Reorder `process`: `check_size → check_domain → check_public_fee_sanity → check_ciphertext_commitment → check_tx_commitment → check_nullifier → check_freshness → check_public_anchor_fee_policy → verify_leaf` (metadata sanity before commitment hashing, spec §11 step order).
- [ ] Remove dead `Error::DuplicateTransaction` + `RejectionCode::DuplicateTransaction` (fix any exhaustive matches).
- [ ] Fix `TransactionOrigin::Local` doc comment to match behavior (origin currently does not affect eviction).
- [ ] `RpcConfig` gains `max_body_bytes: usize` (default `262_144`); router gets `axum::extract::DefaultBodyLimit::max(max_body_bytes)`; drop unused `tower-http` dep (or use it for the limit); document `max_connections` as currently advisory or wire `tower::limit::ConcurrencyLimitLayer` if cheap.

## Task 9 (m1): EncryptionContext single source of truth

**Files:** `crates/primitives/src/envelope.rs`, `crates/commitments/src/keccak.rs`, `crates/crypto/src/encryption_binding.rs`

- [ ] Move the §7.4 context encoding into primitives:

```rust
pub const DOMAIN_ENCRYPTION_BINDING_CONTEXT: &[u8] = b"ghostpool/encryption-binding/v1";

impl EncryptionBindingContext<'_> {
    /// Canonical spec §7.4 EncryptionContext bytes (domain-prefixed), shared by
    /// the ciphertext commitment and the ECIES binding AAD/KDF transcript.
    pub fn encode_canonical(&self, out: &mut Vec<u8>) {
        encode_bytes(out, DOMAIN_ENCRYPTION_BINDING_CONTEXT);
        self.encode(out);
    }
}
```

- [ ] `keccak.rs::encode_encryption_context` constructs `EncryptionBindingContext` from `CiphertextCommitmentInput` and calls `encode_canonical` (byte-identical: existing pinned ciphertext-commitment vectors MUST stay green — this is the regression guard). Re-export `DOMAIN_ENCRYPTION_BINDING` from primitives const.
- [ ] `encryption_binding.rs::encryption_aad` uses `context.encode_canonical(&mut out)` instead of `context.encode(...)` (AAD now embeds the spec domain string; round-trip + statement ECIES tests recompute both sides).

## Task 10 (m2): pinned golden vectors for DLEQ + slot encoding

**Files:** `crates/crypto/src/dleq.rs` (tests), `crates/crypto/src/nullifier.rs` (tests)

- [ ] `dleq_certificate_matches_pinned_vector`: fixed sk/slot/tx fields + `prove_dleq_with_nonce` deterministic nonce; assert exact hex of `c` and `z` (generate once, pin literal).
- [ ] `slot_encoding_matches_pinned_vector`: fixed `SlotId`; assert exact hex of `encode_slot` output.

## Task 11 (m3): MPT structural fixtures

**Files:** `crates/statement/src/account.rs` (cfg(test) module)

- [ ] Multi-leaf trie (≥4 accounts with keys forcing branch+extension) → membership proof verifies and returns the right account.
- [ ] Absence proof: retained proof for a non-member key with `account_rlp: None` → `TrieAccount::default()`.
- [ ] Tampered node byte → `AccountProofInvalid`.

## Task 12 (m7+m8): feature hygiene + zeroization

**Files:** `crates/verifier-backends/src/lib.rs`, `crates/verifier-backends/Cargo.toml`, `crates/crypto/src/encryption_binding.rs`, `crates/crypto/src/nullifier.rs`, `crates/prover-backends/sp1-leaf-types/src/lib.rs` (+ callers)

- [ ] verifier-backends: gate fixture module on `#[cfg(any(feature = "insecure", test))]` only; `test-utils = ["insecure"]` in Cargo.toml so downstream inclusion is explicit in the feature graph.
- [ ] crypto: `encryption_key`/`decryption_key`/`ecdh_x_coordinate` return `Zeroizing<[u8; 32]>`; `SigningScalar::to_bytes` returns `Zeroizing<[u8; 32]>`; fix all callers.
- [ ] sp1-leaf-types: `encode_sp1_leaf_witness`/`encode_sp1_leaf_guest_input` return `Zeroizing<Vec<u8>>`; fix host prover + tests.

## Task 13 (m9): adversarial real-ECIES opening test

**Files:** `crates/opening/src/adapter.rs` (tests)

- [ ] Test `real_ecies_open_detects_payload_commitment_mismatch`: context binds `payload_commitment = commit(A)`; `ecies_encrypt(payload B)` under that context (AEAD will authenticate); `open_and_authenticate` via `Secp256k1EciesOpeningAdapter` → `OpeningState::OpenedInvalidPayloadCommitment` (proves the recheck, not the AAD, catches it).

## Task 14 (M1+m4+m6+docs): spec + docs alignment

**Files:** `docs/protocol-spec.md`, `docs/protocol-correctness-closure.md`, `README.md`, `docs/harness-runtime-implementation-plan.md`

- [ ] §9.2: add `anchor_header_witness` to the witness list. New §9.4-adjacent "Anchor header checks" text: proof asserts `keccak(header_rlp) == anchor_block_hash` and `header.{number, state_root, base_fee} == anchor fields`; §9.7 rewritten: in-proof header binding + validator still enforces canonicality/freshness/admission-time base-fee policy (defense in depth).
- [ ] §14 row 6 ("DoS work bounded"): trusted component → "admission check ordering, bounded per-envelope verification cost, per-slot nullifier admission bound"; remove "local rate limits". New short §14.1 "DoS and attribution" paragraph: sender privacy removes account-level attribution; admitted-state occupancy is bounded by funded-account slots × one pending entry × freshness window (eviction); unattributable transport flooding is out of scope and delegated to standard transport defenses.
- [ ] §11: metadata checks before commitment checks (match code); clarify `public_meta_commitment` is recomputed (not an envelope field).
- [ ] §7/§8: make `nullifier_index` derivation normative (`keccak("ghostpool/nullifier-index/v1" || u32_be_len || SEC1(Gamma))`); document leaf-input schema/value domains.
- [ ] §15: note `hardware`/proving-environment recorded in run evidence (`docs/evidence-contract.md`), manifest records the rest; document that `proof_binding_hash` = protocol manifest hash (excludes verifier identity / security profile) and why.
- [ ] §13.2/§13.3: note pending entries removed at confirmation are not restored on revert (intentional, resubmission); document stale-entry eviction at the freshness boundary.
- [ ] protocol-correctness-closure.md: drop stale `PayloadOpeningMismatch` row; add anchor-header rows.
- [ ] README: crates/crypto description includes the ECIES binding suite.
- [ ] harness-runtime-implementation-plan.md Phase 3: add the §10.3 valid-proof/bad-ciphertext workload as a required trace row.

## Task 15: full verification

- [ ] `cargo fmt --all`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace --all-targets`
- [ ] Feature-sensitive: `cargo check -p ghostpool-verifier-backends --features sp1,risc0,native-reference`; `cargo check -p ghostpool-chain --features reth`; `cargo test -p ghostpool-chain --features reth`; `cargo check -p ghostpool-client --features json-rpc`
- [ ] Report: what changed per finding, guest-ELF rebuild status, suggested commit split.
