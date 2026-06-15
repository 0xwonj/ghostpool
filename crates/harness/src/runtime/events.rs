//! Event-kind constants and field-name conventions for the runtime trace.
//!
//! Every runtime emitter, reducer, and test must reference these constants —
//! the trace is the single source of truth for metrics, so the schema lives
//! in exactly one place.
//!
//! # Field-name conventions
//!
//! - `wall_us`: operation wall-clock time in microseconds (fractional).
//!   Present on [`PREPARED`] (prepare incl. prove), [`ADMITTED`] /
//!   [`REJECTED`] (`pool.submit` duration), and [`OPENING_APPLIED`].
//! - `verify_us`: recorded leaf-verifier wall-clock time in microseconds for
//!   this submission. Present on [`ADMITTED`] / [`REJECTED`] only when the
//!   recording verifier observed a call for the submission.
//! - `rejection_code`: stable snake-case pool rejection code on [`REJECTED`].
//! - `boundary`: where in the admission pipeline a rejection happened —
//!   `pre-proof` | `proof-verification` | `post-proof-recheck` |
//!   `candidate-revalidation`. Present on [`REJECTED`].
//! - `path`: which nullifier-namespace path consumed the slot —
//!   `encrypted` | `plaintext-dleq`. Present on slot-consuming events:
//!   [`CONFIRMED_ARTIFACT`] and [`PLAINTEXT_CERTIFICATE_OBSERVED`].
//! - `certificate_verified`: `true` on [`PLAINTEXT_CERTIFICATE_OBSERVED`] —
//!   the chain plaintext adapter validated the DLEQ certificate against the
//!   signed transaction (the event is only emitted after verification
//!   succeeds; a failed verification aborts the run).
//! - `tx_signing_hash`: typed signing hash of the plaintext transaction
//!   recovered from its wire bytes. Present on
//!   [`PLAINTEXT_CERTIFICATE_OBSERVED`].
//! - `nullifier_confirmed`: observed on the plaintext-path
//!   [`CONFIRMED_ARTIFACT`] — the pool's confirmed store contains the
//!   nullifier after the chain event was applied.
//! - `encrypted_pending_removed`: observed on the plaintext-path
//!   [`CONFIRMED_ARTIFACT`] — the pending encrypted entry for the same slot
//!   nullifier is gone from the verified pool after the chain event.
//! - `candidate_wire_bytes`: canonical serialized builder-visible candidate
//!   size from `EncryptedInclusionCandidate::wire_size`. Present on
//!   [`CANDIDATE_SELECTED`].
//! - `nullifier`: slot nullifier index. [`EVICTED`] carries it as its only
//!   payload field.
//! - `empty`: `true` | `false` on [`BLOCK_PROJECTED`] — `true` only for
//!   filler blocks appended without a candidate-selection or confirmation
//!   step.
//! - `expired_unopened`: count of entries whose opening state moved to
//!   `ExpiredUnopened` while applying the chain event; carried as a summary
//!   field on [`BLOCK_PROJECTED`] and [`REORG_APPLIED`] (per-entry eviction
//!   removals are emitted as separate [`EVICTED`] events). The pool marks
//!   `ExpiredUnopened` and removes the entry in the same chain-event tick, so
//!   this summary field is the only per-event observation of the state; the
//!   opening reducer derives `expired_unopened_count` by summing it.
//! - `state`: snake-case §10.3 opening state name —
//!   `admitted_pre_decryption` | `opened_valid` |
//!   `opened_invalid_payload_commitment` | `opened_invalid_ciphertext` |
//!   `expired_unopened`. Present on [`OPENING_APPLIED`] (the
//!   `pool.apply_opening` outcome) and [`OPENING_STATE_OBSERVED`].
//! - `opening_adapter`: which opening adapter produced the outcome —
//!   `secp256k1-ecies` (the production ECIES adapter, real decryption with
//!   the recipient secret) | `abstract-no-binding` (the explicitly-labeled
//!   `EchoOpeningAdapter` modeling binding-weaker schemes such as threshold
//!   encryption, where admission cannot check payload binding). Present on
//!   [`OPENING_APPLIED`].
//! - `transcript_hash`: diagnostic fingerprint of the opening transcript,
//!   taken from the resulting `OpeningState` (every `apply_opening` outcome
//!   carries one). Present on [`OPENING_APPLIED`].

/// Submission intent observed, before any preparation (proving) begins.
pub const SUBMITTED: &str = "submitted";
/// Envelope prepared (witness + proof + encryption) for a submission.
pub const PREPARED: &str = "input_prepared";
/// Pool admitted the submission into the verified set.
pub const ADMITTED: &str = "admitted";
/// Pool rejected the submission.
pub const REJECTED: &str = "rejected";
/// Builder-visible candidate backlog observed at block-projection time.
pub const CANDIDATE_SNAPSHOT: &str = "candidate_snapshot";
/// Builder selected a candidate for inclusion in the next projected block.
pub const CANDIDATE_SELECTED: &str = "candidate_selected";
/// Transaction included in a projected block (tx_index + block_number).
pub const INCLUDED: &str = "included";
/// Confirmed-nullifier artifact delivered by a canonical chain event.
pub const CONFIRMED_ARTIFACT: &str = "confirmed_artifact";
/// Verified-pool entry evicted by a chain event (stale anchor freshness).
pub const EVICTED: &str = "evicted";
/// Canonical block projected onto the synthetic chain (empty or not).
pub const BLOCK_PROJECTED: &str = "block_projected";
/// Canonical reorg applied to the chain view and pool.
pub const REORG_APPLIED: &str = "reorg_applied";
/// Confirmed-store observation point (fields: `phase`, `tracked_count`,
/// `confirmed_count`); the retention reducer recomputes retained / pruned /
/// rolled-back counts from these observations.
pub const RETENTION_OBSERVED: &str = "retention_observed";
/// Plaintext-DLEQ certificate verified for a shared-namespace nullifier.
pub const PLAINTEXT_CERTIFICATE_OBSERVED: &str = "plaintext_certificate_observed";
/// `pool.apply_opening` outcome for one entry (§10.3 lifecycle states).
/// Fields: `state`, `nullifier`, `tx_commit`, `transcript_hash`, `wall_us`
/// (the `apply_opening` call duration), `opening_adapter`.
pub const OPENING_APPLIED: &str = "opening_applied";
/// Observed opening state of a still-unopened pool entry, recorded WITHOUT an
/// `apply_opening` call (always `state=admitted_pre_decryption` — the §10.3
/// initial state is implicit, so the runtime records it explicitly for the
/// entries it deliberately leaves unopened, immediately before the expiry
/// phase). Fields: `state`, `nullifier`, `tx_commit`, `pool_contains` (the
/// entry was still present in the verified pool at observation time).
pub const OPENING_STATE_OBSERVED: &str = "opening_state_observed";
