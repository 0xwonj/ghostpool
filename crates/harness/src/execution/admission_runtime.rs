use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_consensus::{TxEip1559, transaction::RlpEcdsaDecodableTx};
use alloy_primitives::{Address, B256, U256};
use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_chain::ethereum::{
    LocalSyntheticAccount, LocalSyntheticAccountTransition, LocalSyntheticBlockProjection,
    LocalSyntheticChainProvider, LocalSyntheticIncludedCandidate, LocalSyntheticProjectionMode,
    LocalSyntheticSnapshotBuilder, PlaintextVerificationContext, verify_plaintext_dleq_inclusion,
};
use ghostpool_chain::{
    AnchorPolicy, BlockId, BlockInfo, ChainAnchorProvider, ChainEvent, ChainView, NewBlockEvent,
    ReorgEvent, StateProvider,
};
use ghostpool_client::{
    ChainAccountWitnessProvider, ClientConfig, GhostPoolClient, InMemorySignerWitnessProvider,
    PrepareEncryptedTransactionRequest, Secp256k1EciesEncryptionAdapter, SignedEip1559TxBuilder,
};
use ghostpool_commitments::{
    CiphertextCommitmentInput, CommitmentSuite, TxCommitInput, resolve_commitment_suite,
};
use ghostpool_crypto::{
    SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID, SigningScalar, SlotId,
    prove_dleq_with_nonce, resolve_nullifier_h2c_suite,
};
use ghostpool_mempool::{
    ChainEventOutcome, GhostPool, NullifierChecker, PoolConfig, SubmitResult, TransactionOrigin,
};
use ghostpool_opening::{
    DecryptionTranscript, EchoOpeningAdapter, OpeningAdapter, OpeningState,
    Secp256k1EciesOpeningAdapter,
};
use ghostpool_primitives::{
    CanonicalEncode, ChainAnchor, CiphertextCommitment, ConfirmedNullifierArtifact, DomainBinding,
    EncryptionHeader, LeafProof, NullifierIndex, PlaintextDleqCertificateArtifact,
    PlaintextDleqCertificateInput, PublicMeta, TxCommit, TxEnvelope, TxEnvelopeBuilder,
};
use ghostpool_proof_types::ProofBackendManifest;
use ghostpool_prover::LeafProver;
use ghostpool_verifier::{LeafVerifier, ProofReport, VerifyResult};
use rand_core::{CryptoRng, RngCore};

use crate::error::{HarnessError, HarnessResult};
use crate::execution::ExecutionOutput;
use crate::params;
use crate::plan::RunPlan;
use crate::proof::RuntimeProver;
use crate::reduce::{self, ReduceContext};
use crate::runtime::events;
use crate::runtime::trace::{EventRef, RuntimeTrace, fields};

const EVIDENCE_KIND: &str = "local-synthetic-runtime";
const DEFAULT_NONCE: u64 = 7;
const DEFAULT_BALANCE: u64 = 1_000_000_000;
/// EIP-2718 type byte for EIP-1559 transactions (plaintext-DLEQ path).
const EIP1559_TX_TYPE: u8 = 0x02;

/// Rejection classes the invalid-mix runtime can synthesize, in the
/// deterministic round-robin order the `mixed` class draws from. The order is
/// part of the trace contract: identical configs replay identical schedules.
const INVALID_MIX_CLASSES: [&str; 8] = [
    "malformed-envelope",
    "invalid-proof",
    "duplicate-resubmission",
    "stale-anchor",
    "confirmed-nullifier-resubmission",
    "underpriced-public-meta",
    "insufficient-replacement-bump",
    "equivocation-replacement",
];

pub fn execute(run: &RunPlan) -> HarnessResult<ExecutionOutput> {
    validate_run_shape(run)?;
    let executor = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|err| HarnessError::Runtime(format!("failed to create async runtime: {err}")))?;
    let (trace, dimensions) = executor.block_on(async {
        let mut runtime = AdmissionRuntime::new(run).await?;
        runtime.run().await?;
        let dimensions = runtime.base_dimensions();
        Ok::<_, HarnessError>((runtime.trace, dimensions))
    })?;

    let ctx = ReduceContext {
        run_id: &run.run_id,
        dimensions: &dimensions,
        observed_blocks: reduce::observed_blocks(&trace),
    };
    let mut metrics = match run.workload.kind.as_str() {
        "steady-arrivals" => reduce::admission_load_metrics(&trace, &ctx)?,
        "invalid-mix" => reduce::invalid_workload_metrics(&trace, &ctx)?,
        // Duplicate-slot runs always emit namespace observations: an
        // encrypted-only run reduces to namespace_paths_observed = 1.0 as an
        // OBSERVED value, not a constant.
        "duplicate-slot" => {
            let mut metrics = reduce::nullifier_conflict_metrics(&trace, &ctx)?;
            metrics.extend(reduce::namespace_metrics(&trace, &ctx)?);
            metrics
        }
        "retention-trace" => reduce::retention_metrics(&trace, &ctx)?,
        "opening-lifecycle" => reduce::opening_metrics(&trace, &ctx)?,
        other => {
            return Err(HarnessError::UnsupportedRun(format!(
                "{} uses unsupported admission-runtime workload `{other}`",
                run.run_id
            )));
        }
    };
    if has_measurement(run, "bandwidth-overhead") {
        metrics.extend(reduce::bandwidth_metrics(&trace, &ctx)?);
    }

    Ok(ExecutionOutput {
        metrics,
        trace: Some(trace),
    })
}

fn validate_run_shape(run: &RunPlan) -> HarnessResult<()> {
    expect_kind("environment", &run.environment.kind, "local-synthetic", run)?;
    expect_kind("input", &run.input.kind, "generated-eip1559", run)?;
    expect_kind("path", &run.path.kind, "admission-runtime", run)?;
    expect_supported_kind(
        "proof",
        &run.proof.kind,
        &["insecure-native", "sp1-compressed", "sp1-groth16"],
        run,
    )?;
    expect_kind("verifier", &run.verifier.kind, "matching", run)?;
    if let Some(workers) = params::optional_u64(&run.verifier.params, "workers")?
        && workers != 1
    {
        return Err(HarnessError::UnsupportedRun(format!(
            "{} sets verifier workers={workers}; the admission runtime is single-threaded \
             by design; worker sweeps belong to proof-corpus-runtime",
            run.run_id
        )));
    }
    expect_kind("builder", &run.builder.kind, "local-builder", run)?;
    match run.workload.kind.as_str() {
        "steady-arrivals" => require_measurement(run, "admission-load")?,
        "invalid-mix" => {
            require_measurement(run, "invalid-workload")?;
            validate_rejection_class(run)?;
        }
        "duplicate-slot" => require_measurement(run, "nullifier-conflict")?,
        "retention-trace" => require_measurement(run, "retention-reorg")?,
        "opening-lifecycle" => require_measurement(run, "opening-lifecycle")?,
        other => {
            return Err(HarnessError::UnsupportedRun(format!(
                "{} uses unsupported workload `{other}` for admission-runtime",
                run.run_id
            )));
        }
    }

    Ok(())
}

/// Fail invalid-mix plans early on unknown class labels. `mixed` rotates
/// through [`INVALID_MIX_CLASSES`]; `none` is the collapsed zero-fraction
/// baseline label assigned at plan expansion.
fn validate_rejection_class(run: &RunPlan) -> HarnessResult<()> {
    let Some(class) = params::optional_string(&run.workload.params, "rejection_class")? else {
        return Ok(());
    };
    if class == "mixed" || class == "none" || INVALID_MIX_CLASSES.contains(&class.as_str()) {
        return Ok(());
    }
    Err(HarnessError::UnsupportedRun(format!(
        "{} uses unsupported rejection_class `{class}`; supported: {}, mixed",
        run.run_id,
        INVALID_MIX_CLASSES.join(", ")
    )))
}

fn require_measurement(run: &RunPlan, measurement: &str) -> HarnessResult<()> {
    if run
        .measurements
        .iter()
        .any(|candidate| candidate.kind == measurement)
    {
        return Ok(());
    }
    Err(HarnessError::UnsupportedRun(format!(
        "{} requires {measurement} measurement",
        run.run_id
    )))
}

fn has_measurement(run: &RunPlan, measurement: &str) -> bool {
    run.measurements
        .iter()
        .any(|candidate| candidate.kind == measurement)
}

fn expect_kind(component: &str, actual: &str, expected: &str, run: &RunPlan) -> HarnessResult<()> {
    if actual == expected {
        return Ok(());
    }
    Err(HarnessError::UnsupportedRun(format!(
        "{} uses unsupported {component} `{actual}` for admission-runtime; expected `{expected}`",
        run.run_id
    )))
}

fn expect_supported_kind(
    component: &str,
    actual: &str,
    supported: &[&str],
    run: &RunPlan,
) -> HarnessResult<()> {
    if supported.contains(&actual) {
        return Ok(());
    }
    Err(HarnessError::UnsupportedRun(format!(
        "{} uses unsupported {component} `{actual}` for admission-runtime; expected one of {}",
        run.run_id,
        supported.join(", ")
    )))
}

/// One verified plaintext-DLEQ slot consumption, with the client-side
/// certificate proving cost and the validator-side verification cost.
struct PlaintextDleqObservation {
    artifact: ConfirmedNullifierArtifact,
    tx_signing_hash: B256,
    prove_wall: Duration,
    verify_wall: Duration,
}

struct AdmissionRuntime<'a> {
    run: &'a RunPlan,
    domain: DomainBinding,
    chain: Arc<LocalSyntheticChainProvider>,
    chain_view: Arc<ChainView>,
    pool: Arc<GhostPool>,
    prover: RuntimeProver,
    verifier: Arc<RecordingVerifier>,
    users: Vec<RuntimeUser>,
    trace: RuntimeTrace,
    projection_records: HashMap<CandidateKey, ProjectionRecord>,
    projected_events: Vec<NewBlockEvent>,
    /// Inclusion progress for `project_until_included` control flow; the
    /// authoritative record is the `included` trace events.
    included_tx_indices: BTreeSet<u64>,
    next_user_index: usize,
    next_tx_index: u64,
}

impl<'a> AdmissionRuntime<'a> {
    async fn new(run: &'a RunPlan) -> HarnessResult<Self> {
        let domain = DomainBinding::local();
        let required_users = required_user_count(run)?;
        let configured_users = params::optional_u64(&run.environment.params, "users")?;
        let user_count = configured_users.unwrap_or(required_users.max(1));
        if user_count < required_users {
            return Err(HarnessError::InvalidPlan(format!(
                "{} needs at least {required_users} generated users for this runtime workload",
                run.run_id
            )));
        }

        let users = generated_users(user_count)?;
        let history_depth = params::optional_u64(&run.environment.params, "history_depth")?
            .unwrap_or_else(|| pool_block_window(run).unwrap_or(64));
        let mut builder =
            LocalSyntheticSnapshotBuilder::new(domain.chain_id).history_depth(history_depth);
        for user in &users {
            builder = builder.add_account(LocalSyntheticAccount::eoa(
                user.address,
                DEFAULT_NONCE,
                U256::from(DEFAULT_BALANCE),
            ));
        }
        let chain = LocalSyntheticChainProvider::new(map_runtime("build synthetic chain", || {
            builder.build()
        })?);
        let chain_view = Arc::new(ChainView::new());
        let initial_event =
            ChainEvent::NewBlock(NewBlockEvent::empty(chain.current_snapshot().block.clone()));
        map_runtime("observe initial block", || {
            chain_view.apply_event(&initial_event)
        })?;

        let proof_stack = crate::proof::build(run, &domain).await?;
        let prover = proof_stack.prover;
        let verifier = Arc::new(RecordingVerifier::new(proof_stack.verifier));
        let pool_config = pool_config(run)?;
        let pool = Arc::new(map_runtime("create ghostpool", || {
            GhostPool::new(
                pool_config,
                domain.clone(),
                chain_view.clone(),
                verifier.clone(),
            )
        })?);

        let mut runtime = Self {
            run,
            domain,
            chain,
            chain_view,
            pool,
            prover,
            verifier,
            users,
            trace: RuntimeTrace::new(&run.run_id, EVIDENCE_KIND),
            projection_records: HashMap::new(),
            projected_events: Vec::new(),
            included_tx_indices: BTreeSet::new(),
            next_user_index: 0,
            next_tx_index: 0,
        };
        runtime.apply_pool_event("apply initial block to pool", &initial_event)?;
        Ok(runtime)
    }

    async fn run(&mut self) -> HarnessResult<()> {
        match self.run.workload.kind.as_str() {
            "steady-arrivals" => self.run_steady_arrivals().await,
            "invalid-mix" => self.run_invalid_mix().await,
            "duplicate-slot" => self.run_duplicate_slots().await,
            "retention-trace" => self.run_retention_trace().await,
            "opening-lifecycle" => self.run_opening_lifecycle().await,
            other => Err(HarnessError::UnsupportedRun(format!(
                "{} uses unsupported admission-runtime workload `{other}`",
                self.run.run_id
            ))),
        }
    }

    async fn run_steady_arrivals(&mut self) -> HarnessResult<()> {
        let duration_blocks = workload_u64(self.run, "duration_blocks", 1)?;
        let arrival_rate = workload_u64(self.run, "arrival_rate", 1)?;

        for _ in 0..duration_blocks {
            for _ in 0..arrival_rate {
                self.submit_next_valid().await?;
            }
            self.project_next_block()?;
        }

        Ok(())
    }

    async fn run_invalid_mix(&mut self) -> HarnessResult<()> {
        let total_transactions = workload_u64(self.run, "total_transactions", 1)?;
        let invalid_fraction =
            params::optional_f64(&self.run.workload.params, "invalid_fraction")?.unwrap_or(0.0);
        if !(0.0..=1.0).contains(&invalid_fraction) {
            return Err(HarnessError::InvalidPlan(
                "`invalid_fraction` must be between 0 and 1".into(),
            ));
        }
        let rejection_class =
            params::required_string(&self.run.workload.params, "rejection_class", "invalid-mix")?;
        let invalid_target = (total_transactions as f64 * invalid_fraction).round() as u64;
        if rejection_class == "none" && invalid_target > 0 {
            return Err(HarnessError::InvalidPlan(format!(
                "{} sets rejection_class `none` with a non-zero invalid_fraction",
                self.run.run_id
            )));
        }
        let arrival_rate = workload_u64(self.run, "arrival_rate", 32)?.max(1);
        let mut invalid_emitted = 0_u64;
        let mut submitted_in_block = 0_u64;

        for logical_index in 0..total_transactions {
            let should_emit_invalid = invalid_emitted < invalid_target
                && (invalid_emitted + 1) * total_transactions
                    <= (logical_index + 1) * invalid_target;
            if should_emit_invalid {
                // `mixed` draws every supported class round-robin in the
                // deterministic INVALID_MIX_CLASSES order.
                let class = if rejection_class == "mixed" {
                    INVALID_MIX_CLASSES[invalid_emitted as usize % INVALID_MIX_CLASSES.len()]
                } else {
                    rejection_class.as_str()
                };
                self.submit_next_invalid(class).await?;
                invalid_emitted += 1;
            } else {
                self.submit_next_valid().await?;
            }

            submitted_in_block += 1;
            if submitted_in_block >= arrival_rate {
                self.project_next_block()?;
                submitted_in_block = 0;
            }
        }

        if submitted_in_block > 0 {
            self.project_next_block()?;
        }

        Ok(())
    }

    async fn run_duplicate_slots(&mut self) -> HarnessResult<()> {
        let slots = workload_u64(self.run, "slots", 1)?;
        let attempts_per_slot = workload_u64(self.run, "attempts_per_slot", 2)?.max(1);
        // The first `include_plaintext_compatible` slots (capped at `slots`)
        // are consumed through the plaintext-DLEQ namespace path; the
        // remaining slots run the encrypted duplicate-attempt path unchanged.
        let plaintext_slots =
            params::optional_u64(&self.run.workload.params, "include_plaintext_compatible")?
                .unwrap_or(0)
                .min(slots);

        for _ in 0..plaintext_slots {
            self.submit_plaintext_compatible_slot().await?;
        }
        for _ in plaintext_slots..slots {
            self.submit_duplicate_slot(attempts_per_slot).await?;
            self.project_next_block()?;
        }

        Ok(())
    }

    async fn run_retention_trace(&mut self) -> HarnessResult<()> {
        let initial_pool = workload_u64(self.run, "initial_pool", 1)?;
        let duration_blocks = workload_u64(self.run, "duration_blocks", 1)?;
        let reorg_depth = workload_u64(self.run, "reorg_depth", 1)?;

        let retention_start_tx = self.next_tx_index;
        let mut retained_nullifiers = Vec::with_capacity(initial_pool as usize);
        for _ in 0..initial_pool {
            retained_nullifiers.push(self.submit_next_valid().await?);
        }
        self.project_until_included(retention_start_tx, initial_pool as usize)?;
        self.observe_confirmed("initial-confirmation", &retained_nullifiers);

        for _ in 0..duration_blocks {
            self.append_empty_block_event()?;
        }
        self.observe_confirmed("post-prune", &retained_nullifiers);

        let reorg_start_tx = self.next_tx_index;
        let projected_start = self.projected_events.len();
        let mut reorg_nullifiers = Vec::with_capacity(reorg_depth as usize);
        for _ in 0..reorg_depth {
            reorg_nullifiers.push(self.submit_next_valid().await?);
        }
        self.project_until_included(reorg_start_tx, reorg_depth as usize)?;
        let removed = self.projected_events[projected_start..]
            .iter()
            .filter(|event| !event.confirmed_nullifier_artifacts.is_empty())
            .cloned()
            .collect::<Vec<_>>();
        self.apply_reorg_removing(removed)?;
        self.observe_confirmed("post-reorg", &reorg_nullifiers);

        Ok(())
    }

    /// Exercise the full §10.3 opening state machine through
    /// `pool.apply_opening` (headline contribution 3): admit `entries` valid
    /// envelopes, then partition them deterministically (`index % 4`) across
    /// the four exercised outcomes:
    ///
    /// - `opened_valid`: real `Secp256k1EciesOpeningAdapter` holding the
    ///   recipient secret + the envelope's real encryption transcript.
    /// - `opened_invalid_ciphertext`: same real adapter, tampered transcript
    ///   bytes.
    /// - `opened_invalid_payload_commitment`: explicitly-labeled abstract
    ///   no-binding adapter (`EchoOpeningAdapter`) with payload bytes that
    ///   differ from the committed payload. The production ECIES in-statement
    ///   binding excludes this state by construction (valid proof ⇒ the
    ///   ciphertext binds the committed payload), so this row demonstrates
    ///   the detection machinery for binding-weaker schemes (e.g. threshold
    ///   encryption) — the report states that claim boundary.
    /// - `expired_unopened`: left unopened; the expiry phase advances empty
    ///   blocks past the pool freshness window and the pool marks + removes
    ///   the entry in the same chain-event tick, observed via the
    ///   `ChainEventOutcome.expired_unopened` count (`expired_unopened`
    ///   summary field on `block_projected`) plus the `evicted` events.
    ///
    /// The §10.3 initial state `admitted_pre_decryption` is implicit for
    /// every admitted entry; the runtime records it explicitly for the
    /// expiry-group entries (one `opening_state_observed` event each) right
    /// before the expiry phase.
    async fn run_opening_lifecycle(&mut self) -> HarnessResult<()> {
        let entries = workload_u64(self.run, "entries", 8)?;
        if entries < 4 {
            return Err(HarnessError::InvalidPlan(format!(
                "{} needs `entries` >= 4 so every exercised opening state gets at least one entry",
                self.run.run_id
            )));
        }

        let mut targets = Vec::with_capacity(entries as usize);
        for _ in 0..entries {
            let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
            self.emit_submitted(
                tx_index,
                &user,
                anchor.block_number,
                nonce,
                TxClass::Valid,
                None,
            );
            let prepared = self
                .prepare_envelope_traced(&user, anchor, nonce, tx_index)
                .await?;
            let target = OpeningTarget {
                tx_index,
                user_index: user.index,
                nullifier: prepared.envelope.nullifier(),
                tx_commit: prepared.envelope.tx_commit(),
                encryption_header: prepared.envelope.encryption_header().clone(),
            };
            self.submit_prepared(PreparedSubmission {
                tx_index,
                user,
                nonce,
                prepared,
                class: TxClass::Valid,
                rejection_class: None,
            })
            .await?;
            if !self.pool.pool_contains(&target.nullifier) {
                return Err(HarnessError::Runtime(format!(
                    "opening-lifecycle entry {} was not admitted to the verified pool",
                    target.tx_index
                )));
            }
            targets.push(target);
        }

        let recipient_secret = signing_scalar(11)?;
        let ecies_adapter = Secp256k1EciesOpeningAdapter::new(recipient_secret);
        let mut expiry_group = Vec::new();
        for (index, target) in targets.into_iter().enumerate() {
            match index % 4 {
                // Real adapter + the envelope's real encryption transcript.
                0 => {
                    let transcript = DecryptionTranscript::new(
                        SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
                        target
                            .encryption_header
                            .public_encryption_transcript
                            .clone(),
                    );
                    self.apply_opening_traced(
                        &ecies_adapter,
                        &target,
                        &transcript,
                        "secp256k1-ecies",
                        "opened_valid",
                    )
                    .await?;
                }
                // Real adapter + tampered transcript bytes.
                1 => {
                    let mut tampered = target
                        .encryption_header
                        .public_encryption_transcript
                        .to_vec();
                    let last = tampered.len().checked_sub(1).ok_or_else(|| {
                        HarnessError::Runtime("cannot tamper an empty encryption transcript".into())
                    })?;
                    tampered[last] ^= 0xFF;
                    let transcript = DecryptionTranscript::new(
                        SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
                        tampered,
                    );
                    self.apply_opening_traced(
                        &ecies_adapter,
                        &target,
                        &transcript,
                        "secp256k1-ecies",
                        "opened_invalid_ciphertext",
                    )
                    .await?;
                }
                // Abstract no-binding adapter (D6): transcript bytes ARE the
                // decrypted payload and differ from the committed payload.
                2 => {
                    let transcript = DecryptionTranscript::new(
                        target.encryption_header.scheme_id,
                        Bytes::from_static(b"abstract-no-binding: payload differing from commit"),
                    );
                    self.apply_opening_traced(
                        &EchoOpeningAdapter,
                        &target,
                        &transcript,
                        "abstract-no-binding",
                        "opened_invalid_payload_commitment",
                    )
                    .await?;
                }
                // Left unopened for the expiry phase.
                _ => expiry_group.push(target),
            }
        }

        // Record the implicit initial state for the entries deliberately
        // left unopened, BEFORE the expiry phase consumes them.
        for target in &expiry_group {
            let pool_contains = self.pool.pool_contains(&target.nullifier);
            self.trace.push(
                events::OPENING_STATE_OBSERVED,
                self.event_ref(Some(target.tx_index), Some(target.user_index)),
                fields([
                    ("state", "admitted_pre_decryption".to_owned()),
                    ("nullifier", target.nullifier.to_string()),
                    ("tx_commit", target.tx_commit.to_string()),
                    ("pool_contains", pool_contains.to_string()),
                ]),
            );
        }

        // Expiry phase: advance empty blocks until every anchor leaves the
        // pool freshness window; the unopened entries move to
        // `ExpiredUnopened` and are removed in the same tick.
        let mut expired_total = 0_usize;
        for _ in 0..=pool_block_window(self.run)? {
            expired_total += self.append_empty_block_event()?.expired_unopened;
        }
        if expired_total != expiry_group.len() {
            return Err(HarnessError::Runtime(format!(
                "{} expected {} entries to expire unopened, observed {expired_total}",
                self.run.run_id,
                expiry_group.len()
            )));
        }

        Ok(())
    }

    /// Apply one opening through `pool.apply_opening`, assert the resulting
    /// §10.3 state matches `expected_state`, and record the outcome.
    async fn apply_opening_traced<A: OpeningAdapter + ?Sized>(
        &mut self,
        adapter: &A,
        target: &OpeningTarget,
        transcript: &DecryptionTranscript,
        opening_adapter: &str,
        expected_state: &str,
    ) -> HarnessResult<()> {
        let started = Instant::now();
        let state = self
            .pool
            .apply_opening(adapter, target.nullifier, target.tx_commit, transcript)
            .await
            .map_err(|err| {
                HarnessError::Runtime(format!("apply opening for tx {}: {err}", target.tx_index))
            })?;
        let wall = started.elapsed();
        let state_label = opening_state_label(&state);
        if state_label != expected_state {
            return Err(HarnessError::Runtime(format!(
                "{} opening for tx {} reached state `{state_label}`, expected `{expected_state}`",
                self.run.run_id, target.tx_index
            )));
        }
        let transcript_hash = opening_transcript_hash(&state).unwrap_or_else(|| transcript.hash());
        self.trace.push(
            events::OPENING_APPLIED,
            self.event_ref(Some(target.tx_index), Some(target.user_index)),
            fields([
                ("state", state_label.to_owned()),
                ("nullifier", target.nullifier.to_string()),
                ("tx_commit", target.tx_commit.to_string()),
                ("transcript_hash", transcript_hash.to_string()),
                ("wall_us", duration_us(wall)),
                ("opening_adapter", opening_adapter.to_owned()),
            ]),
        );
        Ok(())
    }

    /// Poll confirmed-store membership for the tracked nullifiers and record
    /// the observation in the trace; the retention reducer recomputes
    /// retained / pruned / rolled-back counts from these events.
    fn observe_confirmed(&mut self, phase: &str, nullifiers: &[NullifierIndex]) {
        let confirmed = nullifiers
            .iter()
            .filter(|nullifier| self.pool.is_confirmed(nullifier))
            .count();
        self.trace.push(
            events::RETENTION_OBSERVED,
            self.event_ref(None, None),
            fields([
                ("phase", phase.to_owned()),
                ("tracked_count", nullifiers.len().to_string()),
                ("confirmed_count", confirmed.to_string()),
            ]),
        );
    }

    async fn submit_next_valid(&mut self) -> HarnessResult<NullifierIndex> {
        let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
        self.emit_submitted(
            tx_index,
            &user,
            anchor.block_number,
            nonce,
            TxClass::Valid,
            None,
        );
        let prepared = self
            .prepare_envelope_traced(&user, anchor, nonce, tx_index)
            .await?;
        self.submit_prepared(PreparedSubmission {
            tx_index,
            user,
            nonce,
            prepared,
            class: TxClass::Valid,
            rejection_class: None,
        })
        .await
    }

    async fn submit_next_invalid(&mut self, rejection_class: &str) -> HarnessResult<()> {
        match rejection_class {
            "malformed-envelope" => {
                let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
                self.emit_submitted(
                    tx_index,
                    &user,
                    anchor.block_number,
                    nonce,
                    TxClass::Invalid,
                    Some(rejection_class),
                );
                let mut prepared = self
                    .prepare_envelope_traced(&user, anchor, nonce, tx_index)
                    .await?;
                prepared
                    .envelope
                    .set_ciphertext_commitment(CiphertextCommitment::from_raw(B256::repeat_byte(
                        0xE1,
                    )));
                self.submit_prepared(PreparedSubmission {
                    tx_index,
                    user,
                    nonce,
                    prepared,
                    class: TxClass::Invalid,
                    rejection_class: Some(rejection_class.to_owned()),
                })
                .await?;
                Ok(())
            }
            "invalid-proof" => {
                let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
                self.emit_submitted(
                    tx_index,
                    &user,
                    anchor.block_number,
                    nonce,
                    TxClass::Invalid,
                    Some(rejection_class),
                );
                let mut prepared = self
                    .prepare_envelope_traced(&user, anchor, nonce, tx_index)
                    .await?;
                prepared
                    .envelope
                    .set_leaf_proof(LeafProof::new(vec![0xDE; 32]));
                self.submit_prepared(PreparedSubmission {
                    tx_index,
                    user,
                    nonce,
                    prepared,
                    class: TxClass::Invalid,
                    rejection_class: Some(rejection_class.to_owned()),
                })
                .await?;
                Ok(())
            }
            // Clone resubmission: the byte-identical envelope re-enters the
            // pipeline and dies on the replacement-bump path (same fees never
            // satisfy min_price_bump), hence the label says "resubmission",
            // not "duplicate nullifier detection".
            "duplicate-resubmission" => {
                let (seed_tx_index, user, anchor, nonce) = self.next_submission_context()?;
                self.emit_submitted(
                    seed_tx_index,
                    &user,
                    anchor.block_number,
                    nonce,
                    TxClass::Valid,
                    None,
                );
                let prepared = self
                    .prepare_envelope_traced(&user, anchor, nonce, seed_tx_index)
                    .await?;
                let duplicate = prepared.clone();
                self.submit_prepared(PreparedSubmission {
                    tx_index: seed_tx_index,
                    user: user.clone(),
                    nonce,
                    prepared,
                    class: TxClass::Valid,
                    rejection_class: None,
                })
                .await?;

                let duplicate_tx_index = self.next_tx_index;
                self.next_tx_index += 1;
                self.emit_submitted(
                    duplicate_tx_index,
                    &user,
                    duplicate.envelope.anchor_block_number(),
                    nonce,
                    TxClass::Invalid,
                    Some(rejection_class),
                );
                self.submit_prepared(PreparedSubmission {
                    tx_index: duplicate_tx_index,
                    user,
                    nonce,
                    prepared: duplicate,
                    class: TxClass::Invalid,
                    rejection_class: Some(rejection_class.to_owned()),
                })
                .await?;
                Ok(())
            }
            "stale-anchor" => {
                let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
                self.emit_submitted(
                    tx_index,
                    &user,
                    anchor.block_number,
                    nonce,
                    TxClass::Invalid,
                    Some(rejection_class),
                );
                let prepared = self
                    .prepare_envelope_traced(&user, anchor, nonce, tx_index)
                    .await?;
                // Drain pending candidates into a projected block before
                // fast-forwarding past the freshness window; otherwise the
                // empty-block flood evicts every pending valid entry and the
                // valid-latency measurement loses all of its samples.
                self.project_next_block()?;
                for _ in 0..=pool_block_window(self.run)? {
                    self.append_empty_block_event()?;
                }
                self.submit_prepared(PreparedSubmission {
                    tx_index,
                    user,
                    nonce,
                    prepared,
                    class: TxClass::Invalid,
                    rejection_class: Some(rejection_class.to_owned()),
                })
                .await?;
                Ok(())
            }
            "confirmed-nullifier-resubmission" => {
                let (seed_tx_index, user, anchor, nonce) = self.next_submission_context()?;
                self.emit_submitted(
                    seed_tx_index,
                    &user,
                    anchor.block_number,
                    nonce,
                    TxClass::Valid,
                    None,
                );
                let prepared = self
                    .prepare_envelope_traced(&user, anchor, nonce, seed_tx_index)
                    .await?;
                let duplicate = prepared.clone();
                self.submit_prepared(PreparedSubmission {
                    tx_index: seed_tx_index,
                    user: user.clone(),
                    nonce,
                    prepared,
                    class: TxClass::Valid,
                    rejection_class: None,
                })
                .await?;
                self.project_until_included(seed_tx_index, 1)?;

                let duplicate_tx_index = self.next_tx_index;
                self.next_tx_index += 1;
                self.emit_submitted(
                    duplicate_tx_index,
                    &user,
                    duplicate.envelope.anchor_block_number(),
                    nonce,
                    TxClass::Invalid,
                    Some(rejection_class),
                );
                self.submit_prepared(PreparedSubmission {
                    tx_index: duplicate_tx_index,
                    user,
                    nonce,
                    prepared: duplicate,
                    class: TxClass::Invalid,
                    rejection_class: Some(rejection_class.to_owned()),
                })
                .await?;
                Ok(())
            }
            // Public meta priced below the anchor base fee. The in-statement
            // fee binding means no real proof can exist for such meta, so the
            // envelope is hand-assembled: mutated meta, commitments
            // recomputed consistently over it, garbage proof bytes. The pool
            // must reject at the pre-proof anchor fee policy check without
            // ever invoking the verifier.
            "underpriced-public-meta" => {
                let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
                self.emit_submitted(
                    tx_index,
                    &user,
                    anchor.block_number,
                    nonce,
                    TxClass::Invalid,
                    Some(rejection_class),
                );
                let mut prepared = self
                    .prepare_envelope_traced(&user, anchor, nonce, tx_index)
                    .await?;
                prepared.envelope = self.underpriced_envelope(&prepared.envelope)?;
                self.submit_prepared(PreparedSubmission {
                    tx_index,
                    user,
                    nonce,
                    prepared,
                    class: TxClass::Invalid,
                    rejection_class: Some(rejection_class.to_owned()),
                })
                .await?;
                Ok(())
            }
            // Distinct same-slot transaction whose fees are bumped by +1 —
            // below the pool's min_price_bump — so replacement is rejected
            // pre-proof at the nullifier/replacement check.
            "insufficient-replacement-bump" => {
                let (seed_tx_index, user, anchor, nonce) = self.next_submission_context()?;
                self.emit_submitted(
                    seed_tx_index,
                    &user,
                    anchor.block_number,
                    nonce,
                    TxClass::Valid,
                    None,
                );
                let seed = self
                    .prepare_envelope_traced(&user, anchor, nonce, seed_tx_index)
                    .await?;
                let seed_meta = seed.envelope.public_meta().clone();
                self.submit_prepared(PreparedSubmission {
                    tx_index: seed_tx_index,
                    user: user.clone(),
                    nonce,
                    prepared: seed,
                    class: TxClass::Valid,
                    rejection_class: None,
                })
                .await?;

                let bump_tx_index = self.next_tx_index;
                self.next_tx_index += 1;
                self.emit_submitted(
                    bump_tx_index,
                    &user,
                    anchor.block_number,
                    nonce,
                    TxClass::Invalid,
                    Some(rejection_class),
                );
                let shape = TxShape {
                    value: Some(11), // distinct tx content for the same slot
                    max_fee_per_gas: Some(u128_fee(seed_meta.max_fee_per_gas)? + 1),
                    max_priority_fee_per_gas: Some(
                        u128_fee(seed_meta.max_priority_fee_per_gas)? + 1,
                    ),
                };
                let bump = self
                    .prepare_envelope_shaped_traced(&user, anchor, nonce, bump_tx_index, shape)
                    .await?;
                self.submit_prepared(PreparedSubmission {
                    tx_index: bump_tx_index,
                    user,
                    nonce,
                    prepared: bump,
                    class: TxClass::Invalid,
                    rejection_class: Some(rejection_class.to_owned()),
                })
                .await?;
                Ok(())
            }
            // Same-slot equivocation with a sufficient fee bump: a DISTINCT
            // transaction for the same (user, nonce) replaces the pending
            // entry. The submission SUCCEEDS — the observable outcome is the
            // `Replaced { old_nullifier }` admission, which is why both
            // submissions carry the valid class.
            "equivocation-replacement" => {
                let (seed_tx_index, user, anchor, nonce) = self.next_submission_context()?;
                self.emit_submitted(
                    seed_tx_index,
                    &user,
                    anchor.block_number,
                    nonce,
                    TxClass::Valid,
                    None,
                );
                let seed = self
                    .prepare_envelope_traced(&user, anchor, nonce, seed_tx_index)
                    .await?;
                let seed_meta = seed.envelope.public_meta().clone();
                self.submit_prepared(PreparedSubmission {
                    tx_index: seed_tx_index,
                    user: user.clone(),
                    nonce,
                    prepared: seed,
                    class: TxClass::Valid,
                    rejection_class: None,
                })
                .await?;

                let min_price_bump = pool_config(self.run)?.min_price_bump;
                let replacement_tx_index = self.next_tx_index;
                self.next_tx_index += 1;
                self.emit_submitted(
                    replacement_tx_index,
                    &user,
                    anchor.block_number,
                    nonce,
                    TxClass::Valid,
                    Some(rejection_class),
                );
                let shape = TxShape {
                    value: Some(11), // distinct tx content for the same slot
                    max_fee_per_gas: Some(bumped_fee(
                        u128_fee(seed_meta.max_fee_per_gas)?,
                        min_price_bump,
                    )),
                    max_priority_fee_per_gas: Some(bumped_fee(
                        u128_fee(seed_meta.max_priority_fee_per_gas)?,
                        min_price_bump,
                    )),
                };
                let replacement = self
                    .prepare_envelope_shaped_traced(
                        &user,
                        anchor,
                        nonce,
                        replacement_tx_index,
                        shape,
                    )
                    .await?;
                self.submit_prepared(PreparedSubmission {
                    tx_index: replacement_tx_index,
                    user,
                    nonce,
                    prepared: replacement,
                    class: TxClass::Valid,
                    rejection_class: Some(rejection_class.to_owned()),
                })
                .await?;
                Ok(())
            }
            other => Err(HarnessError::UnsupportedRun(format!(
                "{} uses unsupported rejection_class `{other}`",
                self.run.run_id
            ))),
        }
    }

    /// Rebuild a prepared envelope with `public_meta.max_fee_per_gas` below
    /// the anchor base fee, both commitments recomputed consistently over the
    /// mutated meta, and garbage proof bytes (no real proof can exist for
    /// this meta — the statement binds the anchor fee policy in-proof).
    fn underpriced_envelope(&self, envelope: &TxEnvelope) -> HarnessResult<TxEnvelope> {
        let anchor = envelope.anchor();
        if anchor.base_fee_per_gas.is_zero() {
            return Err(HarnessError::Runtime(format!(
                "{} cannot underprice against a zero anchor base fee",
                self.run.run_id
            )));
        }
        let original = envelope.public_meta();
        let max_fee_per_gas = anchor.base_fee_per_gas - U256::from(1);
        let meta = PublicMeta::new(
            original.gas_limit,
            max_fee_per_gas,
            original.max_priority_fee_per_gas.min(max_fee_per_gas),
        );

        let manifest = self.prover.manifest();
        let suite = map_runtime("resolve commitment suite", || {
            resolve_commitment_suite(&manifest.commitment_suite_id)
        })?;
        let protocol_hash = map_runtime("derive protocol hash", || manifest.protocol_hash())?;
        let public_meta_commitment = suite.public_meta_commitment(&meta);
        let ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
            chain_id: envelope.chain_id(),
            protocol_version: envelope.protocol_version(),
            encryption_header: envelope.encryption_header(),
            anchor: &anchor,
            public_meta_commitment,
            nullifier: envelope.nullifier(),
            payload_commitment: envelope.payload_commitment(),
            ciphertext: envelope.ciphertext(),
        });
        let tx_commit = suite.tx_commit(TxCommitInput {
            chain_id: envelope.chain_id(),
            protocol_version: envelope.protocol_version(),
            protocol_hash,
            payload_commitment: envelope.payload_commitment(),
            ciphertext_commitment,
            nullifier: envelope.nullifier(),
            public_meta_commitment,
            anchor: &anchor,
        });

        map_runtime("assemble underpriced envelope", || {
            TxEnvelopeBuilder::new()
                .ciphertext(envelope.ciphertext().clone())
                .encryption_header(envelope.encryption_header().clone())
                .payload_commitment(envelope.payload_commitment())
                .ciphertext_commitment(ciphertext_commitment)
                .nullifier(envelope.nullifier())
                .leaf_proof(LeafProof::new(vec![0x9C; 32]))
                .public_meta(meta)
                .tx_commit(tx_commit)
                .anchor(anchor)
                .chain_id(envelope.chain_id())
                .protocol_version(envelope.protocol_version())
                .build()
        })
    }

    async fn submit_duplicate_slot(&mut self, attempts_per_slot: u64) -> HarnessResult<()> {
        let (seed_tx_index, user, anchor, nonce) = self.next_submission_context()?;
        self.emit_submitted(
            seed_tx_index,
            &user,
            anchor.block_number,
            nonce,
            TxClass::Valid,
            None,
        );
        let prepared = self
            .prepare_envelope_traced(&user, anchor, nonce, seed_tx_index)
            .await?;
        self.submit_prepared(PreparedSubmission {
            tx_index: seed_tx_index,
            user: user.clone(),
            nonce,
            prepared: prepared.clone(),
            class: TxClass::Valid,
            rejection_class: None,
        })
        .await?;

        for _ in 1..attempts_per_slot {
            let tx_index = self.next_tx_index;
            self.next_tx_index += 1;
            self.emit_submitted(
                tx_index,
                &user,
                prepared.envelope.anchor_block_number(),
                nonce,
                TxClass::Invalid,
                Some("duplicate-resubmission"),
            );
            self.submit_prepared(PreparedSubmission {
                tx_index,
                user: user.clone(),
                nonce,
                prepared: prepared.clone(),
                class: TxClass::Invalid,
                rejection_class: Some("duplicate-resubmission".to_owned()),
            })
            .await?;
        }

        Ok(())
    }

    /// Exercise the shared nullifier namespace for one slot (headline
    /// contribution 2): admit a real encrypted envelope for slot S (pending,
    /// never projected to inclusion), then confirm the SAME slot via a
    /// DISTINCT signed plaintext EIP-1559 transaction carrying a real DLEQ
    /// certificate verified through the chain plaintext adapter. Namespace
    /// convergence (artifact nullifier == envelope nullifier) is asserted,
    /// and the pool-side removal of the pending encrypted entry is observed
    /// in the trace.
    async fn submit_plaintext_compatible_slot(&mut self) -> HarnessResult<()> {
        let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
        self.emit_submitted(
            tx_index,
            &user,
            anchor.block_number,
            nonce,
            TxClass::Valid,
            None,
        );
        let prepared = self
            .prepare_envelope_traced(&user, anchor, nonce, tx_index)
            .await?;
        let encrypted_nullifier = prepared.envelope.nullifier();
        self.submit_prepared(PreparedSubmission {
            tx_index,
            user: user.clone(),
            nonce,
            prepared,
            class: TxClass::Valid,
            rejection_class: None,
        })
        .await?;

        // A DISTINCT plaintext transaction for the same (address, nonce)
        // slot: identical slot identity, different value — offset by
        // tx_index so every plaintext tx (and its signing hash) is unique
        // in the trace and never collides with the encrypted tx content.
        let signed_tx =
            SignedEip1559TxBuilder::new(user.secret.clone(), nonce, Address::repeat_byte(0x42))
                .value(U256::from(1_000 + tx_index))
                .sign(self.domain.chain_id)
                .map_err(|err| {
                    HarnessError::Runtime(format!("failed to sign plaintext tx: {err}"))
                })?;
        let observation = self.verified_plaintext_artifact(&user, nonce, tx_index, &signed_tx)?;
        let PlaintextDleqObservation {
            artifact,
            tx_signing_hash,
            prove_wall,
            verify_wall,
        } = observation;
        // Namespace convergence: the plaintext-DLEQ path must derive the SAME
        // nullifier as the encrypted envelope for this slot.
        if artifact.nullifier_index != encrypted_nullifier {
            return Err(HarnessError::Runtime(format!(
                "shared-namespace divergence for tx {tx_index}: plaintext artifact nullifier {} \
                 != encrypted envelope nullifier {encrypted_nullifier}",
                artifact.nullifier_index
            )));
        }
        self.trace.push(
            events::PLAINTEXT_CERTIFICATE_OBSERVED,
            self.event_ref(Some(tx_index), Some(user.index)),
            fields([
                ("path", "plaintext-dleq".to_owned()),
                ("nullifier", artifact.nullifier_index.to_string()),
                ("certificate_verified", "true".to_owned()),
                ("tx_signing_hash", tx_signing_hash.to_string()),
                ("dleq_prove_us", duration_us(prove_wall)),
                ("dleq_verify_us", duration_us(verify_wall)),
            ]),
        );
        self.project_plaintext_confirmation_block(artifact, encrypted_nullifier)
    }

    /// Build and verify the plaintext-DLEQ side of one slot: derive the
    /// `SlotId` exactly as the protocol client does (admission domain,
    /// chain id, protocol version, address, nonce), prove the DLEQ
    /// certificate with a deterministic seeded nonce (run seed + tx index),
    /// and validate certificate + signed transaction through
    /// `ghostpool_chain::ethereum::plaintext` to obtain the confirmed
    /// artifact. Returns the artifact plus the typed signing hash recovered
    /// from the wire bytes.
    fn verified_plaintext_artifact(
        &self,
        user: &RuntimeUser,
        nonce: u64,
        tx_index: u64,
        signed_tx: &Bytes,
    ) -> HarnessResult<PlaintextDleqObservation> {
        let mut raw: &[u8] = signed_tx.as_ref();
        let signed = map_runtime("decode signed plaintext tx", || {
            TxEip1559::eip2718_decode(&mut raw)
        })?;
        let tx_signing_hash = signed.signature_hash();

        let manifest = self.prover.manifest();
        let h2c_suite = map_runtime("resolve nullifier h2c suite", || {
            resolve_nullifier_h2c_suite(&manifest.nullifier_h2c_suite_id)
        })?;
        let slot = SlotId {
            admission_domain_id: self.domain.admission_domain_id,
            chain_id: self.domain.chain_id,
            protocol_version: self.domain.version,
            address: user.address,
            nonce,
        };
        let dleq_nonce = dleq_nonce_scalar(self.run.seed, tx_index);
        let prove_started = Instant::now();
        let certificate = map_runtime("prove plaintext DLEQ certificate", || {
            prove_dleq_with_nonce(
                &h2c_suite,
                &user.secret,
                slot,
                EIP1559_TX_TYPE,
                tx_signing_hash,
                &dleq_nonce,
            )
        })?;
        let prove_wall = prove_started.elapsed();
        let certificate_artifact = map_runtime("assemble plaintext certificate artifact", || {
            PlaintextDleqCertificateArtifact::new(PlaintextDleqCertificateInput {
                protocol_version: self.domain.version,
                chain_id: self.domain.chain_id,
                admission_domain_id: self.domain.admission_domain_id,
                commitment_suite_id: manifest.commitment_suite_id.clone(),
                nullifier_h2c_suite_id: manifest.nullifier_h2c_suite_id.clone(),
                tx_type: EIP1559_TX_TYPE,
                tx_signing_hash,
                address: user.address,
                nonce,
                public_key_sec1: Bytes::copy_from_slice(certificate.statement.public_key.as_ref()),
                gamma_sec1: Bytes::copy_from_slice(
                    certificate.statement.gamma.to_compressed_sec1().as_ref(),
                ),
                challenge: certificate.proof.challenge,
                response: certificate.proof.response,
            })
        })?;
        let context = PlaintextVerificationContext::new(
            self.domain.clone(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
        );
        // The verify side is the validator-facing cost of the shared plaintext
        // namespace: canonical tx decode, signer recovery, certificate/tx
        // agreement, and the Chaum-Pedersen DLEQ check.
        let verify_started = Instant::now();
        let artifact = map_runtime("verify plaintext DLEQ inclusion", || {
            verify_plaintext_dleq_inclusion(&context, signed_tx, &certificate_artifact)
        })?;
        let verify_wall = verify_started.elapsed();
        Ok(PlaintextDleqObservation {
            artifact,
            tx_signing_hash,
            prove_wall,
            verify_wall,
        })
    }

    /// Deliver one validated plaintext-DLEQ confirmation through the next
    /// projected block's canonical chain event and observe its pool effects.
    ///
    /// Delivery mechanism: the local synthetic chain's
    /// `append_projected_block` validation requires every projection-carried
    /// confirmed artifact to be backed by an included ENCRYPTED candidate
    /// with a matching tx_commit, which a plaintext artifact (tx_commit =
    /// None, no ciphertext commitment) cannot satisfy. The admission runtime
    /// already constructs the canonical `NewBlockEvent` for every projected
    /// block itself, so the plaintext artifact rides the chain event of a
    /// freshly appended block with no encrypted inclusions — the same
    /// production-shaped path the pool consumes (`pool.apply_chain_event`).
    /// The synthetic account nonce is left unadvanced (no projection
    /// transition variant models a plaintext inclusion); this is safe
    /// because every slot uses a fresh generated user.
    fn project_plaintext_confirmation_block(
        &mut self,
        artifact: ConfirmedNullifierArtifact,
        encrypted_nullifier: NullifierIndex,
    ) -> HarnessResult<()> {
        if !self.pool.pool_contains(&encrypted_nullifier) {
            return Err(HarnessError::Runtime(format!(
                "encrypted envelope {encrypted_nullifier} is not pending before its plaintext \
                 confirmation"
            )));
        }
        let parent = self.chain.current_snapshot().block;
        let receipt = map_runtime("append plaintext confirmation block", || {
            self.chain.append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: Vec::new(),
                    account_transitions: Vec::new(),
                    confirmed_artifacts: Vec::new(),
                },
            )
        })?;
        let new_block_event = NewBlockEvent::new(receipt.block.clone(), vec![artifact.clone()]);
        let event = ChainEvent::NewBlock(new_block_event.clone());
        map_runtime("apply plaintext confirmation block to chain view", || {
            self.chain_view.apply_event(&event)
        })?;
        let outcome =
            self.apply_pool_event("apply plaintext confirmation block to pool", &event)?;
        // Observed pool effects of the plaintext confirmation: the nullifier
        // entered the confirmed store and the pending encrypted entry for
        // the same slot left the verified pool.
        let nullifier_confirmed = self.pool.is_confirmed(&artifact.nullifier_index);
        let encrypted_pending_removed = !self.pool.pool_contains(&encrypted_nullifier);
        // The displaced envelope can never reach candidate selection again;
        // drop its harness-side projection record.
        self.projection_records
            .retain(|key, _| key.nullifier != encrypted_nullifier);
        self.trace.push(
            events::BLOCK_PROJECTED,
            EventRef {
                logical_time: receipt.block.number,
                block_number: Some(receipt.block.number),
                tx_index: None,
                user_index: None,
            },
            fields([
                ("empty", "false".to_owned()),
                ("included_count", "0".to_owned()),
                ("confirmed_count", "1".to_owned()),
                ("pool_size", self.pool.stats().verified_count.to_string()),
                (
                    "pool_size_bytes",
                    self.pool.stats().verified_size_bytes.to_string(),
                ),
                ("expired_unopened", outcome.expired_unopened.to_string()),
            ]),
        );
        let artifact_bytes = encoded_size(&artifact);
        self.trace.push(
            events::CONFIRMED_ARTIFACT,
            EventRef {
                logical_time: receipt.block.number,
                block_number: Some(receipt.block.number),
                tx_index: None,
                user_index: None,
            },
            fields([
                ("nullifier", artifact.nullifier_index.to_string()),
                ("tx_commit", String::new()),
                (
                    "confirmed_nullifier_artifact_bytes",
                    artifact_bytes.to_string(),
                ),
                ("path", "plaintext-dleq".to_owned()),
                ("nullifier_confirmed", nullifier_confirmed.to_string()),
                (
                    "encrypted_pending_removed",
                    encrypted_pending_removed.to_string(),
                ),
            ]),
        );
        self.projected_events.push(new_block_event);
        Ok(())
    }

    fn next_submission_context(&mut self) -> HarnessResult<(u64, RuntimeUser, ChainAnchor, u64)> {
        let tx_index = self.next_tx_index;
        self.next_tx_index += 1;
        let user_index = self.next_user_index;
        self.next_user_index += 1;
        let user = self.users[user_index].clone();
        let anchor = map_runtime("select anchor", || {
            self.chain_view.select_anchor(AnchorPolicy::default())
        })?;
        let account_state = map_runtime("read anchor account state", || {
            self.chain
                .account_state(user.address, BlockId::Hash(anchor.block_hash))
        })?
        .ok_or_else(|| {
            HarnessError::Runtime(format!(
                "missing local account state for {} at {}",
                user.address, anchor.block_hash
            ))
        })?;
        Ok((tx_index, user, anchor, account_state.nonce))
    }

    /// Record the submission intent before any preparation (proving) starts.
    fn emit_submitted(
        &mut self,
        tx_index: u64,
        user: &RuntimeUser,
        anchor_block: u64,
        nonce: u64,
        class: TxClass,
        rejection_class: Option<&str>,
    ) {
        self.trace.push(
            events::SUBMITTED,
            self.event_ref(Some(tx_index), Some(user.index)),
            fields([
                ("anchor_block", anchor_block.to_string()),
                ("nonce", nonce.to_string()),
                ("class", class.as_str().to_owned()),
                (
                    "rejection_class",
                    rejection_class.unwrap_or_default().to_owned(),
                ),
            ]),
        );
    }

    /// Prepare an envelope with the default transaction shape.
    async fn prepare_envelope_traced(
        &mut self,
        user: &RuntimeUser,
        anchor: ChainAnchor,
        nonce: u64,
        tx_index: u64,
    ) -> HarnessResult<ghostpool_client::PreparedEncryptedTransaction> {
        self.prepare_envelope_shaped_traced(user, anchor, nonce, tx_index, TxShape::default())
            .await
    }

    /// Prepare an envelope and record the preparation (witness + prove +
    /// encrypt) with its wall-clock cost in the trace.
    async fn prepare_envelope_shaped_traced(
        &mut self,
        user: &RuntimeUser,
        anchor: ChainAnchor,
        nonce: u64,
        tx_index: u64,
        shape: TxShape,
    ) -> HarnessResult<ghostpool_client::PreparedEncryptedTransaction> {
        let started = Instant::now();
        let (prepared, baseline_signed_tx_bytes) = self
            .prepare_envelope(user, anchor, nonce, tx_index, shape)
            .await?;
        let wall = started.elapsed();
        self.trace.push(
            events::PREPARED,
            self.event_ref(Some(tx_index), Some(user.index)),
            fields([
                ("nullifier", prepared.envelope.nullifier().to_string()),
                ("tx_commit", prepared.envelope.tx_commit().to_string()),
                ("proof_backend", self.prover.backend_label().to_owned()),
                ("proof_mode", self.prover.mode_label().to_owned()),
                ("manifest_hash", self.prover.manifest_hash_label()),
                ("wall_us", duration_us(wall)),
                (
                    "prove_elapsed_ms",
                    duration_ms(prepared.prover_report.proving_time),
                ),
                (
                    "proof_bytes",
                    prepared.envelope.leaf_proof().data.len().to_string(),
                ),
                (
                    "ciphertext_bytes",
                    prepared.envelope.ciphertext().len().to_string(),
                ),
                (
                    "encryption_header_bytes",
                    prepared.envelope.encryption_header().size().to_string(),
                ),
                (
                    "public_input_bytes",
                    encoded_size(&prepared.public_inputs).to_string(),
                ),
                ("envelope_bytes", prepared.envelope.size().to_string()),
                (
                    "baseline_signed_tx_bytes",
                    baseline_signed_tx_bytes.to_string(),
                ),
            ]),
        );
        Ok(prepared)
    }

    async fn submit_prepared(
        &mut self,
        submission: PreparedSubmission,
    ) -> HarnessResult<NullifierIndex> {
        let PreparedSubmission {
            tx_index,
            user,
            nonce,
            prepared,
            class,
            rejection_class,
        } = submission;
        let nullifier = prepared.envelope.nullifier();
        let tx_commit = prepared.envelope.tx_commit();
        let verifier_count_before = self.verifier.count();
        let submit_started = Instant::now();
        let result = self
            .pool
            .submit(TransactionOrigin::External, prepared.envelope)
            .await;
        let wall = submit_started.elapsed();
        let verify_durations = self.verifier.durations_since(verifier_count_before);
        let verifier_checked = !verify_durations.is_empty();
        let verify_wall = verifier_checked.then(|| verify_durations.iter().sum::<Duration>());

        match result {
            Ok(SubmitResult::Verified) => {
                self.register_projection_record(tx_index, &user, nonce, nullifier, tx_commit);
                let mut event_fields = fields([
                    ("nullifier", nullifier.to_string()),
                    ("tx_commit", tx_commit.to_string()),
                    ("result", "verified".to_owned()),
                    ("class", class.as_str().to_owned()),
                    ("wall_us", duration_us(wall)),
                ]);
                if let Some(verify_wall) = verify_wall {
                    event_fields.insert("verify_us".into(), duration_us(verify_wall));
                }
                self.trace.push(
                    events::ADMITTED,
                    self.event_ref(Some(tx_index), Some(user.index)),
                    event_fields,
                );
            }
            Ok(SubmitResult::Replaced { old_nullifier }) => {
                self.projection_records
                    .retain(|key, _| key.nullifier != old_nullifier);
                self.register_projection_record(tx_index, &user, nonce, nullifier, tx_commit);
                let mut event_fields = fields([
                    ("nullifier", nullifier.to_string()),
                    ("tx_commit", tx_commit.to_string()),
                    ("result", "replaced".to_owned()),
                    ("old_nullifier", old_nullifier.to_string()),
                    ("class", class.as_str().to_owned()),
                    ("wall_us", duration_us(wall)),
                ]);
                if let Some(verify_wall) = verify_wall {
                    event_fields.insert("verify_us".into(), duration_us(verify_wall));
                }
                self.trace.push(
                    events::ADMITTED,
                    self.event_ref(Some(tx_index), Some(user.index)),
                    event_fields,
                );
            }
            Err(err) => {
                let reason = err.to_string();
                let code = err.rejection_code().as_str();
                let mut event_fields = fields([
                    ("nullifier", nullifier.to_string()),
                    ("tx_commit", tx_commit.to_string()),
                    ("rejection_code", code.to_owned()),
                    (
                        "rejection_class",
                        rejection_class.clone().unwrap_or_default(),
                    ),
                    ("class", class.as_str().to_owned()),
                    (
                        "boundary",
                        rejection_boundary(code, verifier_checked).to_owned(),
                    ),
                    ("verifier_checked", verifier_checked.to_string()),
                    ("wall_us", duration_us(wall)),
                    ("reason", reason),
                ]);
                if let Some(verify_wall) = verify_wall {
                    event_fields.insert("verify_us".into(), duration_us(verify_wall));
                }
                self.trace.push(
                    events::REJECTED,
                    self.event_ref(Some(tx_index), Some(user.index)),
                    event_fields,
                );
            }
        }
        Ok(nullifier)
    }

    /// Every admitted submission gets a projection record so it flows to
    /// candidate selection — including admitted invalid-class entries, whose
    /// presence in builder candidates is precisely the pollution the
    /// invalid-workload measurement observes.
    fn register_projection_record(
        &mut self,
        tx_index: u64,
        user: &RuntimeUser,
        nonce: u64,
        nullifier: NullifierIndex,
        tx_commit: TxCommit,
    ) {
        self.projection_records.insert(
            CandidateKey {
                nullifier,
                tx_commit,
            },
            ProjectionRecord {
                tx_index,
                user_index: user.index,
                address: user.address,
                nonce,
                admitted_block: self.current_height(),
            },
        );
    }

    /// Prepare one encrypted envelope and return it with the byte length of
    /// the plain signed EIP-1559 transaction it wraps (the encoded-2718
    /// bytes fed to `prepare_encrypted_transaction`) — the measured
    /// bandwidth baseline a non-private submission would cost.
    async fn prepare_envelope(
        &self,
        user: &RuntimeUser,
        anchor: ChainAnchor,
        nonce: u64,
        tx_index: u64,
        shape: TxShape,
    ) -> HarnessResult<(ghostpool_client::PreparedEncryptedTransaction, usize)> {
        let manifest = self.prover.manifest().clone();
        let config = ClientConfig::new(
            self.domain.clone(),
            manifest.commitment_suite_id.clone(),
            manifest.nullifier_h2c_suite_id.clone(),
            manifest.encryption_binding_suite_id.clone(),
            manifest,
        );
        let recipient = signing_scalar(11)?.public_key();
        let client = GhostPoolClient::new(
            config,
            ChainAccountWitnessProvider::local_synthetic(self.chain.clone()),
            InMemorySignerWitnessProvider::new(self.domain.chain_id, user.secret.clone()),
            self.prover.clone(),
            Secp256k1EciesEncryptionAdapter::new(
                recipient,
                Bytes::from_static(b"harness-local-epoch-1"),
                FixedRng::new(self.run.seed ^ tx_index),
            ),
        );
        let mut tx_builder =
            SignedEip1559TxBuilder::new(user.secret.clone(), nonce, Address::repeat_byte(0x42));
        if let Some(value) = shape.value {
            tx_builder = tx_builder.value(U256::from(value));
        }
        if let Some(max_fee_per_gas) = shape.max_fee_per_gas {
            tx_builder = tx_builder.max_fee_per_gas(max_fee_per_gas);
        }
        if let Some(max_priority_fee_per_gas) = shape.max_priority_fee_per_gas {
            tx_builder = tx_builder.max_priority_fee_per_gas(max_priority_fee_per_gas);
        }
        let signed_tx = tx_builder
            .sign(self.domain.chain_id)
            .map_err(|err| HarnessError::Runtime(format!("failed to sign generated tx: {err}")))?;
        let baseline_signed_tx_bytes = signed_tx.len();
        let prepared = client
            .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                signed_eip1559_tx: signed_tx,
                anchor,
                encryption_context: Bytes::new(),
            })
            .await
            .map_err(|err| {
                HarnessError::Runtime(format!("failed to prepare encrypted tx: {err}"))
            })?;
        Ok((prepared, baseline_signed_tx_bytes))
    }

    fn project_next_block(&mut self) -> HarnessResult<()> {
        let candidates = map_runtime("snapshot encrypted inclusion candidates", || {
            self.pool.encrypted_inclusion_candidates()
        })?;
        let candidate_count = candidates.len();

        let capacity = builder_capacity(self.run)?;
        let selected = candidates.into_iter().take(capacity).collect::<Vec<_>>();
        self.trace.push(
            events::CANDIDATE_SNAPSHOT,
            self.event_ref(None, None),
            fields([
                ("candidate_count", candidate_count.to_string()),
                ("selected_count", selected.len().to_string()),
                ("capacity", capacity.to_string()),
            ]),
        );

        let included_block = self.current_height() + 1;
        let mut included_candidates = Vec::with_capacity(selected.len());
        let mut account_transitions = Vec::with_capacity(selected.len());
        let mut confirmed_artifacts = Vec::with_capacity(selected.len());
        for candidate in selected {
            let key = CandidateKey {
                nullifier: candidate.nullifier,
                tx_commit: candidate.tx_commit,
            };
            let record = self.projection_records.remove(&key).ok_or_else(|| {
                HarnessError::Runtime(format!(
                    "candidate {} has no private projection record",
                    candidate.nullifier
                ))
            })?;
            let candidate_wire_bytes = candidate.wire_size();
            let included = LocalSyntheticIncludedCandidate {
                nullifier: candidate.nullifier,
                tx_commit: candidate.tx_commit,
                ciphertext_commitment: candidate.ciphertext_commitment,
            };
            let transition = LocalSyntheticAccountTransition::NonceAdvance {
                candidate: included,
                address: record.address,
                expected_nonce: record.nonce,
                by: 1,
            };
            let artifact = ConfirmedNullifierArtifact::encrypted_envelope(
                &self.domain,
                self.prover.manifest().commitment_suite_id.clone(),
                self.prover.manifest().nullifier_h2c_suite_id.clone(),
                candidate.nullifier,
                None,
                Some(candidate.tx_commit),
            );
            self.trace.push(
                events::CANDIDATE_SELECTED,
                self.event_ref(Some(record.tx_index), Some(record.user_index)),
                fields([
                    ("nullifier", candidate.nullifier.to_string()),
                    ("tx_commit", candidate.tx_commit.to_string()),
                    (
                        "ciphertext_commitment",
                        candidate.ciphertext_commitment.to_string(),
                    ),
                    ("admitted_block", record.admitted_block.to_string()),
                    ("candidate_wire_bytes", candidate_wire_bytes.to_string()),
                ]),
            );
            self.included_tx_indices.insert(record.tx_index);
            self.trace.push(
                events::INCLUDED,
                EventRef {
                    logical_time: included_block,
                    block_number: Some(included_block),
                    tx_index: Some(record.tx_index),
                    user_index: Some(record.user_index),
                },
                fields([
                    ("nullifier", candidate.nullifier.to_string()),
                    ("tx_commit", candidate.tx_commit.to_string()),
                    ("admitted_block", record.admitted_block.to_string()),
                ]),
            );
            included_candidates.push(included);
            account_transitions.push(transition);
            confirmed_artifacts.push(artifact);
        }

        let parent = self.chain.current_snapshot().block;
        let receipt = map_runtime("append projected synthetic block", || {
            self.chain.append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: included_candidates.clone(),
                    account_transitions,
                    confirmed_artifacts: confirmed_artifacts.clone(),
                },
            )
        })?;
        let new_block_event =
            NewBlockEvent::new(receipt.block.clone(), confirmed_artifacts.clone());
        let event = ChainEvent::NewBlock(new_block_event.clone());
        map_runtime("apply projected block to chain view", || {
            self.chain_view.apply_event(&event)
        })?;
        let outcome = self.apply_pool_event("apply projected block to pool", &event)?;
        self.trace.push(
            events::BLOCK_PROJECTED,
            EventRef {
                logical_time: receipt.block.number,
                block_number: Some(receipt.block.number),
                tx_index: None,
                user_index: None,
            },
            fields([
                ("empty", "false".to_owned()),
                ("included_count", included_candidates.len().to_string()),
                ("confirmed_count", confirmed_artifacts.len().to_string()),
                ("pool_size", self.pool.stats().verified_count.to_string()),
                (
                    "pool_size_bytes",
                    self.pool.stats().verified_size_bytes.to_string(),
                ),
                ("expired_unopened", outcome.expired_unopened.to_string()),
            ]),
        );
        for artifact in confirmed_artifacts {
            let artifact_bytes = encoded_size(&artifact);
            self.trace.push(
                events::CONFIRMED_ARTIFACT,
                EventRef {
                    logical_time: receipt.block.number,
                    block_number: Some(receipt.block.number),
                    tx_index: None,
                    user_index: None,
                },
                fields([
                    ("nullifier", artifact.nullifier_index.to_string()),
                    (
                        "tx_commit",
                        artifact
                            .tx_commit
                            .map(|tx_commit| tx_commit.to_string())
                            .unwrap_or_default(),
                    ),
                    (
                        "confirmed_nullifier_artifact_bytes",
                        artifact_bytes.to_string(),
                    ),
                    ("path", "encrypted".to_owned()),
                ]),
            );
        }
        self.projected_events.push(new_block_event);

        Ok(())
    }

    fn project_until_included(&mut self, min_tx_index: u64, target: usize) -> HarnessResult<()> {
        let mut previous_included = self.included_since(min_tx_index);
        while self.included_since(min_tx_index) < target {
            self.project_next_block()?;
            let included = self.included_since(min_tx_index);
            if included == previous_included {
                return Err(HarnessError::Runtime(format!(
                    "{} made no inclusion progress while projecting blocks",
                    self.run.run_id
                )));
            }
            previous_included = included;
        }
        Ok(())
    }

    fn included_since(&self, min_tx_index: u64) -> usize {
        self.included_tx_indices.range(min_tx_index..).count()
    }

    fn append_empty_block_event(&mut self) -> HarnessResult<ChainEventOutcome> {
        let parent = self.chain.current_snapshot().block;
        let receipt = map_runtime("append empty synthetic block", || {
            self.chain.append_projected_block(
                BlockId::Hash(parent.hash),
                LocalSyntheticBlockProjection {
                    mode: LocalSyntheticProjectionMode::NonceOnly,
                    timestamp: parent.timestamp + 12,
                    base_fee_per_gas: parent.base_fee_per_gas,
                    included_candidates: Vec::new(),
                    account_transitions: Vec::new(),
                    confirmed_artifacts: Vec::new(),
                },
            )
        })?;
        let new_block_event = NewBlockEvent::empty(receipt.block.clone());
        let event = ChainEvent::NewBlock(new_block_event.clone());
        map_runtime("apply empty block to chain view", || {
            self.chain_view.apply_event(&event)
        })?;
        let outcome = self.apply_pool_event("apply empty block to pool", &event)?;
        self.trace.push(
            events::BLOCK_PROJECTED,
            EventRef {
                logical_time: receipt.block.number,
                block_number: Some(receipt.block.number),
                tx_index: None,
                user_index: None,
            },
            fields([
                ("empty", "true".to_owned()),
                ("included_count", "0".to_owned()),
                ("confirmed_count", "0".to_owned()),
                ("pool_size", self.pool.stats().verified_count.to_string()),
                (
                    "pool_size_bytes",
                    self.pool.stats().verified_size_bytes.to_string(),
                ),
                ("expired_unopened", outcome.expired_unopened.to_string()),
            ]),
        );
        self.projected_events.push(new_block_event);
        Ok(outcome)
    }

    fn apply_reorg_removing(&mut self, removed: Vec<NewBlockEvent>) -> HarnessResult<()> {
        if removed.is_empty() {
            return Ok(());
        }
        let split_block = removed
            .first()
            .map(|event| event.block.number.saturating_sub(1))
            .unwrap_or(0);
        let added = replacement_blocks(&removed);
        let event = ChainEvent::Reorg(ReorgEvent {
            split_block,
            removed: removed.clone(),
            added: added.clone(),
        });
        map_runtime("apply reorg to chain view", || {
            self.chain_view.apply_event(&event)
        })?;
        let outcome = self.apply_pool_event("apply reorg to pool", &event)?;
        self.trace.push(
            events::REORG_APPLIED,
            EventRef {
                logical_time: self.current_height(),
                block_number: Some(self.current_height()),
                tx_index: None,
                user_index: None,
            },
            fields([
                ("split_block", split_block.to_string()),
                ("removed_blocks", removed.len().to_string()),
                ("added_blocks", added.len().to_string()),
                (
                    "removed_confirmed_count",
                    removed
                        .iter()
                        .map(|event| event.confirmed_nullifier_artifacts.len())
                        .sum::<usize>()
                        .to_string(),
                ),
                ("expired_unopened", outcome.expired_unopened.to_string()),
            ]),
        );
        Ok(())
    }

    /// Apply a chain event to the pool and surface its observable effects in
    /// the trace: one `evicted` event per evicted nullifier. The
    /// `expired_unopened` count is returned for the caller's block-level
    /// summary field.
    fn apply_pool_event(
        &mut self,
        context: &str,
        event: &ChainEvent,
    ) -> HarnessResult<ChainEventOutcome> {
        let outcome = map_runtime(context, || self.pool.apply_chain_event(event))?;
        for nullifier in &outcome.evicted {
            self.trace.push(
                events::EVICTED,
                self.event_ref(None, None),
                fields([("nullifier", nullifier.to_string())]),
            );
        }
        Ok(outcome)
    }

    fn base_dimensions(&self) -> BTreeMap<String, String> {
        let mut dimensions = self.run.dimensions.clone();
        dimensions.insert("input_evidence_kind".into(), EVIDENCE_KIND.into());
        dimensions.insert(
            "input_backend".into(),
            self.prover.backend_label().to_owned(),
        );
        dimensions.insert(
            "input_proof_mode".into(),
            self.prover.mode_label().to_owned(),
        );
        dimensions.insert(
            "input_manifest_hash".into(),
            self.prover.manifest_hash_label(),
        );
        dimensions.insert("pool_policy".into(), "insecure-test".into());
        dimensions.insert("rng".into(), "deterministic-fixed".into());
        dimensions
    }

    fn current_height(&self) -> u64 {
        self.chain_view.current_height()
    }

    fn event_ref(&self, tx_index: Option<u64>, user_index: Option<u64>) -> EventRef {
        let block_number = self.current_height();
        EventRef {
            logical_time: block_number,
            block_number: Some(block_number),
            tx_index,
            user_index,
        }
    }
}

/// Where in the admission pipeline a rejection happened, derived from the
/// recorded rejection code plus whether the recording verifier observed a
/// call for the submission.
fn rejection_boundary(rejection_code: &str, verifier_checked: bool) -> &'static str {
    if !verifier_checked {
        "pre-proof"
    } else if rejection_code == "proof_verification_failed" {
        "proof-verification"
    } else if rejection_code == "candidate_revalidation_rejected" {
        "candidate-revalidation"
    } else {
        "post-proof-recheck"
    }
}

#[derive(Debug, Clone)]
struct RuntimeUser {
    index: u64,
    secret: SigningScalar,
    address: Address,
}

#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
struct CandidateKey {
    nullifier: NullifierIndex,
    tx_commit: TxCommit,
}

#[derive(Debug, Clone)]
struct ProjectionRecord {
    tx_index: u64,
    user_index: u64,
    address: Address,
    nonce: u64,
    admitted_block: u64,
}

/// Identity + encryption header of an admitted entry the opening-lifecycle
/// workload later opens (or deliberately leaves unopened). The header carries
/// the real ECIES public encryption transcript the recipient opens with.
#[derive(Debug, Clone)]
struct OpeningTarget {
    tx_index: u64,
    user_index: u64,
    nullifier: NullifierIndex,
    tx_commit: TxCommit,
    encryption_header: EncryptionHeader,
}

/// Snake-case §10.3 state name for trace fields and reducer counts.
fn opening_state_label(state: &OpeningState) -> &'static str {
    match state {
        OpeningState::AdmittedPreDecryption => "admitted_pre_decryption",
        OpeningState::OpenedValid { .. } => "opened_valid",
        OpeningState::OpenedInvalidPayloadCommitment { .. } => "opened_invalid_payload_commitment",
        OpeningState::OpenedInvalidCiphertext { .. } => "opened_invalid_ciphertext",
        OpeningState::ExpiredUnopened { .. } => "expired_unopened",
    }
}

/// Transcript fingerprint carried by the opening state, where applicable.
fn opening_transcript_hash(state: &OpeningState) -> Option<B256> {
    match state {
        OpeningState::OpenedValid {
            transcript_hash, ..
        }
        | OpeningState::OpenedInvalidPayloadCommitment {
            transcript_hash, ..
        }
        | OpeningState::OpenedInvalidCiphertext {
            transcript_hash, ..
        } => Some(*transcript_hash),
        OpeningState::AdmittedPreDecryption | OpeningState::ExpiredUnopened { .. } => None,
    }
}

struct PreparedSubmission {
    tx_index: u64,
    user: RuntimeUser,
    nonce: u64,
    prepared: ghostpool_client::PreparedEncryptedTransaction,
    class: TxClass,
    rejection_class: Option<String>,
}

/// Overrides for the generated signed EIP-1559 transaction, used to build
/// DISTINCT transactions for one (user, nonce) slot: same nullifier,
/// different transaction content and fee caps.
#[derive(Debug, Clone, Copy, Default)]
struct TxShape {
    value: Option<u64>,
    max_fee_per_gas: Option<u128>,
    max_priority_fee_per_gas: Option<u128>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxClass {
    Valid,
    Invalid,
}

impl TxClass {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
        }
    }
}

struct RecordingVerifier {
    inner: Arc<dyn LeafVerifier>,
    durations: Mutex<Vec<Duration>>,
}

impl RecordingVerifier {
    fn new(inner: Arc<dyn LeafVerifier>) -> Self {
        Self {
            inner,
            durations: Mutex::new(Vec::new()),
        }
    }

    fn count(&self) -> usize {
        self.durations
            .lock()
            .map(|durations| durations.len())
            .unwrap_or_default()
    }

    /// Per-call durations recorded after `start`; with the single-threaded
    /// admission runtime this is exactly the slice for one submission.
    fn durations_since(&self, start: usize) -> Vec<Duration> {
        self.durations
            .lock()
            .map(|durations| durations.get(start..).map(<[Duration]>::to_vec))
            .ok()
            .flatten()
            .unwrap_or_default()
    }
}

#[async_trait]
impl LeafVerifier for RecordingVerifier {
    fn manifest(&self) -> &ProofBackendManifest {
        self.inner.manifest()
    }

    async fn verify(
        &self,
        proof: &ghostpool_primitives::LeafProof,
        inputs: &ghostpool_primitives::LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        let started = Instant::now();
        let result = self.inner.verify(proof, inputs).await;
        if let Ok(mut durations) = self.durations.lock() {
            durations.push(started.elapsed());
        }
        result
    }
}

#[derive(Debug, Clone)]
struct FixedRng {
    state: u64,
}

impl FixedRng {
    fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0xA076_1D64_78BD_642F,
        }
    }

    fn next(&mut self) -> u64 {
        self.state = self
            .state
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(0xBF58_476D_1CE4_E5B9);
        let mut value = self.state;
        value ^= value >> 30;
        value = value.wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value ^= value >> 27;
        value = value.wrapping_mul(0x94D0_49BB_1331_11EB);
        value ^ (value >> 31)
    }
}

impl RngCore for FixedRng {
    fn next_u32(&mut self) -> u32 {
        self.next() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.next()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let bytes = self.next().to_le_bytes();
            let len = chunk.len();
            chunk.copy_from_slice(&bytes[..len]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for FixedRng {}

fn generated_users(count: u64) -> HarnessResult<Vec<RuntimeUser>> {
    (0..count)
        .map(|index| {
            let secret = signing_scalar(index + 17)?;
            Ok(RuntimeUser {
                index,
                address: secret.ethereum_address(),
                secret,
            })
        })
        .collect()
}

fn required_user_count(run: &RunPlan) -> HarnessResult<u64> {
    match run.workload.kind.as_str() {
        "steady-arrivals" => {
            let duration_blocks = workload_u64(run, "duration_blocks", 1)?;
            let arrival_rate = workload_u64(run, "arrival_rate", 1)?;
            duration_blocks
                .checked_mul(arrival_rate)
                .ok_or_else(|| HarnessError::InvalidPlan("arrival schedule overflows u64".into()))
        }
        "invalid-mix" => workload_u64(run, "total_transactions", 1),
        "duplicate-slot" => workload_u64(run, "slots", 1),
        "opening-lifecycle" => workload_u64(run, "entries", 8),
        "retention-trace" => {
            let initial_pool = workload_u64(run, "initial_pool", 1)?;
            let reorg_depth = workload_u64(run, "reorg_depth", 1)?;
            initial_pool
                .checked_add(reorg_depth)
                .ok_or_else(|| HarnessError::InvalidPlan("retention user count overflows".into()))
        }
        other => Err(HarnessError::UnsupportedRun(format!(
            "{} uses unsupported admission-runtime workload `{other}`",
            run.run_id
        ))),
    }
}

fn signing_scalar(value: u64) -> HarnessResult<SigningScalar> {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    SigningScalar::from_bytes(bytes)
        .map_err(|err| HarnessError::Runtime(format!("invalid generated signing scalar: {err}")))
}

/// Deterministic DLEQ nonce scalar derived from the run seed and the slot's
/// tx index, so identical configs replay identical certificates (D5).
/// Production callers use fresh randomness via `prove_dleq` instead.
fn dleq_nonce_scalar(seed: u64, tx_index: u64) -> SigningScalar {
    let mut rng = FixedRng::new(seed ^ tx_index.wrapping_mul(0xD1E9_5EED_0000_0001));
    loop {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        if let Ok(scalar) = SigningScalar::from_bytes(bytes) {
            return scalar;
        }
    }
}

fn replacement_blocks(removed: &[NewBlockEvent]) -> Vec<NewBlockEvent> {
    let mut parent_hash = removed
        .first()
        .map(|event| event.block.parent_hash)
        .unwrap_or(B256::ZERO);
    removed
        .iter()
        .enumerate()
        .map(|(index, event)| {
            let hash = reorg_hash(event.block.number, index as u64);
            let block = BlockInfo::new(
                event.block.number,
                hash,
                event.block.state_root,
                parent_hash,
                event.block.timestamp,
                event.block.base_fee_per_gas,
            );
            parent_hash = hash;
            NewBlockEvent::empty(block)
        })
        .collect()
}

fn reorg_hash(block_number: u64, index: u64) -> B256 {
    let mut bytes = [0u8; 32];
    bytes[0] = 0xA5;
    bytes[8..16].copy_from_slice(&block_number.to_be_bytes());
    bytes[24..32].copy_from_slice(&index.to_be_bytes());
    B256::from(bytes)
}

fn pool_config(run: &RunPlan) -> HarnessResult<PoolConfig> {
    let mut config = pool_config_for_proof(run)?;
    config.max_verified_size = usize_param(run, "pool_size", 4096)?;
    config.max_envelope_size = max_envelope_size(run, config.max_envelope_size)?;
    config.block_window = pool_block_window(run)?;
    config.reorg_horizon_blocks =
        params::optional_u64(&run.environment.params, "reorg_horizon_blocks")?
            .or(params::optional_u64(
                &run.workload.params,
                "prune_after_blocks",
            )?)
            .unwrap_or(config.block_window.max(64));
    config
        .validate()
        .map_err(|err| HarnessError::InvalidPlan(format!("invalid pool config: {err}")))?;
    Ok(config)
}

fn pool_config_for_proof(run: &RunPlan) -> HarnessResult<PoolConfig> {
    match run.proof.kind.as_str() {
        "insecure-native" | "sp1-compressed" => {
            Ok(PoolConfig::default().with_insecure_test_backends())
        }
        // The Groth16 manifest is admission-eligible and zero-knowledge, so it
        // must pass the production admission policy unchanged.
        "sp1-groth16" => Ok(PoolConfig::default()),
        other => Err(HarnessError::UnsupportedRun(format!(
            "{} uses unsupported proof kind `{other}` for admission-runtime",
            run.run_id
        ))),
    }
}

fn max_envelope_size(run: &RunPlan, default: usize) -> HarnessResult<usize> {
    let value = usize_param_from(&run.environment.params, "max_envelope_size")
        .or_else(|| usize_param_from(&run.workload.params, "max_envelope_size"))
        .transpose()?
        .unwrap_or(default);
    Ok(value.max(1))
}

fn pool_block_window(run: &RunPlan) -> HarnessResult<u64> {
    Ok(
        params::optional_u64(&run.environment.params, "block_window")?
            .or(params::optional_u64(
                &run.workload.params,
                "prune_after_blocks",
            )?)
            .unwrap_or(64),
    )
}

fn builder_capacity(run: &RunPlan) -> HarnessResult<usize> {
    let capacity = usize_param_from(&run.builder.params, "capacity")
        .or_else(|| usize_param_from(&run.workload.params, "builder_capacity"))
        .transpose()?
        .unwrap_or(usize::MAX);
    Ok(capacity.max(1))
}

fn workload_u64(run: &RunPlan, key: &str, default: u64) -> HarnessResult<u64> {
    params::optional_u64(&run.workload.params, key).map(|value| value.unwrap_or(default))
}

fn usize_param(run: &RunPlan, key: &str, default: usize) -> HarnessResult<usize> {
    let value = usize_param_from(&run.workload.params, key)
        .transpose()?
        .unwrap_or(default);
    Ok(value.max(1))
}

fn usize_param_from(
    params: &std::collections::BTreeMap<String, serde_json::Value>,
    key: &str,
) -> Option<HarnessResult<usize>> {
    params.get(key).map(|value| {
        let value = value.as_u64().ok_or_else(|| {
            HarnessError::InvalidPlan(format!("`{key}` must be a non-negative integer"))
        })?;
        usize::try_from(value)
            .map_err(|_| HarnessError::InvalidPlan(format!("`{key}` does not fit usize")))
    })
}

fn map_runtime<T, E: std::fmt::Display>(
    context: &str,
    f: impl FnOnce() -> Result<T, E>,
) -> HarnessResult<T> {
    f().map_err(|err| HarnessError::Runtime(format!("{context}: {err}")))
}

/// Smallest fee satisfying the pool's replacement bump over `value`,
/// mirroring `PublicMeta::has_replacement_bump` ceil arithmetic.
fn bumped_fee(value: u128, bump_pct: u64) -> u128 {
    value + (value * u128::from(bump_pct)).div_ceil(100)
}

fn u128_fee(value: U256) -> HarnessResult<u128> {
    u128::try_from(value)
        .map_err(|_| HarnessError::Runtime(format!("fee {value} does not fit u128")))
}

fn duration_ms(duration: Duration) -> String {
    (duration.as_secs_f64() * 1000.0).to_string()
}

fn duration_us(duration: Duration) -> String {
    (duration.as_secs_f64() * 1_000_000.0).to_string()
}

fn encoded_size(value: &impl CanonicalEncode) -> usize {
    let mut encoded = Vec::new();
    value.encode(&mut encoded);
    encoded.len()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::config::parse_plan_config;

    use super::*;

    #[test]
    fn steady_arrivals_runtime_emits_metrics_and_trace() {
        let config = r#"
name = "admission-runtime-smoke"
seed = 0

[environment]
kind = "local-synthetic"
users = 4

[workload]
kind = "steady-arrivals"
duration_blocks = 2
arrival_rate = 2
pool_size = 8

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
workers = 1

[builder]
kind = "local-builder"
capacity = 1

[measure]
metrics = ["admission-load"]
"#;
        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        let output = execute(&plan.runs[0]).unwrap();

        let value = |metric: &str| {
            output
                .metrics
                .iter()
                .find(|row| row.metric == metric)
                .unwrap_or_else(|| panic!("missing metric {metric}"))
                .value
        };
        assert_eq!(value("submitted_count"), 4.0);
        assert_eq!(value("admitted_count"), 4.0);
        assert_eq!(value("included_count"), 2.0);
        // throughput reduces against OBSERVED projected blocks (2), not the
        // configured duration.
        assert_eq!(value("throughput_per_block"), 1.0);
        assert_eq!(value("admission_wall_us_sample_count"), 4.0);
        assert_eq!(value("verify_wall_us_sample_count"), 4.0);
        assert!(value("admission_wall_us_p95") > 0.0);

        let dimensions = &output.metrics[0].dimensions;
        assert_eq!(dimensions["pool_policy"], "insecure-test");
        assert_eq!(dimensions["rng"], "deterministic-fixed");
        assert!(!dimensions.contains_key("input_workers"));

        let trace = output.trace.unwrap();
        assert_eq!(
            trace
                .events_of_kind(crate::runtime::events::BLOCK_PROJECTED)
                .count(),
            2
        );
        let first_submitted = trace
            .events
            .iter()
            .position(|event| event.kind == crate::runtime::events::SUBMITTED)
            .unwrap();
        let first_prepared = trace
            .events
            .iter()
            .position(|event| event.kind == crate::runtime::events::PREPARED)
            .unwrap();
        assert!(
            first_submitted < first_prepared,
            "submission intent must precede preparation"
        );
    }

    #[test]
    fn admission_runtime_rejects_multi_worker_plans() {
        let config = r#"
name = "admission-runtime-workers"
seed = 0

[environment]
kind = "local-synthetic"
users = 1

[workload]
kind = "steady-arrivals"
duration_blocks = 1
arrival_rate = 1

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
workers = 4

[builder]
kind = "local-builder"
capacity = 1

[measure]
metrics = ["admission-load"]
"#;
        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        let error = execute(&plan.runs[0]).expect_err("workers != 1 must fail");

        assert!(error.to_string().contains("single-threaded by design"));
    }

    /// Execute one invalid-mix run at `invalid_fraction = 0.5` and return its
    /// output; `total_transactions` doubles as the generated user count.
    fn invalid_mix_output(
        rejection_class: &str,
        total_transactions: u64,
        capacity: u64,
    ) -> ExecutionOutput {
        let config = format!(
            r#"
name = "invalid-runtime-smoke"
seed = 0

[environment]
kind = "local-synthetic"
users = {total_transactions}
block_window = 2

[workload]
kind = "invalid-mix"
total_transactions = {total_transactions}
invalid_fraction = 0.5
rejection_class = "{rejection_class}"
arrival_rate = 3
pool_size = 32

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
workers = 1

[builder]
kind = "local-builder"
capacity = {capacity}

[measure]
metrics = ["invalid-workload"]
"#
        );
        let plan = parse_plan_config(&config, "inline", &PathBuf::from("inline.toml")).unwrap();
        execute(&plan.runs[0]).unwrap()
    }

    #[test]
    fn invalid_mix_runtime_rejects_supported_invalid_classes() {
        for rejection_class in [
            "malformed-envelope",
            "invalid-proof",
            "duplicate-resubmission",
            "stale-anchor",
            "confirmed-nullifier-resubmission",
        ] {
            let output = invalid_mix_output(rejection_class, 6, 2);
            let rejected = output
                .metrics
                .iter()
                .find(|row| row.metric == "rejected_count")
                .unwrap()
                .value;

            assert!(rejected > 0.0, "{rejection_class} should reject");
            assert!(
                output
                    .metrics
                    .iter()
                    .any(|row| row.metric == "reject_wall_us_p95"
                        && row.dimensions.contains_key("rejection_code")),
                "{rejection_class} should emit per-code reject latency rows"
            );
            assert!(
                output
                    .metrics
                    .iter()
                    .any(|row| row.metric == "valid_admission_wall_us_p95" && row.value > 0.0),
                "{rejection_class} should emit wall-clock valid admission latency"
            );
            let trace = output.trace.unwrap();
            assert!(
                trace
                    .events_of_kind(crate::runtime::events::REJECTED)
                    .any(
                        |event| event.fields.get("rejection_class").map(String::as_str)
                            == Some(rejection_class)
                    )
            );
            assert!(
                trace
                    .events_of_kind(crate::runtime::events::REJECTED)
                    .all(|event| event.fields.contains_key("boundary")
                        && event.fields.contains_key("wall_us"))
            );
        }
    }

    #[test]
    fn underpriced_public_meta_rejects_pre_proof_without_verifier() {
        let output = invalid_mix_output("underpriced-public-meta", 4, 4);
        let trace = output.trace.unwrap();
        let rejected = trace
            .events_of_kind(crate::runtime::events::REJECTED)
            .collect::<Vec<_>>();

        assert_eq!(rejected.len(), 2);
        for event in &rejected {
            assert_eq!(
                event.fields["rejection_code"],
                "fee_cap_below_anchor_base_fee"
            );
            assert_eq!(event.fields["boundary"], "pre-proof");
            assert_eq!(
                event.fields["verifier_checked"], "false",
                "verifier count must be unchanged for underpriced meta"
            );
            assert!(!event.fields.contains_key("verify_us"));
            assert_eq!(event.fields["rejection_class"], "underpriced-public-meta");
        }
    }

    #[test]
    fn insufficient_replacement_bump_rejects_pre_proof() {
        let output = invalid_mix_output("insufficient-replacement-bump", 4, 8);
        let trace = output.trace.unwrap();
        let rejected = trace
            .events_of_kind(crate::runtime::events::REJECTED)
            .collect::<Vec<_>>();

        assert_eq!(rejected.len(), 2);
        for event in &rejected {
            assert_eq!(event.fields["rejection_code"], "replacement_rejected");
            assert_eq!(event.fields["boundary"], "pre-proof");
            assert_eq!(
                event.fields["verifier_checked"], "false",
                "verifier count must be unchanged for an insufficient bump"
            );
            assert!(!event.fields.contains_key("verify_us"));
            assert_eq!(
                event.fields["rejection_class"],
                "insufficient-replacement-bump"
            );
        }
        // The seed entries stay in place: no admission was a replacement.
        assert!(
            trace
                .events_of_kind(crate::runtime::events::ADMITTED)
                .all(|event| event.fields["result"] == "verified")
        );
    }

    #[test]
    fn equivocation_replacement_replaces_pending_same_slot_entry() {
        let output = invalid_mix_output("equivocation-replacement", 4, 8);
        let trace = output.trace.as_ref().unwrap();

        // This class succeeds by design: the observable outcome is the
        // replacement, not a rejection.
        assert_eq!(
            trace
                .events_of_kind(crate::runtime::events::REJECTED)
                .count(),
            0
        );
        let replaced = trace
            .events_of_kind(crate::runtime::events::ADMITTED)
            .filter(|event| event.fields["result"] == "replaced")
            .collect::<Vec<_>>();
        assert_eq!(replaced.len(), 2);
        for event in &replaced {
            // Same slot: the replacement keeps the nullifier it displaced.
            assert_eq!(event.fields["nullifier"], event.fields["old_nullifier"]);
            assert!(
                event.fields.contains_key("verify_us"),
                "the replacement proof must be verified"
            );
            let seed = trace
                .events_of_kind(crate::runtime::events::ADMITTED)
                .find(|candidate| {
                    candidate.fields["result"] == "verified"
                        && candidate.fields["nullifier"] == event.fields["old_nullifier"]
                })
                .expect("a verified seed admission must precede the replacement");
            assert_ne!(
                seed.fields["tx_commit"], event.fields["tx_commit"],
                "the replacement must be a distinct transaction"
            );
            // The displaced envelope's projection record was replaced: only
            // the replacement reaches inclusion.
            assert!(
                trace
                    .events_of_kind(crate::runtime::events::INCLUDED)
                    .all(|included| included.fields["tx_commit"] != seed.fields["tx_commit"])
            );
            assert!(
                trace
                    .events_of_kind(crate::runtime::events::INCLUDED)
                    .any(|included| included.fields["tx_commit"] == event.fields["tx_commit"])
            );
        }
        let replacement_count = output
            .metrics
            .iter()
            .find(|row| row.metric == "replacement_observed_count")
            .unwrap()
            .value;
        assert_eq!(replacement_count, 2.0);
    }

    #[test]
    fn mixed_class_rotation_exercises_all_classes() {
        let output = invalid_mix_output("mixed", 16, 8);
        let trace = output.trace.unwrap();

        let submitted_classes = trace
            .events_of_kind(crate::runtime::events::SUBMITTED)
            .filter_map(|event| event.fields.get("rejection_class"))
            .filter(|class| !class.is_empty())
            .cloned()
            .collect::<BTreeSet<_>>();
        assert_eq!(
            submitted_classes.len(),
            INVALID_MIX_CLASSES.len(),
            "16 tx at fraction 0.5 must rotate through every class once: {submitted_classes:?}"
        );

        let codes = trace
            .events_of_kind(crate::runtime::events::REJECTED)
            .map(|event| event.fields["rejection_code"].clone())
            .collect::<BTreeSet<_>>();
        assert!(
            codes.len() >= 4,
            "mixed run must reject with multiple distinct codes: {codes:?}"
        );
        assert!(codes.contains("fee_cap_below_anchor_base_fee"));
        assert!(codes.contains("replacement_rejected"));
        assert!(
            trace
                .events_of_kind(crate::runtime::events::ADMITTED)
                .any(|event| event.fields["result"] == "replaced"),
            "mixed run must observe the equivocation replacement"
        );
    }

    #[test]
    fn duplicate_slot_runtime_emits_conflict_metrics() {
        let config = r#"
name = "duplicate-slot-smoke"
seed = 0

[environment]
kind = "local-synthetic"
users = 3

[workload]
kind = "duplicate-slot"
slots = 3
attempts_per_slot = 3
include_plaintext_compatible = 0

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
workers = 1

[builder]
kind = "local-builder"
capacity = 3

[measure]
metrics = ["nullifier-conflict"]
"#;
        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        let output = execute(&plan.runs[0]).unwrap();
        let value = |metric: &str| {
            output
                .metrics
                .iter()
                .find(|row| row.metric == metric)
                .unwrap_or_else(|| panic!("missing metric {metric}"))
                .value
        };

        assert_eq!(value("nullifier_conflict_rejection_count"), 6.0);
        assert!(
            !output
                .metrics
                .iter()
                .any(|row| row.metric == "shared_namespace_path_count"),
            "shared_namespace_path_count was an asserted constant, not an observation"
        );
        // Encrypted-only run: one OBSERVED namespace path, zero plaintext
        // confirmations — reduced from the trace, not constants.
        assert_eq!(value("namespace_paths_observed"), 1.0);
        assert_eq!(value("plaintext_confirmed_count"), 0.0);
        assert_eq!(value("encrypted_pending_removed_by_plaintext_count"), 0.0);
        assert!(
            output
                .trace
                .unwrap()
                .events_of_kind(crate::runtime::events::CONFIRMED_ARTIFACT)
                .count()
                > 0
        );
    }

    #[test]
    fn duplicate_slot_runtime_converges_plaintext_and_encrypted_namespaces() {
        let config = r#"
name = "duplicate-slot-plaintext"
seed = 0

[environment]
kind = "local-synthetic"
users = 4

[workload]
kind = "duplicate-slot"
slots = 4
attempts_per_slot = 2
include_plaintext_compatible = 2

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
workers = 1

[builder]
kind = "local-builder"
capacity = 4

[measure]
metrics = ["nullifier-conflict"]
"#;
        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        let output = execute(&plan.runs[0]).unwrap();
        let value = |metric: &str| {
            output
                .metrics
                .iter()
                .find(|row| row.metric == metric)
                .unwrap_or_else(|| panic!("missing metric {metric}"))
                .value
        };

        // (d) namespace reduction observes both paths plus the plaintext
        // confirmations and pending-entry removals.
        assert_eq!(value("namespace_paths_observed"), 2.0);
        assert_eq!(value("plaintext_confirmed_count"), 2.0);
        assert_eq!(value("encrypted_pending_removed_by_plaintext_count"), 2.0);
        // Conflict metrics still reduce from the encrypted-only portion:
        // 2 encrypted slots x 1 duplicate attempt each.
        assert_eq!(value("nullifier_conflict_rejection_count"), 2.0);

        let trace = output.trace.as_ref().unwrap();
        let certificates = trace
            .events_of_kind(crate::runtime::events::PLAINTEXT_CERTIFICATE_OBSERVED)
            .collect::<Vec<_>>();
        assert_eq!(certificates.len(), 2);
        for event in &certificates {
            assert_eq!(event.fields["path"], "plaintext-dleq");
            assert_eq!(event.fields["certificate_verified"], "true");
            assert!(!event.fields["tx_signing_hash"].is_empty());
            // (a) namespace convergence: the certificate's nullifier equals
            // the nullifier ADMITTED through the encrypted pipeline for the
            // same slot (joined on tx_index).
            let admitted = trace
                .events_of_kind(crate::runtime::events::ADMITTED)
                .find(|candidate| candidate.tx_index == event.tx_index)
                .expect("encrypted admission precedes the plaintext certificate");
            assert_eq!(admitted.fields["nullifier"], event.fields["nullifier"]);
            // The encrypted envelope for a plaintext-consumed slot is never
            // projected to inclusion.
            assert!(
                trace
                    .events_of_kind(crate::runtime::events::INCLUDED)
                    .all(|included| included.tx_index != event.tx_index)
            );
        }
        // (b) the pending encrypted entry is gone after the plaintext
        // confirmation, observed on the plaintext-path confirmed_artifact.
        let plaintext_confirmed = trace
            .events_of_kind(crate::runtime::events::CONFIRMED_ARTIFACT)
            .filter(|event| event.fields.get("path").map(String::as_str) == Some("plaintext-dleq"))
            .collect::<Vec<_>>();
        assert_eq!(plaintext_confirmed.len(), 2);
        for event in &plaintext_confirmed {
            assert_eq!(event.fields["nullifier_confirmed"], "true");
            assert_eq!(event.fields["encrypted_pending_removed"], "true");
        }
        // (c) both namespace paths appear on slot-consuming events.
        let paths = trace
            .events_of_kind(crate::runtime::events::CONFIRMED_ARTIFACT)
            .map(|event| event.fields["path"].clone())
            .collect::<BTreeSet<_>>();
        assert!(paths.contains("encrypted"));
        assert!(paths.contains("plaintext-dleq"));
        assert_eq!(paths.len(), 2);
    }

    #[test]
    fn retention_trace_runtime_observes_prune_and_reorg() {
        let config = r#"
name = "retention-smoke"
seed = 0

[environment]
kind = "local-synthetic"
users = 6
block_window = 2
reorg_horizon_blocks = 2

[workload]
kind = "retention-trace"
initial_pool = 4
duration_blocks = 4
prune_after_blocks = 2
reorg_depth = 2

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
workers = 1

[builder]
kind = "local-builder"
capacity = 4

[measure]
metrics = ["retention-reorg"]
"#;
        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        let output = execute(&plan.runs[0]).unwrap();
        let value = |metric: &str| {
            output
                .metrics
                .iter()
                .find(|row| row.metric == metric)
                .unwrap_or_else(|| panic!("missing metric {metric}"))
                .value
        };

        assert!(value("confirmed_store_pruned") > 0.0);
        assert_eq!(value("confirmed_store_rolled_back"), 2.0);
        assert!(value("verified_pool_evicted_count") >= 0.0);
        let trace = output.trace.unwrap();
        assert_eq!(
            trace
                .events_of_kind(crate::runtime::events::REORG_APPLIED)
                .count(),
            1
        );
        assert_eq!(
            trace
                .events_of_kind(crate::runtime::events::RETENTION_OBSERVED)
                .count(),
            3
        );
    }

    #[test]
    fn opening_lifecycle_runtime_exercises_all_five_states() {
        let config = r#"
name = "opening-smoke"
seed = 0

[environment]
kind = "local-synthetic"
users = 8
block_window = 8

[workload]
kind = "opening-lifecycle"
entries = 8

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
workers = 1

[builder]
kind = "local-builder"

[measure]
metrics = ["opening-lifecycle"]
"#;
        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        let output = execute(&plan.runs[0]).unwrap();
        let value = |metric: &str| {
            output
                .metrics
                .iter()
                .find(|row| row.metric == metric)
                .unwrap_or_else(|| panic!("missing metric {metric}"))
                .value
        };

        // 8 entries partition into 2 per outcome (index % 4).
        assert_eq!(value("opened_valid_count"), 2.0);
        assert_eq!(value("opened_invalid_ciphertext_count"), 2.0);
        assert_eq!(value("opened_invalid_payload_commitment_count"), 2.0);
        assert_eq!(value("expired_unopened_count"), 2.0);
        assert_eq!(value("admitted_pre_decryption_count"), 2.0);
        assert_eq!(value("opening_wall_us_sample_count"), 6.0);
        assert!(value("opening_wall_us_p95") > 0.0);
        // The expiry phase evicts every stale-anchored entry: the 2 expired
        // unopened ones plus the 6 already-opened ones.
        assert_eq!(value("evicted_count"), 8.0);
        assert_eq!(
            output.metrics[0].dimensions["opening_adapter_tiers"],
            "secp256k1-ecies+abstract-no-binding"
        );

        // All five §10.3 states appear in the trace: three via real
        // `apply_opening` outcomes, `admitted_pre_decryption` via the
        // explicit pre-expiry observation, `expired_unopened` via the
        // chain-event summary field (+ evicted events).
        let trace = output.trace.unwrap();
        let applied_states = trace
            .events_of_kind(crate::runtime::events::OPENING_APPLIED)
            .map(|event| event.fields["state"].clone())
            .collect::<BTreeSet<_>>();
        assert_eq!(
            applied_states,
            BTreeSet::from([
                "opened_valid".to_owned(),
                "opened_invalid_ciphertext".to_owned(),
                "opened_invalid_payload_commitment".to_owned(),
            ])
        );
        for event in trace.events_of_kind(crate::runtime::events::OPENING_APPLIED) {
            assert!(!event.fields["nullifier"].is_empty());
            assert!(!event.fields["tx_commit"].is_empty());
            assert!(!event.fields["transcript_hash"].is_empty());
            assert!(event.fields["wall_us"].parse::<f64>().unwrap() > 0.0);
            let expected_adapter = if event.fields["state"] == "opened_invalid_payload_commitment" {
                "abstract-no-binding"
            } else {
                "secp256k1-ecies"
            };
            assert_eq!(event.fields["opening_adapter"], expected_adapter);
        }
        let observed = trace
            .events_of_kind(crate::runtime::events::OPENING_STATE_OBSERVED)
            .collect::<Vec<_>>();
        assert_eq!(observed.len(), 2);
        for event in &observed {
            assert_eq!(event.fields["state"], "admitted_pre_decryption");
            assert_eq!(event.fields["pool_contains"], "true");
        }
        let expired_observed = trace
            .events_of_kind(crate::runtime::events::BLOCK_PROJECTED)
            .map(|event| event.fields["expired_unopened"].parse::<u64>().unwrap())
            .sum::<u64>();
        assert_eq!(expired_observed, 2);
        assert_eq!(
            trace
                .events_of_kind(crate::runtime::events::EVICTED)
                .count(),
            8
        );
    }

    #[test]
    fn opening_lifecycle_rejects_too_few_entries() {
        let config = r#"
name = "opening-too-small"
seed = 0

[environment]
kind = "local-synthetic"
users = 4

[workload]
kind = "opening-lifecycle"
entries = 3

[input]
kind = "generated-eip1559"

[path]
kind = "admission-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
workers = 1

[builder]
kind = "local-builder"

[measure]
metrics = ["opening-lifecycle"]
"#;
        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        let error = execute(&plan.runs[0]).expect_err("entries < 4 must fail");

        assert!(
            error.to_string().contains("entries"),
            "unexpected error: {error}"
        );
    }
}
