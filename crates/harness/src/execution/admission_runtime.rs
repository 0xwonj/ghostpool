use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, U256};
use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_chain::ethereum::{
    LocalSyntheticAccount, LocalSyntheticAccountTransition, LocalSyntheticBlockProjection,
    LocalSyntheticChainProvider, LocalSyntheticIncludedCandidate, LocalSyntheticProjectionMode,
    LocalSyntheticSnapshotBuilder,
};
use ghostpool_chain::{
    AnchorPolicy, BlockId, BlockInfo, ChainAnchorProvider, ChainEvent, ChainView, NewBlockEvent,
    ReorgEvent, StateProvider,
};
use ghostpool_client::{
    ChainAccountWitnessProvider, ClientConfig, GhostPoolClient, InMemorySignerWitnessProvider,
    PrepareEncryptedTransactionRequest, Secp256k1EciesEncryptionAdapter, SignedEip1559TxBuilder,
};
use ghostpool_crypto::SigningScalar;
use ghostpool_mempool::{GhostPool, NullifierChecker, PoolConfig, SubmitResult, TransactionOrigin};
use ghostpool_primitives::{
    CanonicalEncode, ChainAnchor, CiphertextCommitment, ConfirmedNullifierArtifact, DomainBinding,
    LeafProof, NullifierIndex, TxCommit,
};
use ghostpool_proof_types::ProofBackendManifest;
use ghostpool_prover::LeafProver;
use ghostpool_verifier::{LeafVerifier, ProofReport, VerifyResult};
use rand_core::{CryptoRng, RngCore};

use crate::error::{HarnessError, HarnessResult};
use crate::execution::ExecutionOutput;
use crate::metrics::{MetricRow, metric_row};
use crate::params;
use crate::plan::RunPlan;
use crate::proof::RuntimeProver;
use crate::runtime::trace::{EventRef, RuntimeTrace, fields};

const EVIDENCE_KIND: &str = "local-synthetic-runtime";
const INPUT_SET: &str = "generated-eip1559";
const DEFAULT_NONCE: u64 = 7;
const DEFAULT_BALANCE: u64 = 1_000_000_000;

pub fn execute(run: &RunPlan) -> HarnessResult<ExecutionOutput> {
    validate_run_shape(run)?;
    let executor = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|err| HarnessError::Runtime(format!("failed to create async runtime: {err}")))?;
    executor.block_on(async {
        let mut runtime = AdmissionRuntime::new(run).await?;
        runtime.run().await
    })
}

fn validate_run_shape(run: &RunPlan) -> HarnessResult<()> {
    expect_kind("environment", &run.environment.kind, "local-synthetic", run)?;
    expect_kind("input", &run.input.kind, "generated-eip1559", run)?;
    expect_kind("path", &run.path.kind, "admission-runtime", run)?;
    expect_supported_kind(
        "proof",
        &run.proof.kind,
        &["insecure-native", "sp1-compressed"],
        run,
    )?;
    expect_kind("verifier", &run.verifier.kind, "matching", run)?;
    expect_kind("builder", &run.builder.kind, "local-builder", run)?;
    match run.workload.kind.as_str() {
        "steady-arrivals" => require_measurement(run, "admission-load")?,
        "invalid-mix" => require_measurement(run, "invalid-workload")?,
        "duplicate-slot" => require_measurement(run, "nullifier-conflict")?,
        "retention-trace" => require_measurement(run, "retention-reorg")?,
        other => {
            return Err(HarnessError::UnsupportedRun(format!(
                "{} uses unsupported workload `{other}` for admission-runtime",
                run.run_id
            )));
        }
    }

    Ok(())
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
    tx_records: Vec<TxRecord>,
    projected_events: Vec<NewBlockEvent>,
    backlog_samples: Vec<f64>,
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
        map_runtime("apply initial block to pool", || {
            pool.apply_chain_event(&initial_event)
        })?;

        Ok(Self {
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
            tx_records: Vec::new(),
            projected_events: Vec::new(),
            backlog_samples: Vec::new(),
            next_user_index: 0,
            next_tx_index: 0,
        })
    }

    async fn run(&mut self) -> HarnessResult<ExecutionOutput> {
        match self.run.workload.kind.as_str() {
            "steady-arrivals" => self.run_steady_arrivals().await,
            "invalid-mix" => self.run_invalid_mix().await,
            "duplicate-slot" => self.run_duplicate_slots().await,
            "retention-trace" => self.run_retention_trace().await,
            other => Err(HarnessError::UnsupportedRun(format!(
                "{} uses unsupported admission-runtime workload `{other}`",
                self.run.run_id
            ))),
        }
    }

    async fn run_steady_arrivals(&mut self) -> HarnessResult<ExecutionOutput> {
        let duration_blocks = workload_u64(self.run, "duration_blocks", 1)?;
        let arrival_rate = workload_u64(self.run, "arrival_rate", 1)?;

        for _ in 0..duration_blocks {
            for _ in 0..arrival_rate {
                self.submit_next_valid().await?;
            }
            self.project_next_block()?;
        }

        let mut metrics = self.admission_metrics()?;
        metrics.extend(self.optional_bandwidth_metrics()?);
        Ok(ExecutionOutput {
            metrics,
            trace: Some(self.trace.clone()),
        })
    }

    async fn run_invalid_mix(&mut self) -> HarnessResult<ExecutionOutput> {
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
        let arrival_rate = workload_u64(self.run, "arrival_rate", 32)?.max(1);
        let mut invalid_emitted = 0_u64;
        let mut submitted_in_block = 0_u64;

        for logical_index in 0..total_transactions {
            let should_emit_invalid = invalid_emitted < invalid_target
                && (invalid_emitted + 1) * total_transactions
                    <= (logical_index + 1) * invalid_target;
            if should_emit_invalid {
                self.submit_next_invalid(&rejection_class).await?;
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

        let mut metrics = self.invalid_metrics(&rejection_class)?;
        metrics.extend(self.optional_bandwidth_metrics()?);
        Ok(ExecutionOutput {
            metrics,
            trace: Some(self.trace.clone()),
        })
    }

    async fn run_duplicate_slots(&mut self) -> HarnessResult<ExecutionOutput> {
        let slots = workload_u64(self.run, "slots", 1)?;
        let attempts_per_slot = workload_u64(self.run, "attempts_per_slot", 2)?.max(1);
        let plaintext_compatible =
            params::optional_u64(&self.run.workload.params, "include_plaintext_compatible")?
                .unwrap_or(0);
        if plaintext_compatible != 0 {
            return Err(HarnessError::UnsupportedRun(
                "duplicate-slot runtime currently exercises encrypted admission only".into(),
            ));
        }

        for _ in 0..slots {
            self.submit_duplicate_slot(attempts_per_slot).await?;
            self.project_next_block()?;
        }

        let mut metrics = self.nullifier_conflict_metrics()?;
        metrics.extend(self.optional_bandwidth_metrics()?);
        Ok(ExecutionOutput {
            metrics,
            trace: Some(self.trace.clone()),
        })
    }

    async fn run_retention_trace(&mut self) -> HarnessResult<ExecutionOutput> {
        let initial_pool = workload_u64(self.run, "initial_pool", 1)?;
        let duration_blocks = workload_u64(self.run, "duration_blocks", 1)?;
        let reorg_depth = workload_u64(self.run, "reorg_depth", 1)?;

        let retention_start = self.tx_records.len();
        for _ in 0..initial_pool {
            self.submit_next_valid().await?;
        }
        self.project_until_included(retention_start, initial_pool as usize)?;
        let retained_nullifiers = self.tx_records[retention_start..]
            .iter()
            .filter_map(|record| record.nullifier)
            .collect::<Vec<_>>();
        let initially_confirmed = retained_nullifiers
            .iter()
            .filter(|nullifier| self.pool.is_confirmed(nullifier))
            .count();

        for _ in 0..duration_blocks {
            self.append_empty_block_event()?;
        }
        let retained_after_prune = retained_nullifiers
            .iter()
            .filter(|nullifier| self.pool.is_confirmed(nullifier))
            .count();

        let reorg_start = self.tx_records.len();
        let projected_start = self.projected_events.len();
        for _ in 0..reorg_depth {
            self.submit_next_valid().await?;
        }
        self.project_until_included(reorg_start, reorg_depth as usize)?;
        let reorg_nullifiers = self.tx_records[reorg_start..]
            .iter()
            .filter_map(|record| record.nullifier)
            .collect::<Vec<_>>();
        let removed = self.projected_events[projected_start..]
            .iter()
            .filter(|event| !event.confirmed_nullifier_artifacts.is_empty())
            .cloned()
            .collect::<Vec<_>>();
        self.apply_reorg_removing(removed)?;
        let rollback_count = reorg_nullifiers
            .iter()
            .filter(|nullifier| !self.pool.is_confirmed(nullifier))
            .count();

        let mut metrics = self.retention_reorg_metrics(RetentionObservation {
            retained_count: retained_after_prune,
            pruned_count: initially_confirmed.saturating_sub(retained_after_prune),
            rollback_count,
            final_pool_size: self.pool.stats().verified_count,
        })?;
        metrics.extend(self.optional_bandwidth_metrics()?);
        Ok(ExecutionOutput {
            metrics,
            trace: Some(self.trace.clone()),
        })
    }

    async fn submit_next_valid(&mut self) -> HarnessResult<()> {
        let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
        let prepared = self
            .prepare_envelope(&user, anchor, nonce, tx_index)
            .await?;
        self.submit_prepared(PreparedSubmission {
            tx_index,
            user,
            nonce,
            prepared,
            class: TxClass::Valid,
            rejection_class: None,
            record_projection: true,
        })
        .await
    }

    async fn submit_next_invalid(&mut self, rejection_class: &str) -> HarnessResult<()> {
        match rejection_class {
            "malformed-envelope" => {
                let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
                let mut prepared = self
                    .prepare_envelope(&user, anchor, nonce, tx_index)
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
                    record_projection: false,
                })
                .await
            }
            "invalid-proof" => {
                let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
                let mut prepared = self
                    .prepare_envelope(&user, anchor, nonce, tx_index)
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
                    record_projection: false,
                })
                .await
            }
            "duplicate-nullifier" => {
                let (seed_tx_index, user, anchor, nonce) = self.next_submission_context()?;
                let prepared = self
                    .prepare_envelope(&user, anchor, nonce, seed_tx_index)
                    .await?;
                let duplicate = prepared.clone();
                self.submit_prepared(PreparedSubmission {
                    tx_index: seed_tx_index,
                    user: user.clone(),
                    nonce,
                    prepared,
                    class: TxClass::Valid,
                    rejection_class: None,
                    record_projection: true,
                })
                .await?;

                let duplicate_tx_index = self.next_tx_index;
                self.next_tx_index += 1;
                self.submit_prepared(PreparedSubmission {
                    tx_index: duplicate_tx_index,
                    user,
                    nonce,
                    prepared: duplicate,
                    class: TxClass::Invalid,
                    rejection_class: Some(rejection_class.to_owned()),
                    record_projection: false,
                })
                .await
            }
            "stale-anchor" => {
                let (tx_index, user, anchor, nonce) = self.next_submission_context()?;
                let prepared = self
                    .prepare_envelope(&user, anchor, nonce, tx_index)
                    .await?;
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
                    record_projection: false,
                })
                .await
            }
            "confirmed-nullifier-resubmission" => {
                let (seed_tx_index, user, anchor, nonce) = self.next_submission_context()?;
                let prepared = self
                    .prepare_envelope(&user, anchor, nonce, seed_tx_index)
                    .await?;
                let duplicate = prepared.clone();
                let start_index = self.tx_records.len();
                self.submit_prepared(PreparedSubmission {
                    tx_index: seed_tx_index,
                    user: user.clone(),
                    nonce,
                    prepared,
                    class: TxClass::Valid,
                    rejection_class: None,
                    record_projection: true,
                })
                .await?;
                self.project_until_included(start_index, 1)?;

                let duplicate_tx_index = self.next_tx_index;
                self.next_tx_index += 1;
                self.submit_prepared(PreparedSubmission {
                    tx_index: duplicate_tx_index,
                    user,
                    nonce,
                    prepared: duplicate,
                    class: TxClass::Invalid,
                    rejection_class: Some(rejection_class.to_owned()),
                    record_projection: false,
                })
                .await
            }
            other => Err(HarnessError::UnsupportedRun(format!(
                "{} uses unsupported rejection_class `{other}`",
                self.run.run_id
            ))),
        }
    }

    async fn submit_duplicate_slot(&mut self, attempts_per_slot: u64) -> HarnessResult<()> {
        let (seed_tx_index, user, anchor, nonce) = self.next_submission_context()?;
        let prepared = self
            .prepare_envelope(&user, anchor, nonce, seed_tx_index)
            .await?;
        self.submit_prepared(PreparedSubmission {
            tx_index: seed_tx_index,
            user: user.clone(),
            nonce,
            prepared: prepared.clone(),
            class: TxClass::Valid,
            rejection_class: None,
            record_projection: true,
        })
        .await?;

        for _ in 1..attempts_per_slot {
            let tx_index = self.next_tx_index;
            self.next_tx_index += 1;
            self.submit_prepared(PreparedSubmission {
                tx_index,
                user: user.clone(),
                nonce,
                prepared: prepared.clone(),
                class: TxClass::Invalid,
                rejection_class: Some("duplicate-nullifier".to_owned()),
                record_projection: false,
            })
            .await?;
        }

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

    async fn submit_prepared(&mut self, submission: PreparedSubmission) -> HarnessResult<()> {
        let PreparedSubmission {
            tx_index,
            user,
            nonce,
            prepared,
            class,
            rejection_class,
            record_projection,
        } = submission;
        self.trace.push(
            "submit_intent",
            self.event_ref(Some(tx_index), Some(user.index)),
            fields([
                (
                    "anchor_block",
                    prepared.envelope.anchor_block_number().to_string(),
                ),
                ("nonce", nonce.to_string()),
                ("class", class.as_str().to_owned()),
                (
                    "rejection_class",
                    rejection_class.clone().unwrap_or_default(),
                ),
            ]),
        );
        self.trace.push(
            "input_prepared",
            self.event_ref(Some(tx_index), Some(user.index)),
            fields([
                ("nullifier", prepared.envelope.nullifier().to_string()),
                ("tx_commit", prepared.envelope.tx_commit().to_string()),
                ("proof_backend", self.prover.backend_label().to_owned()),
                ("proof_mode", self.prover.mode_label().to_owned()),
                ("manifest_hash", self.prover.manifest_hash_label()),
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
            ]),
        );

        let nullifier = prepared.envelope.nullifier();
        let tx_commit = prepared.envelope.tx_commit();
        let ciphertext_commitment = prepared.envelope.ciphertext_commitment();
        let verifier_count_before = self.verifier.count();
        let result = self
            .pool
            .submit(TransactionOrigin::External, prepared.envelope)
            .await;
        let verifier_checked = self.verifier.count() > verifier_count_before;

        let mut record = TxRecord {
            tx_index,
            class,
            nullifier: Some(nullifier),
            rejection_class: rejection_class.clone(),
            admitted_block: None,
            included_block: None,
            rejected_block: None,
            rejection_code: None,
            verifier_checked,
        };

        match result {
            Ok(SubmitResult::Verified) => {
                let admitted_block = self.current_height();
                record.admitted_block = Some(admitted_block);
                if record_projection {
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
                            admitted_block,
                            ciphertext_commitment,
                        },
                    );
                } else {
                    self.pool.remove_raw_envelope(&nullifier);
                }
                self.trace.push(
                    "admitted",
                    self.event_ref(Some(tx_index), Some(user.index)),
                    fields([
                        ("nullifier", nullifier.to_string()),
                        ("tx_commit", tx_commit.to_string()),
                        ("result", "verified".to_owned()),
                        ("class", class.as_str().to_owned()),
                    ]),
                );
            }
            Ok(SubmitResult::Replaced { old_nullifier }) => {
                let admitted_block = self.current_height();
                record.admitted_block = Some(admitted_block);
                self.trace.push(
                    "admitted",
                    self.event_ref(Some(tx_index), Some(user.index)),
                    fields([
                        ("nullifier", nullifier.to_string()),
                        ("tx_commit", tx_commit.to_string()),
                        ("result", "replaced".to_owned()),
                        ("old_nullifier", old_nullifier.to_string()),
                        ("class", class.as_str().to_owned()),
                    ]),
                );
            }
            Err(err) => {
                let reason = err.to_string();
                let code = err.rejection_code().as_str().to_owned();
                record.rejection_code = Some(code.clone());
                record.rejected_block = Some(self.current_height());
                self.trace.push(
                    "rejected",
                    self.event_ref(Some(tx_index), Some(user.index)),
                    fields([
                        ("nullifier", nullifier.to_string()),
                        ("tx_commit", tx_commit.to_string()),
                        ("rejection_code", code),
                        ("rejection_class", rejection_class.unwrap_or_default()),
                        ("verifier_checked", verifier_checked.to_string()),
                        ("reason", reason),
                    ]),
                );
            }
        }
        self.tx_records.push(record);
        Ok(())
    }

    async fn prepare_envelope(
        &self,
        user: &RuntimeUser,
        anchor: ChainAnchor,
        nonce: u64,
        tx_index: u64,
    ) -> HarnessResult<ghostpool_client::PreparedEncryptedTransaction> {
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
        let signed_tx =
            SignedEip1559TxBuilder::new(user.secret.clone(), nonce, Address::repeat_byte(0x42))
                .sign(self.domain.chain_id)
                .map_err(|err| {
                    HarnessError::Runtime(format!("failed to sign generated tx: {err}"))
                })?;
        client
            .prepare_encrypted_transaction(PrepareEncryptedTransactionRequest {
                signed_eip1559_tx: signed_tx,
                anchor,
                encryption_context: Bytes::new(),
            })
            .await
            .map_err(|err| HarnessError::Runtime(format!("failed to prepare encrypted tx: {err}")))
    }

    fn project_next_block(&mut self) -> HarnessResult<()> {
        let candidates = map_runtime("snapshot encrypted inclusion candidates", || {
            self.pool.encrypted_inclusion_candidates()
        })?;
        self.backlog_samples.push(candidates.len() as f64);

        let capacity = builder_capacity(self.run)?;
        let selected = candidates.into_iter().take(capacity).collect::<Vec<_>>();
        self.trace.push(
            "candidate_snapshot",
            self.event_ref(None, None),
            fields([
                (
                    "candidate_count",
                    self.backlog_samples.last().unwrap().to_string(),
                ),
                ("selected_count", selected.len().to_string()),
                ("capacity", capacity.to_string()),
            ]),
        );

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
            self.mark_included(record.tx_index, self.current_height() + 1);
            self.trace.push(
                "candidate_selected",
                self.event_ref(Some(record.tx_index), Some(record.user_index)),
                fields([
                    ("nullifier", candidate.nullifier.to_string()),
                    ("tx_commit", candidate.tx_commit.to_string()),
                    (
                        "ciphertext_commitment",
                        record.ciphertext_commitment.to_string(),
                    ),
                    ("admitted_block", record.admitted_block.to_string()),
                    ("builder_visible_candidate_bytes", "96".to_owned()),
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
        map_runtime("apply projected block to pool", || {
            self.pool.apply_chain_event(&event)
        })?;
        self.trace.push(
            "block_projected",
            EventRef {
                logical_time: receipt.block.number,
                block_number: Some(receipt.block.number),
                tx_index: None,
                user_index: None,
            },
            fields([
                ("included_count", included_candidates.len().to_string()),
                ("confirmed_count", confirmed_artifacts.len().to_string()),
                ("pool_size", self.pool.stats().verified_count.to_string()),
            ]),
        );
        for artifact in confirmed_artifacts {
            let artifact_bytes = encoded_size(&artifact);
            self.trace.push(
                "confirmed_nullifier",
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
                ]),
            );
        }
        self.trace.push(
            "pool_snapshot",
            self.event_ref(None, None),
            fields([
                (
                    "verified_count",
                    self.pool.stats().verified_count.to_string(),
                ),
                (
                    "verified_size_bytes",
                    self.pool.stats().verified_size_bytes.to_string(),
                ),
            ]),
        );
        self.projected_events.push(new_block_event);

        Ok(())
    }

    fn project_until_included(&mut self, start_index: usize, target: usize) -> HarnessResult<()> {
        let mut previous_included = 0;
        while self.tx_records[start_index..]
            .iter()
            .filter(|record| record.included_block.is_some())
            .count()
            < target
        {
            self.project_next_block()?;
            let included = self.tx_records[start_index..]
                .iter()
                .filter(|record| record.included_block.is_some())
                .count();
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

    fn append_empty_block_event(&mut self) -> HarnessResult<()> {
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
        map_runtime("apply empty block to pool", || {
            self.pool.apply_chain_event(&event)
        })?;
        self.trace.push(
            "empty_block_projected",
            EventRef {
                logical_time: receipt.block.number,
                block_number: Some(receipt.block.number),
                tx_index: None,
                user_index: None,
            },
            fields([("pool_size", self.pool.stats().verified_count.to_string())]),
        );
        self.projected_events.push(new_block_event);
        Ok(())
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
        map_runtime("apply reorg to pool", || {
            self.pool.apply_chain_event(&event)
        })?;
        self.trace.push(
            "reorg_applied",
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
            ]),
        );
        Ok(())
    }

    fn admission_metrics(&self) -> HarnessResult<Vec<MetricRow>> {
        let submitted = self.tx_records.len();
        let admitted = self
            .tx_records
            .iter()
            .filter(|record| record.admitted_block.is_some())
            .count();
        let included = self
            .tx_records
            .iter()
            .filter(|record| record.included_block.is_some())
            .count();
        let inclusion_delays = self
            .tx_records
            .iter()
            .filter_map(TxRecord::inclusion_delay_blocks)
            .collect::<Vec<_>>();
        let mut dimensions = self.metric_dimensions("admission-load", INPUT_SET);
        dimensions.insert(
            "input_workers".into(),
            verifier_workers(self.run)?.to_string(),
        );

        let stats = self.pool.stats();
        let metric_values = [
            ("submitted_count", submitted as f64, "tx"),
            ("admitted_count", admitted as f64, "tx"),
            ("included_count", included as f64, "tx"),
            (
                "throughput_per_block",
                included as f64 / workload_u64(self.run, "duration_blocks", 1)? as f64,
                "tx/block",
            ),
            ("avg_backlog", average(&self.backlog_samples), "tx"),
            ("max_backlog", max(&self.backlog_samples), "tx"),
            ("final_pool_size", stats.verified_count as f64, "tx"),
            (
                "inclusion_delay_p95_blocks",
                percentile(inclusion_delays, 0.95),
                "blocks",
            ),
        ];

        metric_values
            .into_iter()
            .map(|(metric, value, unit)| {
                metric_row(&self.run.run_id, metric, value, unit, &dimensions)
            })
            .collect()
    }

    fn invalid_metrics(&self, rejection_class: &str) -> HarnessResult<Vec<MetricRow>> {
        let submitted = self.tx_records.len();
        let valid = self
            .tx_records
            .iter()
            .filter(|record| record.class == TxClass::Valid)
            .count();
        let rejected = self
            .tx_records
            .iter()
            .filter(|record| record.rejection_code.is_some())
            .count();
        let class_rejections = self
            .tx_records
            .iter()
            .filter(|record| record.rejection_class.as_deref() == Some(rejection_class))
            .filter(|record| record.rejection_code.is_some())
            .count();
        let pre_proof = self
            .tx_records
            .iter()
            .filter(|record| record.class == TxClass::Invalid)
            .filter(|record| record.rejection_code.is_some())
            .filter(|record| !record.verifier_checked)
            .count();
        let post_proof = self
            .tx_records
            .iter()
            .filter(|record| record.class == TxClass::Invalid)
            .filter(|record| record.rejection_code.is_some())
            .filter(|record| record.verifier_checked)
            .count();
        let valid_latencies = self
            .tx_records
            .iter()
            .filter(|record| record.class == TxClass::Valid)
            .filter_map(TxRecord::inclusion_delay_blocks)
            .collect::<Vec<_>>();
        let invalid_admitted = self
            .tx_records
            .iter()
            .filter(|record| record.class == TxClass::Invalid)
            .filter(|record| record.admitted_block.is_some())
            .count();

        let mut dimensions = self.metric_dimensions("invalid-workload", "invalid-mix");
        dimensions.insert("rejection_class".into(), rejection_class.to_owned());

        let metric_values = [
            ("submitted_count", submitted as f64, "tx"),
            ("valid_count", valid as f64, "tx"),
            ("rejected_count", rejected as f64, "tx"),
            ("rejection_count", class_rejections as f64, "tx"),
            ("pre_proof_rejection_count", pre_proof as f64, "tx"),
            ("post_proof_rejection_count", post_proof as f64, "tx"),
            (
                "valid_latency_under_attack_blocks",
                percentile(valid_latencies, 0.95),
                "blocks",
            ),
            ("avoided_verifier_work", pre_proof as f64, "verifications"),
            (
                "builder_visible_candidate_pollution",
                if submitted == 0 {
                    0.0
                } else {
                    invalid_admitted as f64 / submitted as f64
                },
                "fraction",
            ),
        ];

        metric_values
            .into_iter()
            .map(|(metric, value, unit)| {
                metric_row(&self.run.run_id, metric, value, unit, &dimensions)
            })
            .collect()
    }

    fn nullifier_conflict_metrics(&self) -> HarnessResult<Vec<MetricRow>> {
        let attempts = self.tx_records.len();
        let admitted = self
            .tx_records
            .iter()
            .filter(|record| record.admitted_block.is_some())
            .count();
        let rejected = self
            .tx_records
            .iter()
            .filter(|record| record.rejection_class.as_deref() == Some("duplicate-nullifier"))
            .filter(|record| record.rejection_code.is_some())
            .count();
        let plaintext_compatible =
            params::optional_u64(&self.run.workload.params, "include_plaintext_compatible")?
                .unwrap_or(0);

        let mut dimensions = self.metric_dimensions("nullifier-conflict", "duplicate-slot");
        dimensions.insert(
            "plaintext_compatible".into(),
            plaintext_compatible.to_string(),
        );

        let metric_values = [
            ("nullifier_attempt_count", attempts as f64, "tx"),
            ("nullifier_admitted_count", admitted as f64, "tx"),
            ("nullifier_conflict_rejection_count", rejected as f64, "tx"),
            ("shared_namespace_path_count", 1.0, "paths"),
        ];

        metric_values
            .into_iter()
            .map(|(metric, value, unit)| {
                metric_row(&self.run.run_id, metric, value, unit, &dimensions)
            })
            .collect()
    }

    fn retention_reorg_metrics(
        &self,
        observation: RetentionObservation,
    ) -> HarnessResult<Vec<MetricRow>> {
        let dimensions = self.metric_dimensions("retention-reorg", "retention-trace");

        let metric_values = [
            ("retained_count", observation.retained_count as f64, "tx"),
            ("pruned_count", observation.pruned_count as f64, "tx"),
            ("rollback_count", observation.rollback_count as f64, "tx"),
            ("final_pool_size", observation.final_pool_size as f64, "tx"),
        ];

        metric_values
            .into_iter()
            .map(|(metric, value, unit)| {
                metric_row(&self.run.run_id, metric, value, unit, &dimensions)
            })
            .collect()
    }

    fn optional_bandwidth_metrics(&self) -> HarnessResult<Vec<MetricRow>> {
        if !has_measurement(self.run, "bandwidth-overhead") {
            return Ok(Vec::new());
        }

        let mut dimensions = self.metric_dimensions("bandwidth-overhead", INPUT_SET);
        dimensions.insert("bandwidth_source".into(), "runtime-trace".into());

        let metric_values = [
            (
                "ciphertext_bytes",
                average(&trace_field_values(
                    &self.trace,
                    "input_prepared",
                    "ciphertext_bytes",
                )),
                "bytes",
            ),
            (
                "public_input_bytes",
                average(&trace_field_values(
                    &self.trace,
                    "input_prepared",
                    "public_input_bytes",
                )),
                "bytes",
            ),
            (
                "proof_bytes",
                average(&trace_field_values(
                    &self.trace,
                    "input_prepared",
                    "proof_bytes",
                )),
                "bytes",
            ),
            (
                "envelope_bytes",
                average(&trace_field_values(
                    &self.trace,
                    "input_prepared",
                    "envelope_bytes",
                )),
                "bytes",
            ),
            (
                "builder_visible_candidate_bytes",
                average(&trace_field_values(
                    &self.trace,
                    "candidate_selected",
                    "builder_visible_candidate_bytes",
                )),
                "bytes",
            ),
            (
                "confirmed_nullifier_artifact_bytes",
                average(&trace_field_values(
                    &self.trace,
                    "confirmed_nullifier",
                    "confirmed_nullifier_artifact_bytes",
                )),
                "bytes",
            ),
        ];

        metric_values
            .into_iter()
            .map(|(metric, value, unit)| {
                metric_row(&self.run.run_id, metric, value, unit, &dimensions)
            })
            .collect()
    }

    fn metric_dimensions(&self, family: &str, input_set: &str) -> BTreeMap<String, String> {
        let mut dimensions = self.run.dimensions.clone();
        dimensions.insert("metric_family".into(), family.to_owned());
        dimensions.insert("input_evidence_kind".into(), EVIDENCE_KIND.into());
        dimensions.insert("input_set".into(), input_set.to_owned());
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

    fn mark_included(&mut self, tx_index: u64, included_block: u64) {
        if let Some(record) = self
            .tx_records
            .iter_mut()
            .find(|record| record.tx_index == tx_index)
        {
            record.included_block = Some(included_block);
        }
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
    ciphertext_commitment: CiphertextCommitment,
}

struct PreparedSubmission {
    tx_index: u64,
    user: RuntimeUser,
    nonce: u64,
    prepared: ghostpool_client::PreparedEncryptedTransaction,
    class: TxClass,
    rejection_class: Option<String>,
    record_projection: bool,
}

#[derive(Debug, Clone, Copy)]
struct RetentionObservation {
    retained_count: usize,
    pruned_count: usize,
    rollback_count: usize,
    final_pool_size: usize,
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

#[derive(Debug, Clone)]
struct TxRecord {
    tx_index: u64,
    class: TxClass,
    nullifier: Option<NullifierIndex>,
    rejection_class: Option<String>,
    admitted_block: Option<u64>,
    included_block: Option<u64>,
    rejected_block: Option<u64>,
    rejection_code: Option<String>,
    verifier_checked: bool,
}

impl TxRecord {
    fn inclusion_delay_blocks(&self) -> Option<f64> {
        Some(self.included_block? as f64 - self.admitted_block? as f64)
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

fn verifier_workers(run: &RunPlan) -> HarnessResult<u64> {
    params::optional_u64(&run.verifier.params, "workers").map(|value| value.unwrap_or(1).max(1))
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

fn duration_ms(duration: Duration) -> String {
    (duration.as_secs_f64() * 1000.0).to_string()
}

fn encoded_size(value: &impl CanonicalEncode) -> usize {
    let mut encoded = Vec::new();
    value.encode(&mut encoded);
    encoded.len()
}

fn trace_field_values(trace: &RuntimeTrace, kind: &str, field: &str) -> Vec<f64> {
    trace
        .events
        .iter()
        .filter(|event| event.kind == kind)
        .filter_map(|event| event.fields.get(field))
        .filter_map(|value| value.parse::<f64>().ok())
        .collect()
}

fn average(values: &[f64]) -> f64 {
    if values.is_empty() {
        0.0
    } else {
        values.iter().sum::<f64>() / values.len() as f64
    }
}

fn max(values: &[f64]) -> f64 {
    values.iter().copied().fold(0.0, f64::max)
}

fn percentile(mut values: Vec<f64>, quantile: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_by(f64::total_cmp);
    let rank = ((values.len() - 1) as f64 * quantile).ceil() as usize;
    values[rank]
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

        assert_eq!(output.metrics.len(), 8);
        assert!(
            output
                .trace
                .unwrap()
                .events_of_kind("block_projected")
                .count()
                > 0
        );
    }

    #[test]
    fn invalid_mix_runtime_rejects_supported_invalid_classes() {
        for rejection_class in [
            "malformed-envelope",
            "invalid-proof",
            "duplicate-nullifier",
            "stale-anchor",
            "confirmed-nullifier-resubmission",
        ] {
            let config = format!(
                r#"
name = "invalid-runtime-smoke"
seed = 0

[environment]
kind = "local-synthetic"
users = 6
block_window = 2

[workload]
kind = "invalid-mix"
total_transactions = 6
invalid_fraction = 0.5
rejection_class = "{rejection_class}"
arrival_rate = 3
pool_size = 16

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
capacity = 2

[measure]
metrics = ["invalid-workload"]
"#
            );
            let plan = parse_plan_config(&config, "inline", &PathBuf::from("inline.toml")).unwrap();
            let output = execute(&plan.runs[0]).unwrap();
            let rejected = output
                .metrics
                .iter()
                .find(|row| row.metric == "rejected_count")
                .unwrap()
                .value;

            assert!(rejected > 0.0, "{rejection_class} should reject");
            assert!(
                output
                    .trace
                    .unwrap()
                    .events_of_kind("rejected")
                    .any(
                        |event| event.fields.get("rejection_class").map(String::as_str)
                            == Some(rejection_class)
                    )
            );
        }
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
        let rejected = output
            .metrics
            .iter()
            .find(|row| row.metric == "nullifier_conflict_rejection_count")
            .unwrap()
            .value;

        assert_eq!(rejected, 6.0);
        assert!(
            output
                .trace
                .unwrap()
                .events_of_kind("confirmed_nullifier")
                .count()
                > 0
        );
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
        let pruned = output
            .metrics
            .iter()
            .find(|row| row.metric == "pruned_count")
            .unwrap()
            .value;
        let rollback = output
            .metrics
            .iter()
            .find(|row| row.metric == "rollback_count")
            .unwrap()
            .value;

        assert!(pruned > 0.0);
        assert_eq!(rollback, 2.0);
        assert!(
            output
                .trace
                .unwrap()
                .events_of_kind("reorg_applied")
                .count()
                == 1
        );
    }
}
