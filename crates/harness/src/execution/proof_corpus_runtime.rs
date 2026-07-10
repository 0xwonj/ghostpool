use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use alloy_primitives::{Address, U256};
use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_chain::ethereum::{
    LocalSyntheticAccount, LocalSyntheticChainProvider, LocalSyntheticSnapshotBuilder,
};
use ghostpool_chain::{
    AnchorPolicy, BlockId, ChainAnchorProvider, ChainEvent, ChainView, StateProvider,
};
use ghostpool_client::{
    ChainAccountWitnessProvider, ClientConfig, GhostPoolClient, InMemorySignerWitnessProvider,
    PrepareEncryptedTransactionRequest, Secp256k1EciesEncryptionAdapter, SignedEip1559TxBuilder,
};
use ghostpool_crypto::SigningScalar;
use ghostpool_mempool::{GhostPool, PoolConfig, SubmitResult, TransactionOrigin};
use ghostpool_primitives::{
    CanonicalEncode, ChainAnchor, DomainBinding, LeafProof, LeafPublicInputs, TxEnvelope,
};
use ghostpool_proof_types::ProofBackendManifest;
use ghostpool_prover::LeafProver;
use ghostpool_verifier::{LeafVerifier, ProofReport, VerifyResult};
use rand_core::{CryptoRng, RngCore};

use crate::error::{HarnessError, HarnessResult};
use crate::execution::ExecutionOutput;
use crate::metrics::{self, MetricRow, metric_row};
use crate::params;
use crate::plan::RunPlan;
use crate::proof::RuntimeProver;
use crate::runtime::trace::{EventRef, RuntimeTrace, fields};

const EVIDENCE_KIND: &str = "local-synthetic-proof-corpus";
const INPUT_SET: &str = "generated-proof-corpus";
const DEFAULT_HISTORY_DEPTH: u64 = 64;
const DEFAULT_NONCE: u64 = 7;
const DEFAULT_BALANCE: u64 = 1_000_000_000;

pub fn execute(run: &RunPlan) -> HarnessResult<ExecutionOutput> {
    validate_run_shape(run)?;
    let executor = tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|err| HarnessError::Runtime(format!("failed to create async runtime: {err}")))?;
    let mut output = executor.block_on(async {
        let mut runtime = ProofCorpusRuntime::new(run).await?;
        runtime.generate().await
    })?;
    drop(executor);

    if has_measurement(run, "verifier-throughput") {
        output.metrics.extend(replay_verifier_sweep(
            run,
            &output.samples,
            output.verifier.clone(),
            &output.base_dimensions,
        )?);
    }
    if has_measurement(run, "mempool-verify-stress") {
        output.metrics.extend(replay_mempool_stress_sweep(
            run,
            &output.samples,
            output.verifier.clone(),
            output.domain.clone(),
            output.chain_view.clone(),
            &output.base_dimensions,
        )?);
    }

    Ok(ExecutionOutput {
        metrics: output.metrics,
        trace: Some(output.trace),
    })
}

fn validate_run_shape(run: &RunPlan) -> HarnessResult<()> {
    expect_kind("environment", &run.environment.kind, "local-synthetic", run)?;
    expect_kind(
        "workload",
        &run.workload.kind,
        "generated-proof-corpus",
        run,
    )?;
    expect_kind("input", &run.input.kind, "generated-eip1559", run)?;
    expect_kind("path", &run.path.kind, "proof-corpus-runtime", run)?;
    expect_supported_kind(
        "proof",
        &run.proof.kind,
        &["sp1-compressed", "sp1-groth16", "insecure-native"],
        run,
    )?;
    expect_kind("verifier", &run.verifier.kind, "matching", run)?;
    expect_kind("builder", &run.builder.kind, "none", run)?;
    let samples = samples(run)?;
    if samples == 0 {
        return Err(HarnessError::InvalidPlan(format!(
            "{} generated-proof-corpus requires samples > 0",
            run.run_id
        )));
    }
    for measurement in &run.measurements {
        match measurement.kind.as_str() {
            "proof-cost" | "verifier-throughput" | "bandwidth-overhead" => {
                if run.proof.kind != "sp1-compressed" && run.proof.kind != "sp1-groth16" {
                    return Err(HarnessError::UnsupportedRun(format!(
                        "{} uses {} with proof kind `{}`; expected `sp1-compressed` or `sp1-groth16`",
                        run.run_id, measurement.kind, run.proof.kind
                    )));
                }
            }
            "mempool-verify-stress" => {}
            other => {
                return Err(HarnessError::UnsupportedRun(format!(
                    "{} uses unsupported proof-corpus-runtime measurement `{other}`",
                    run.run_id
                )));
            }
        }
    }
    if run.measurements.is_empty() {
        return Err(HarnessError::InvalidPlan(format!(
            "{} proof-corpus-runtime requires at least one measurement",
            run.run_id
        )));
    }
    if has_measurement(run, "verifier-throughput") {
        worker_sweep(run)?;
        replay_iterations(run)?;
    }
    if has_measurement(run, "mempool-verify-stress") {
        worker_sweep(run)?;
        stress_tx_counts(run)?;
        stress_modes(run)?;
        submit_window(run)?;
        stress_pool_size(run)?;
    }
    Ok(())
}

fn expect_kind(component: &str, actual: &str, expected: &str, run: &RunPlan) -> HarnessResult<()> {
    if actual == expected {
        return Ok(());
    }
    Err(HarnessError::UnsupportedRun(format!(
        "{} uses unsupported {component} `{actual}` for proof-corpus-runtime; expected `{expected}`",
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
        "{} uses unsupported {component} `{actual}` for proof-corpus-runtime; expected one of {}",
        run.run_id,
        supported.join(", ")
    )))
}

struct ProofCorpusRuntime<'a> {
    run: &'a RunPlan,
    domain: DomainBinding,
    chain: Arc<LocalSyntheticChainProvider>,
    chain_view: Arc<ChainView>,
    prover: RuntimeProver,
    verifier: Arc<dyn LeafVerifier>,
    users: Vec<RuntimeUser>,
    trace: RuntimeTrace,
}

impl<'a> ProofCorpusRuntime<'a> {
    async fn new(run: &'a RunPlan) -> HarnessResult<Self> {
        let domain = DomainBinding::local();
        let sample_count = samples(run)?;
        let configured_users = params::optional_u64(&run.environment.params, "users")?;
        let user_count = configured_users.unwrap_or(sample_count);
        if user_count < sample_count {
            return Err(HarnessError::InvalidPlan(format!(
                "{} needs at least {sample_count} generated users for proof corpus generation",
                run.run_id
            )));
        }

        let users = generated_users(user_count)?;
        let history_depth = params::optional_u64(&run.environment.params, "history_depth")?
            .unwrap_or(DEFAULT_HISTORY_DEPTH);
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
        let initial_event = ChainEvent::NewBlock(ghostpool_chain::NewBlockEvent::empty(
            chain.current_snapshot().block.clone(),
        ));
        map_runtime("observe initial block", || {
            chain_view.apply_event(&initial_event)
        })?;

        let proof_stack = crate::proof::build(run, &domain).await?;
        Ok(Self {
            run,
            domain,
            chain,
            chain_view,
            prover: proof_stack.prover,
            verifier: proof_stack.verifier,
            users,
            trace: RuntimeTrace::new(&run.run_id, EVIDENCE_KIND),
        })
    }

    async fn generate(&mut self) -> HarnessResult<CorpusRunOutput> {
        let sample_count = samples(self.run)?;
        let mut samples = Vec::with_capacity(sample_count as usize);
        for index in 0..sample_count {
            samples.push(self.prepare_sample(index).await?);
        }

        let base_dimensions = corpus_dimensions(self.run, &self.prover);
        let mut metrics = Vec::new();
        if has_measurement(self.run, "proof-cost") {
            metrics.extend(proof_cost_metrics(self.run, &samples, &base_dimensions)?);
        }
        if has_measurement(self.run, "bandwidth-overhead") {
            metrics.extend(bandwidth_metrics(self.run, &samples, &base_dimensions)?);
        }

        Ok(CorpusRunOutput {
            samples,
            verifier: self.verifier.clone(),
            domain: self.domain.clone(),
            chain_view: self.chain_view.clone(),
            base_dimensions,
            metrics,
            trace: self.trace.clone(),
        })
    }

    async fn prepare_sample(&mut self, index: u64) -> HarnessResult<ProofCorpusSample> {
        let user = self.users[index as usize].clone();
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
        let (prepared, baseline_signed_tx_bytes) = self
            .prepare_envelope(&user, anchor, account_state.nonce, index)
            .await?;
        let proof = prepared.envelope.leaf_proof().clone();
        let public_inputs = prepared.public_inputs.clone();
        let sample = ProofCorpusSample {
            envelope: prepared.envelope.clone(),
            proof,
            public_inputs,
            prove_elapsed_ms: prepared.prover_report.proving_time.as_secs_f64() * 1000.0,
            proof_bytes: prepared.prover_report.proof_size_bytes,
            public_input_bytes: encoded_size(&prepared.public_inputs),
            envelope_bytes: prepared.envelope.size(),
            ciphertext_bytes: prepared.envelope.ciphertext().len(),
            baseline_signed_tx_bytes,
        };

        self.trace.push(
            "input_prepared",
            EventRef {
                logical_time: 0,
                block_number: Some(anchor.block_number),
                tx_index: Some(index),
                user_index: Some(user.index),
            },
            fields([
                ("nullifier", prepared.envelope.nullifier().to_string()),
                ("tx_commit", prepared.envelope.tx_commit().to_string()),
                ("proof_backend", self.prover.backend_label().to_owned()),
                ("proof_mode", self.prover.mode_label().to_owned()),
                ("manifest_hash", self.prover.manifest_hash_label()),
                ("prove_elapsed_ms", sample.prove_elapsed_ms.to_string()),
                ("proof_bytes", sample.proof_bytes.to_string()),
                ("ciphertext_bytes", sample.ciphertext_bytes.to_string()),
                (
                    "encryption_header_bytes",
                    prepared.envelope.encryption_header().size().to_string(),
                ),
                ("public_input_bytes", sample.public_input_bytes.to_string()),
                ("envelope_bytes", sample.envelope_bytes.to_string()),
                (
                    "baseline_signed_tx_bytes",
                    sample.baseline_signed_tx_bytes.to_string(),
                ),
            ]),
        );

        Ok(sample)
    }

    /// Prepare one encrypted envelope and return it with the byte length of
    /// the plain signed EIP-1559 transaction it wraps (the encoded-2718 bytes
    /// fed to `prepare_encrypted_transaction`) — the measured bandwidth
    /// baseline a non-private submission of the same transaction would cost.
    async fn prepare_envelope(
        &self,
        user: &RuntimeUser,
        anchor: ChainAnchor,
        nonce: u64,
        tx_index: u64,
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
                Bytes::from_static(b"harness-local-proof-corpus"),
                FixedRng::new(self.run.seed ^ tx_index),
            ),
        );
        let signed_tx =
            SignedEip1559TxBuilder::new(user.secret.clone(), nonce, Address::repeat_byte(0x42))
                .sign(self.domain.chain_id)
                .map_err(|err| {
                    HarnessError::Runtime(format!("failed to sign generated tx: {err}"))
                })?;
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
}

struct CorpusRunOutput {
    samples: Vec<ProofCorpusSample>,
    verifier: Arc<dyn LeafVerifier>,
    domain: DomainBinding,
    chain_view: Arc<ChainView>,
    base_dimensions: BTreeMap<String, String>,
    metrics: Vec<MetricRow>,
    trace: RuntimeTrace,
}

#[derive(Debug, Clone)]
struct ProofCorpusSample {
    envelope: TxEnvelope,
    proof: LeafProof,
    public_inputs: LeafPublicInputs,
    prove_elapsed_ms: f64,
    proof_bytes: usize,
    public_input_bytes: usize,
    envelope_bytes: usize,
    ciphertext_bytes: usize,
    /// Byte length of the plain signed EIP-1559 tx the envelope wraps.
    baseline_signed_tx_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum StressMode {
    Uniform,
    Burst,
}

impl StressMode {
    fn parse(value: &str) -> HarnessResult<Self> {
        match value {
            "uniform" => Ok(Self::Uniform),
            "burst" => Ok(Self::Burst),
            other => Err(HarnessError::InvalidPlan(format!(
                "unsupported mempool stress mode `{other}`; expected uniform or burst"
            ))),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Uniform => "uniform",
            Self::Burst => "burst",
        }
    }
}

#[derive(Debug)]
struct StressObservation {
    submitted: usize,
    admitted: usize,
    rejected: usize,
    final_pool_size: usize,
    verify_invocations: usize,
    unique_proofs: usize,
    drain_time_ms: f64,
    submit_latencies_ms: Vec<f64>,
    verify_latencies_ms: Vec<f64>,
    max_inflight: usize,
}

#[derive(Debug, Clone)]
struct RuntimeUser {
    index: u64,
    secret: SigningScalar,
    address: Address,
}

fn proof_cost_metrics(
    run: &RunPlan,
    samples: &[ProofCorpusSample],
    base_dimensions: &BTreeMap<String, String>,
) -> HarnessResult<Vec<MetricRow>> {
    // Exclude warmup samples from the timing statistics: the first prove call
    // pays one-time backend setup (recursion-circuit init, and for Groth16 the
    // gnark artifact install / Docker spin-up), so at small sample counts it
    // would otherwise pin prove_max/p99 to a cold-start outlier. proof_bytes and
    // unique-proof accounting still use every sample.
    let warmup = warmup_count(run, samples.len())?;
    let measured = &samples[warmup..];
    let proof_times = measured
        .iter()
        .map(|sample| sample.prove_elapsed_ms)
        .collect::<Vec<_>>();
    let total_prove_ms = proof_times.iter().sum::<f64>();
    let measured_count = measured.len() as f64;
    let run_id = &run.run_id;
    let metric_values = [
        ("proof_sample_count", measured_count, "samples"),
        ("prove_warmup_samples", warmup as f64, "samples"),
        ("prove_elapsed_ms", total_prove_ms, "ms"),
        (
            "proof_bytes",
            mean_usize("proof_bytes", run_id, samples.iter().map(|s| s.proof_bytes))?,
            "bytes",
        ),
        (
            "public_input_bytes",
            mean_usize(
                "public_input_bytes",
                run_id,
                samples.iter().map(|s| s.public_input_bytes),
            )?,
            "bytes",
        ),
        (
            "prove_time_per_sample_ms",
            total_prove_ms / measured_count,
            "ms",
        ),
        (
            "prove_p50_ms",
            metrics::named_percentile("prove_p50_ms", run_id, &proof_times, 0.50)?,
            "ms",
        ),
        (
            "prove_p90_ms",
            metrics::named_percentile("prove_p90_ms", run_id, &proof_times, 0.90)?,
            "ms",
        ),
        (
            "prove_p95_ms",
            metrics::named_percentile("prove_p95_ms", run_id, &proof_times, 0.95)?,
            "ms",
        ),
        (
            "prove_p99_ms",
            metrics::named_percentile("prove_p99_ms", run_id, &proof_times, 0.99)?,
            "ms",
        ),
        (
            "prove_max_ms",
            metrics::named_max("prove_max_ms", run_id, &proof_times)?,
            "ms",
        ),
        (
            "unique_proof_count",
            unique_proof_count(samples) as f64,
            "proofs",
        ),
        ("proof_invocation_count", measured_count, "invocations"),
    ];
    metric_rows(run, "proof-cost", base_dimensions, metric_values)
}

/// Number of leading samples to discard as warmup before computing timing
/// statistics. Defaults to 1 when there is more than one sample (so the
/// one-shot reproduce config with a single sample keeps that sample), and is
/// overridable via the workload `warmup_samples` parameter. Clamped so at least
/// one measured sample always remains.
fn warmup_count(run: &RunPlan, sample_count: usize) -> HarnessResult<usize> {
    let default = usize::from(sample_count > 1);
    let requested = params::optional_u64(&run.workload.params, "warmup_samples")?
        .map(|value| value as usize)
        .unwrap_or(default);
    Ok(requested.min(sample_count.saturating_sub(1)))
}

fn bandwidth_metrics(
    run: &RunPlan,
    samples: &[ProofCorpusSample],
    base_dimensions: &BTreeMap<String, String>,
) -> HarnessResult<Vec<MetricRow>> {
    let mut dimensions = base_dimensions.clone();
    dimensions.insert("metric_family".into(), "bandwidth-overhead".into());
    dimensions.insert("bandwidth_source".into(), "prepared-proof-corpus".into());
    let run_id = &run.run_id;
    let metric_values = [
        (
            "ciphertext_bytes",
            mean_usize(
                "ciphertext_bytes",
                run_id,
                samples.iter().map(|s| s.ciphertext_bytes),
            )?,
            "bytes",
        ),
        (
            "public_input_bytes",
            mean_usize(
                "public_input_bytes",
                run_id,
                samples.iter().map(|s| s.public_input_bytes),
            )?,
            "bytes",
        ),
        (
            "proof_bytes",
            mean_usize("proof_bytes", run_id, samples.iter().map(|s| s.proof_bytes))?,
            "bytes",
        ),
        (
            "envelope_bytes",
            mean_usize(
                "envelope_bytes",
                run_id,
                samples.iter().map(|s| s.envelope_bytes),
            )?,
            "bytes",
        ),
        (
            "baseline_signed_tx_bytes",
            mean_usize(
                "baseline_signed_tx_bytes",
                run_id,
                samples.iter().map(|s| s.baseline_signed_tx_bytes),
            )?,
            "bytes",
        ),
        ("bandwidth_sample_count", samples.len() as f64, "samples"),
    ];
    metric_values
        .into_iter()
        .map(|(metric, value, unit)| metric_row(&run.run_id, metric, value, unit, &dimensions))
        .collect()
}

fn replay_verifier_sweep(
    run: &RunPlan,
    samples: &[ProofCorpusSample],
    verifier: Arc<dyn LeafVerifier>,
    base_dimensions: &BTreeMap<String, String>,
) -> HarnessResult<Vec<MetricRow>> {
    let mut rows = Vec::new();
    let iterations = replay_iterations(run)?;
    for workers in worker_sweep(run)? {
        let samples = Arc::new(samples.to_vec());
        let invocation_count = samples.len() as u64 * iterations;
        let invocation_count = invocation_count as f64;
        let unique_count = unique_proof_count(&samples);
        let verifier = verifier.clone();
        let executor = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(workers)
            .enable_all()
            .build()
            .map_err(|err| {
                HarnessError::Runtime(format!(
                    "{} failed to create verifier runtime with {workers} workers: {err}",
                    run.run_id
                ))
            })?;
        let started = Instant::now();
        let invocation_durations = executor.block_on(async move {
            let mut handles = Vec::with_capacity(samples.len() * iterations as usize);
            for _ in 0..iterations {
                for sample in samples.iter().cloned() {
                    let verifier = verifier.clone();
                    handles.push(tokio::spawn(async move {
                        let started = Instant::now();
                        verifier
                            .verify(&sample.proof, &sample.public_inputs)
                            .await
                            .map_err(|err| {
                                HarnessError::Runtime(format!(
                                    "proof-corpus verifier replay failed: {err}"
                                ))
                            })?;
                        Ok::<Duration, HarnessError>(started.elapsed())
                    }));
                }
            }

            let mut durations = Vec::with_capacity(handles.len());
            for handle in handles {
                durations.push(handle.await.map_err(|err| {
                    HarnessError::Runtime(format!("verifier replay task failed: {err}"))
                })??);
            }
            Ok::<Vec<Duration>, HarnessError>(durations)
        })?;
        let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
        let durations_ms = invocation_durations
            .into_iter()
            .map(|duration| duration.as_secs_f64() * 1000.0)
            .collect::<Vec<_>>();
        let mut dimensions = base_dimensions.clone();
        dimensions.insert("metric_family".into(), "verifier-throughput".into());
        dimensions.insert("input_workers".into(), workers.to_string());
        let metric_values = [
            ("verify_sample_count", invocation_count, "samples"),
            ("verify_elapsed_ms", elapsed_ms, "ms"),
            // Wall time per invocation across `workers` concurrent workers. This
            // is inverse throughput, NOT per-invocation latency: at W workers it
            // is roughly latency / W. Use the percentiles below for latency.
            (
                "verify_wall_ms_per_invocation",
                elapsed_ms / invocation_count,
                "ms",
            ),
            (
                "verifier_throughput_per_sec",
                invocation_count * 1000.0 / elapsed_ms,
                "verifications/s",
            ),
            (
                "verify_p50_ms",
                metrics::named_percentile("verify_p50_ms", &run.run_id, &durations_ms, 0.50)?,
                "ms",
            ),
            (
                "verify_p90_ms",
                metrics::named_percentile("verify_p90_ms", &run.run_id, &durations_ms, 0.90)?,
                "ms",
            ),
            (
                "verify_p95_ms",
                metrics::named_percentile("verify_p95_ms", &run.run_id, &durations_ms, 0.95)?,
                "ms",
            ),
            (
                "verify_p99_ms",
                metrics::named_percentile("verify_p99_ms", &run.run_id, &durations_ms, 0.99)?,
                "ms",
            ),
            (
                "verify_max_ms",
                metrics::named_max("verify_max_ms", &run.run_id, &durations_ms)?,
                "ms",
            ),
            ("unique_proof_count", unique_count as f64, "proofs"),
            ("verifier_invocation_count", invocation_count, "invocations"),
        ];
        rows.extend(
            metric_values
                .into_iter()
                .map(|(metric, value, unit)| {
                    metric_row(&run.run_id, metric, value, unit, &dimensions)
                })
                .collect::<HarnessResult<Vec<_>>>()?,
        );
    }
    Ok(rows)
}

fn replay_mempool_stress_sweep(
    run: &RunPlan,
    samples: &[ProofCorpusSample],
    verifier: Arc<dyn LeafVerifier>,
    domain: DomainBinding,
    chain_view: Arc<ChainView>,
    base_dimensions: &BTreeMap<String, String>,
) -> HarnessResult<Vec<MetricRow>> {
    let max_count = stress_tx_counts(run)?.into_iter().max().unwrap_or(0);
    if max_count == 0 {
        return Err(HarnessError::InvalidPlan(format!(
            "{} mempool stress requires at least one tx count",
            run.run_id
        )));
    }
    if max_count as usize > samples.len() {
        return Err(HarnessError::InvalidPlan(format!(
            "{} mempool stress tx_count {max_count} exceeds generated sample count {}",
            run.run_id,
            samples.len()
        )));
    }

    let mut rows = Vec::new();
    let max_envelope_size = samples
        .iter()
        .map(|sample| sample.envelope.size())
        .max()
        .unwrap_or(1);
    let tx_counts = stress_tx_counts(run)?;
    let modes = stress_modes(run)?;
    let submit_window = submit_window(run)?;
    let pool_size = stress_pool_size(run)?.max(max_count as usize);

    for mode in modes {
        for workers in worker_sweep(run)? {
            for tx_count in &tx_counts {
                let observation = run_mempool_stress_case(StressCase {
                    run,
                    samples: &samples[..*tx_count as usize],
                    verifier: verifier.clone(),
                    domain: domain.clone(),
                    chain_view: chain_view.clone(),
                    workers,
                    mode,
                    submit_window,
                    pool_size,
                    max_envelope_size,
                })?;
                rows.extend(mempool_stress_metrics(
                    run,
                    mode,
                    workers,
                    *tx_count,
                    submit_window,
                    &observation,
                    base_dimensions,
                )?);
            }
        }
    }

    Ok(rows)
}

struct StressCase<'a> {
    run: &'a RunPlan,
    samples: &'a [ProofCorpusSample],
    verifier: Arc<dyn LeafVerifier>,
    domain: DomainBinding,
    chain_view: Arc<ChainView>,
    workers: usize,
    mode: StressMode,
    submit_window: Duration,
    pool_size: usize,
    max_envelope_size: usize,
}

fn run_mempool_stress_case(case: StressCase<'_>) -> HarnessResult<StressObservation> {
    let unique_proofs = unique_proof_count(case.samples);
    let recording_verifier = Arc::new(StressRecordingVerifier::new(case.verifier));
    let mut config = PoolConfig::default().with_insecure_test_backends();
    config.max_verified_size = case.pool_size;
    config.max_envelope_size = config.max_envelope_size.max(case.max_envelope_size);
    config.validate().map_err(|err| {
        HarnessError::InvalidPlan(format!(
            "{} invalid mempool stress pool config: {err}",
            case.run.run_id
        ))
    })?;
    let chain_provider: Arc<dyn ChainAnchorProvider> = case.chain_view.clone();
    let leaf_verifier: Arc<dyn LeafVerifier> = recording_verifier.clone();
    let pool = Arc::new(map_runtime("create mempool stress ghostpool", || {
        GhostPool::new(config, case.domain.clone(), chain_provider, leaf_verifier)
    })?);

    let executor = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(case.workers)
        .enable_all()
        .build()
        .map_err(|err| {
            HarnessError::Runtime(format!(
                "{} failed to create mempool stress runtime with {} workers: {err}",
                case.run.run_id, case.workers
            ))
        })?;
    let samples = case.samples.to_vec();
    let mode = case.mode;
    let submit_window = case.submit_window;
    let started = Instant::now();
    let submit_result = executor.block_on(async move {
        run_stress_submissions(pool.clone(), samples, mode, submit_window).await
    })?;
    let drain_time_ms = started.elapsed().as_secs_f64() * 1000.0;
    drop(executor);

    let verify_latencies_ms = recording_verifier
        .durations()
        .into_iter()
        .map(|duration| duration.as_secs_f64() * 1000.0)
        .collect::<Vec<_>>();
    let final_pool_size = submit_result.final_pool_size;
    Ok(StressObservation {
        submitted: submit_result.submitted,
        admitted: submit_result.admitted,
        rejected: submit_result.rejected,
        final_pool_size,
        verify_invocations: verify_latencies_ms.len(),
        unique_proofs,
        drain_time_ms,
        submit_latencies_ms: submit_result.submit_latencies_ms,
        verify_latencies_ms,
        max_inflight: submit_result.max_inflight,
    })
}

#[derive(Debug)]
struct StressSubmitResult {
    submitted: usize,
    admitted: usize,
    rejected: usize,
    final_pool_size: usize,
    submit_latencies_ms: Vec<f64>,
    max_inflight: usize,
}

async fn run_stress_submissions(
    pool: Arc<GhostPool>,
    samples: Vec<ProofCorpusSample>,
    mode: StressMode,
    submit_window: Duration,
) -> HarnessResult<StressSubmitResult> {
    let submitted = samples.len();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let max_inflight = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(submitted);
    let interval = uniform_interval(mode, submit_window, submitted);

    for sample in samples {
        let pool = pool.clone();
        let in_flight = in_flight.clone();
        let max_inflight = max_inflight.clone();
        handles.push(tokio::spawn(async move {
            let current = in_flight.fetch_add(1, Ordering::AcqRel) + 1;
            update_max(&max_inflight, current);
            let started = Instant::now();
            let result = pool
                .submit(TransactionOrigin::External, sample.envelope)
                .await;
            let elapsed_ms = started.elapsed().as_secs_f64() * 1000.0;
            in_flight.fetch_sub(1, Ordering::AcqRel);
            (result, elapsed_ms)
        }));

        if let Some(interval) = interval {
            tokio::time::sleep(interval).await;
        }
    }

    let mut admitted = 0;
    let mut rejected = 0;
    let mut submit_latencies_ms = Vec::with_capacity(submitted);
    for handle in handles {
        let (result, elapsed_ms) = handle.await.map_err(|err| {
            HarnessError::Runtime(format!("mempool stress submit task failed: {err}"))
        })?;
        submit_latencies_ms.push(elapsed_ms);
        match result {
            Ok(SubmitResult::Verified) | Ok(SubmitResult::Replaced { .. }) => admitted += 1,
            Err(_) => rejected += 1,
        }
    }

    Ok(StressSubmitResult {
        submitted,
        admitted,
        rejected,
        final_pool_size: pool.stats().verified_count,
        submit_latencies_ms,
        max_inflight: max_inflight.load(Ordering::Acquire),
    })
}

fn uniform_interval(
    mode: StressMode,
    submit_window: Duration,
    submitted: usize,
) -> Option<Duration> {
    if mode != StressMode::Uniform || submit_window.is_zero() || submitted <= 1 {
        return None;
    }
    Some(Duration::from_secs_f64(
        submit_window.as_secs_f64() / (submitted - 1) as f64,
    ))
}

fn update_max(maximum: &AtomicUsize, candidate: usize) {
    let mut observed = maximum.load(Ordering::Acquire);
    while candidate > observed {
        match maximum.compare_exchange(observed, candidate, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return,
            Err(next) => observed = next,
        }
    }
}

fn mempool_stress_metrics(
    run: &RunPlan,
    mode: StressMode,
    workers: usize,
    tx_count: u64,
    submit_window: Duration,
    observation: &StressObservation,
    base_dimensions: &BTreeMap<String, String>,
) -> HarnessResult<Vec<MetricRow>> {
    let mut dimensions = base_dimensions.clone();
    dimensions.insert("metric_family".into(), "mempool-verify-stress".into());
    dimensions.insert("input_workers".into(), workers.to_string());
    dimensions.insert("stress_mode".into(), mode.as_str().to_owned());
    dimensions.insert("stress_tx_count".into(), tx_count.to_string());
    dimensions.insert(
        "stress_submit_window_ms".into(),
        (submit_window.as_secs_f64() * 1000.0).to_string(),
    );
    let drain_time_ms = observation.drain_time_ms.max(f64::EPSILON);
    let metric_values = [
        ("submitted_count", observation.submitted as f64, "tx"),
        ("admitted_count", observation.admitted as f64, "tx"),
        ("rejected_count", observation.rejected as f64, "tx"),
        (
            "verified_pool_size",
            observation.final_pool_size as f64,
            "tx",
        ),
        (
            "verify_invocation_count",
            observation.verify_invocations as f64,
            "verifications",
        ),
        (
            "unique_proof_count",
            observation.unique_proofs as f64,
            "proofs",
        ),
        ("drain_time_ms", observation.drain_time_ms, "ms"),
        (
            "admission_throughput_per_sec",
            observation.admitted as f64 * 1000.0 / drain_time_ms,
            "tx/s",
        ),
        (
            "verified_throughput_per_sec",
            observation.verify_invocations as f64 * 1000.0 / drain_time_ms,
            "verifications/s",
        ),
        (
            "submit_latency_p50_ms",
            metrics::named_percentile(
                "submit_latency_p50_ms",
                &run.run_id,
                &observation.submit_latencies_ms,
                0.50,
            )?,
            "ms",
        ),
        (
            "submit_latency_p95_ms",
            metrics::named_percentile(
                "submit_latency_p95_ms",
                &run.run_id,
                &observation.submit_latencies_ms,
                0.95,
            )?,
            "ms",
        ),
        (
            "submit_latency_p99_ms",
            metrics::named_percentile(
                "submit_latency_p99_ms",
                &run.run_id,
                &observation.submit_latencies_ms,
                0.99,
            )?,
            "ms",
        ),
        (
            "verify_latency_p50_ms",
            metrics::named_percentile(
                "verify_latency_p50_ms",
                &run.run_id,
                &observation.verify_latencies_ms,
                0.50,
            )?,
            "ms",
        ),
        (
            "verify_latency_p95_ms",
            metrics::named_percentile(
                "verify_latency_p95_ms",
                &run.run_id,
                &observation.verify_latencies_ms,
                0.95,
            )?,
            "ms",
        ),
        (
            "verify_latency_p99_ms",
            metrics::named_percentile(
                "verify_latency_p99_ms",
                &run.run_id,
                &observation.verify_latencies_ms,
                0.99,
            )?,
            "ms",
        ),
        (
            "max_inflight_submissions",
            observation.max_inflight as f64,
            "tx",
        ),
    ];
    metric_values
        .into_iter()
        .map(|(metric, value, unit)| metric_row(&run.run_id, metric, value, unit, &dimensions))
        .collect()
}

fn metric_rows<const N: usize>(
    run: &RunPlan,
    family: &str,
    base_dimensions: &BTreeMap<String, String>,
    values: [(&str, f64, &str); N],
) -> HarnessResult<Vec<MetricRow>> {
    let mut dimensions = base_dimensions.clone();
    dimensions.insert("metric_family".into(), family.to_owned());
    values
        .into_iter()
        .map(|(metric, value, unit)| metric_row(&run.run_id, metric, value, unit, &dimensions))
        .collect()
}

fn corpus_dimensions(run: &RunPlan, prover: &RuntimeProver) -> BTreeMap<String, String> {
    let mut dimensions = run.dimensions.clone();
    dimensions.insert("input_backend".into(), prover.backend_label().to_owned());
    dimensions.insert("input_proof_mode".into(), prover.mode_label().to_owned());
    dimensions.insert("input_evidence_kind".into(), EVIDENCE_KIND.into());
    dimensions.insert("input_set".into(), INPUT_SET.into());
    dimensions.insert("input_manifest_hash".into(), prover.manifest_hash_label());
    dimensions
}

fn samples(run: &RunPlan) -> HarnessResult<u64> {
    params::optional_u64(&run.workload.params, "samples")?.ok_or_else(|| {
        HarnessError::InvalidPlan(format!(
            "{} generated-proof-corpus is missing required parameter `samples`",
            run.run_id
        ))
    })
}

fn has_measurement(run: &RunPlan, measurement: &str) -> bool {
    run.measurements
        .iter()
        .any(|candidate| candidate.kind == measurement)
}

fn worker_sweep(run: &RunPlan) -> HarnessResult<Vec<usize>> {
    let raw = params::optional_string(&run.verifier.params, "worker_sweep")?
        .unwrap_or_else(|| "1".to_owned());
    let mut seen = BTreeSet::new();
    let mut workers = Vec::new();
    for field in raw.split(',') {
        let field = field.trim();
        if field.is_empty() {
            return Err(HarnessError::InvalidPlan(format!(
                "{} verifier.worker_sweep contains an empty worker count",
                run.run_id
            )));
        }
        let parsed = field.parse::<u64>().map_err(|_| {
            HarnessError::InvalidPlan(format!(
                "{} verifier.worker_sweep contains non-integer worker count `{field}`",
                run.run_id
            ))
        })?;
        if parsed == 0 {
            return Err(HarnessError::InvalidPlan(format!(
                "{} verifier.worker_sweep worker counts must be greater than zero",
                run.run_id
            )));
        }
        let parsed = usize::try_from(parsed).map_err(|_| {
            HarnessError::InvalidPlan(format!(
                "{} verifier.worker_sweep worker count `{field}` does not fit usize",
                run.run_id
            ))
        })?;
        if seen.insert(parsed) {
            workers.push(parsed);
        }
    }
    Ok(workers)
}

fn replay_iterations(run: &RunPlan) -> HarnessResult<u64> {
    let iterations = params::optional_u64(&run.verifier.params, "replay_iterations")?.unwrap_or(1);
    if iterations == 0 {
        return Err(HarnessError::InvalidPlan(format!(
            "{} verifier.replay_iterations must be greater than zero",
            run.run_id
        )));
    }
    Ok(iterations)
}

fn stress_tx_counts(run: &RunPlan) -> HarnessResult<Vec<u64>> {
    let raw = match params::optional_string(&run.workload.params, "tx_count_sweep")? {
        Some(raw) => raw,
        None => samples(run)?.to_string(),
    };
    let sample_count = samples(run)?;
    let mut seen = BTreeSet::new();
    let mut counts = Vec::new();
    for field in raw.split(',') {
        let field = field.trim();
        if field.is_empty() {
            return Err(HarnessError::InvalidPlan(format!(
                "{} workload.tx_count_sweep contains an empty tx count",
                run.run_id
            )));
        }
        let parsed = field.parse::<u64>().map_err(|_| {
            HarnessError::InvalidPlan(format!(
                "{} workload.tx_count_sweep contains non-integer tx count `{field}`",
                run.run_id
            ))
        })?;
        if parsed == 0 {
            return Err(HarnessError::InvalidPlan(format!(
                "{} workload.tx_count_sweep tx counts must be greater than zero",
                run.run_id
            )));
        }
        if parsed > sample_count {
            return Err(HarnessError::InvalidPlan(format!(
                "{} workload.tx_count_sweep tx count {parsed} exceeds samples {sample_count}",
                run.run_id
            )));
        }
        if seen.insert(parsed) {
            counts.push(parsed);
        }
    }
    Ok(counts)
}

fn stress_modes(run: &RunPlan) -> HarnessResult<Vec<StressMode>> {
    let raw = params::optional_string(&run.workload.params, "mode_sweep")?
        .unwrap_or_else(|| "burst,uniform".to_owned());
    let mut seen = BTreeSet::new();
    let mut modes = Vec::new();
    for field in raw.split(',') {
        let field = field.trim();
        if field.is_empty() {
            return Err(HarnessError::InvalidPlan(format!(
                "{} workload.mode_sweep contains an empty stress mode",
                run.run_id
            )));
        }
        let mode = StressMode::parse(field)?;
        if seen.insert(mode) {
            modes.push(mode);
        }
    }
    Ok(modes)
}

fn submit_window(run: &RunPlan) -> HarnessResult<Duration> {
    let millis = params::optional_u64(&run.workload.params, "submit_window_ms")?.unwrap_or(0);
    Ok(Duration::from_millis(millis))
}

fn stress_pool_size(run: &RunPlan) -> HarnessResult<usize> {
    let sample_count = samples(run)?;
    let value = params::optional_u64(&run.workload.params, "pool_size")?.unwrap_or(sample_count);
    if value == 0 {
        return Err(HarnessError::InvalidPlan(format!(
            "{} workload.pool_size must be greater than zero",
            run.run_id
        )));
    }
    usize::try_from(value).map_err(|_| {
        HarnessError::InvalidPlan(format!(
            "{} workload.pool_size does not fit usize",
            run.run_id
        ))
    })
}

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

fn signing_scalar(value: u64) -> HarnessResult<SigningScalar> {
    let mut bytes = [0u8; 32];
    bytes[24..].copy_from_slice(&value.to_be_bytes());
    SigningScalar::from_bytes(bytes)
        .map_err(|err| HarnessError::Runtime(format!("invalid generated signing scalar: {err}")))
}

fn encoded_size(value: &impl CanonicalEncode) -> usize {
    let mut encoded = Vec::new();
    value.encode(&mut encoded);
    encoded.len()
}

/// Mean over usize observations via the shared empty-erroring [`metrics::mean`].
fn mean_usize(
    metric: &str,
    run_id: &str,
    values: impl Iterator<Item = usize>,
) -> HarnessResult<f64> {
    let values = values.map(|value| value as f64).collect::<Vec<_>>();
    metrics::named_mean(metric, run_id, &values)
}

fn unique_proof_count(samples: &[ProofCorpusSample]) -> usize {
    samples
        .iter()
        .map(|sample| sample.proof.data.clone())
        .collect::<BTreeSet<_>>()
        .len()
}

struct StressRecordingVerifier {
    inner: Arc<dyn LeafVerifier>,
    durations: Mutex<Vec<Duration>>,
}

impl StressRecordingVerifier {
    fn new(inner: Arc<dyn LeafVerifier>) -> Self {
        Self {
            inner,
            durations: Mutex::new(Vec::new()),
        }
    }

    fn durations(&self) -> Vec<Duration> {
        self.durations
            .lock()
            .map(|durations| durations.clone())
            .unwrap_or_default()
    }
}

#[async_trait]
impl LeafVerifier for StressRecordingVerifier {
    fn manifest(&self) -> &ProofBackendManifest {
        self.inner.manifest()
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        let started = Instant::now();
        let result = self.inner.verify(proof, inputs).await;
        if let Ok(mut durations) = self.durations.lock() {
            durations.push(started.elapsed());
        }
        result
    }
}

fn map_runtime<T, E: std::fmt::Display>(
    context: &str,
    f: impl FnOnce() -> Result<T, E>,
) -> HarnessResult<T> {
    f().map_err(|err| HarnessError::Runtime(format!("{context}: {err}")))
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::config::parse_plan_config;

    use super::*;

    #[test]
    fn mempool_verify_stress_reuses_one_corpus_for_swept_rows() {
        let config = r#"
name = "mempool-stress-smoke"
seed = 0

[environment]
kind = "local-synthetic"
users = 4

[workload]
kind = "generated-proof-corpus"
samples = 4
tx_count_sweep = "2,4"
mode_sweep = "burst,uniform"
submit_window_ms = 0
pool_size = 8

[input]
kind = "generated-eip1559"

[path]
kind = "proof-corpus-runtime"

[proof]
kind = "insecure-native"

[verifier]
kind = "matching"
worker_sweep = "1,2"

[builder]
kind = "none"

[measure]
metrics = ["mempool-verify-stress"]
"#;
        let plan = parse_plan_config(config, "inline", &PathBuf::from("inline.toml")).unwrap();
        let output = execute(&plan.runs[0]).unwrap();
        let throughput_rows = output
            .metrics
            .iter()
            .filter(|row| row.metric == "verified_throughput_per_sec")
            .collect::<Vec<_>>();

        assert_eq!(throughput_rows.len(), 8);
        for row in throughput_rows {
            assert!(row.value > 0.0);
        }
        for row in output
            .metrics
            .iter()
            .filter(|row| row.metric == "verify_invocation_count")
        {
            let tx_count = row
                .dimensions
                .get("stress_tx_count")
                .unwrap()
                .parse::<f64>()
                .unwrap();
            assert_eq!(row.value, tx_count);
        }
        assert_eq!(
            output
                .trace
                .unwrap()
                .events_of_kind("input_prepared")
                .count(),
            4
        );
    }
}
