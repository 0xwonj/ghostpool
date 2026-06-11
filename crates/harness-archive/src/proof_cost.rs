//! Verifier cost models used by paper harness runs.

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use alloy_primitives::{B256, keccak256};
use async_trait::async_trait;
use ghostpool_primitives::{LeafProof, LeafPublicInputs};
use ghostpool_proof_types::ProofBackendManifest;
use ghostpool_verifier::{LeafVerifier, ProofReport, VerifyError, VerifyResult};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::{HarnessError, HarnessResult};

/// Harness verifier cost controller.
#[derive(Clone, Default)]
pub enum ProofCostController {
    /// Use the selected verifier directly.
    #[default]
    Fixture,
    /// Verify correctness, then report and wait for a calibrated logical delay.
    LogicalDelay(LogicalDelayModel),
    /// Verify correctness, then report a calibrated service time without sleeping.
    ModeledQueue(LogicalDelayModel),
    /// Verify correctness, then replay sampled proof-corpus verification.
    ProofCorpusReplay(ProofCorpusReplayController),
}

impl fmt::Debug for ProofCostController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fixture => f.write_str("Fixture"),
            Self::LogicalDelay(model) => f.debug_tuple("LogicalDelay").field(model).finish(),
            Self::ModeledQueue(model) => f.debug_tuple("ModeledQueue").field(model).finish(),
            Self::ProofCorpusReplay(controller) => f
                .debug_tuple("ProofCorpusReplay")
                .field(controller)
                .finish(),
        }
    }
}

impl ProofCostController {
    /// Construct a logical-delay controller.
    pub fn logical_delay(latency_ns: Vec<u128>, seed: u64) -> HarnessResult<Self> {
        Ok(Self::LogicalDelay(LogicalDelayModel::new(
            latency_ns, seed,
        )?))
    }

    /// Construct a deterministic modeled-queue controller.
    pub fn modeled_queue(latency_ns: Vec<u128>, seed: u64) -> HarnessResult<Self> {
        Ok(Self::ModeledQueue(LogicalDelayModel::new(
            latency_ns, seed,
        )?))
    }

    /// Wrap a concrete verifier with the selected model.
    pub fn wrap_verifier(
        &self,
        verifier: Arc<dyn LeafVerifier>,
    ) -> HarnessResult<Arc<dyn LeafVerifier>> {
        match self {
            Self::Fixture => Ok(verifier),
            Self::LogicalDelay(model) => Ok(Arc::new(LogicalDelayVerifier {
                inner: verifier,
                model: model.clone(),
                counter: AtomicU64::new(0),
            })),
            Self::ModeledQueue(model) => Ok(Arc::new(ModeledQueueVerifier {
                inner: verifier,
                model: model.clone(),
                counter: AtomicU64::new(0),
            })),
            Self::ProofCorpusReplay(controller) => {
                let replay_verifier = controller
                    .corpus_verifier
                    .clone()
                    .unwrap_or_else(|| verifier.clone());
                controller
                    .model
                    .validate_against_manifest(replay_verifier.manifest())?;
                Ok(Arc::new(ProofCorpusReplayVerifier {
                    inner: verifier,
                    replay_verifier,
                    model: controller.model.clone(),
                    counter: AtomicU64::new(0),
                }))
            }
        }
    }

    /// Construct a proof-corpus replay controller.
    pub fn proof_corpus_replay(entries: Vec<ProofCorpusEntry>, seed: u64) -> HarnessResult<Self> {
        Ok(Self::ProofCorpusReplay(ProofCorpusReplayController::new(
            entries, seed, None,
        )?))
    }

    /// Construct a proof-corpus replay controller with an independent corpus verifier.
    pub fn proof_corpus_replay_with_verifier(
        entries: Vec<ProofCorpusEntry>,
        seed: u64,
        verifier: Arc<dyn LeafVerifier>,
    ) -> HarnessResult<Self> {
        Ok(Self::ProofCorpusReplay(ProofCorpusReplayController::new(
            entries,
            seed,
            Some(verifier),
        )?))
    }
}

/// Proof-corpus replay model plus the verifier used for replayed corpus samples.
#[derive(Clone)]
pub struct ProofCorpusReplayController {
    model: ProofCorpusReplayModel,
    corpus_verifier: Option<Arc<dyn LeafVerifier>>,
}

impl fmt::Debug for ProofCorpusReplayController {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProofCorpusReplayController")
            .field("model", &self.model)
            .field(
                "has_independent_corpus_verifier",
                &self.corpus_verifier.is_some(),
            )
            .finish()
    }
}

impl ProofCorpusReplayController {
    fn new(
        entries: Vec<ProofCorpusEntry>,
        seed: u64,
        corpus_verifier: Option<Arc<dyn LeafVerifier>>,
    ) -> HarnessResult<Self> {
        Ok(Self {
            model: ProofCorpusReplayModel::new(entries, seed)?,
            corpus_verifier,
        })
    }

    /// Corpus metadata.
    pub fn metadata(&self) -> &ProofCorpusMetadata {
        self.model.metadata()
    }
}

/// Cumulative measured verifier-worker queue state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierQueueSnapshot {
    /// Queue evidence kind: measured wall-clock evidence or deterministic model.
    pub evidence_kind: String,
    /// Configured verifier worker permits.
    pub workers: usize,
    /// Verification requests submitted to the queue.
    pub submitted: u64,
    /// Verification requests completed by workers.
    pub completed: u64,
    /// Requests currently waiting for a worker.
    pub queued_current: u64,
    /// Requests currently executing inside a worker.
    pub active_current: u64,
    /// Maximum concurrently queued requests observed.
    pub max_queued: u64,
    /// Maximum concurrently active workers observed.
    pub max_active: u64,
    /// Cumulative time spent waiting for a worker.
    pub total_queue_wait_ns: u64,
    /// Cumulative worker service time.
    pub total_service_ns: u64,
    /// Last request queue wait time.
    pub last_queue_wait_ns: u64,
    /// Last request worker service time.
    pub last_service_ns: u64,
}

/// One completed verifier-worker queue measurement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierQueueMeasurement {
    /// Monotonic verification sequence number within this run.
    pub sequence: u64,
    /// Configured verifier worker permits.
    pub workers: usize,
    /// Queue depth immediately after this request arrived.
    pub queued_at_arrival: u64,
    /// Active worker count immediately after this request started service.
    pub active_at_start: u64,
    /// Time spent waiting for a worker.
    pub queue_wait_ns: u64,
    /// Time spent executing the verifier under the worker permit.
    pub service_ns: u64,
}

/// Shared verifier-worker queue monitor used by harness paper runs.
#[derive(Clone)]
pub struct VerifierQueueMonitor {
    inner: Arc<VerifierQueueState>,
}

impl fmt::Debug for VerifierQueueMonitor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifierQueueMonitor")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

struct VerifierQueueState {
    workers: usize,
    semaphore: Semaphore,
    submitted: AtomicU64,
    completed: AtomicU64,
    queued_current: AtomicU64,
    active_current: AtomicU64,
    max_queued: AtomicU64,
    max_active: AtomicU64,
    total_queue_wait_ns: AtomicU64,
    total_service_ns: AtomicU64,
    last_queue_wait_ns: AtomicU64,
    last_service_ns: AtomicU64,
    completed_measurements: Mutex<Vec<VerifierQueueMeasurement>>,
}

impl VerifierQueueMonitor {
    /// Create a queue monitor with a fixed verifier-worker permit count.
    pub fn new(workers: usize) -> HarnessResult<Self> {
        if workers == 0 {
            return Err(HarnessError::InvalidConfig(
                "verifier queue monitor requires at least one worker".into(),
            ));
        }
        Ok(Self {
            inner: Arc::new(VerifierQueueState {
                workers,
                semaphore: Semaphore::new(workers),
                submitted: AtomicU64::new(0),
                completed: AtomicU64::new(0),
                queued_current: AtomicU64::new(0),
                active_current: AtomicU64::new(0),
                max_queued: AtomicU64::new(0),
                max_active: AtomicU64::new(0),
                total_queue_wait_ns: AtomicU64::new(0),
                total_service_ns: AtomicU64::new(0),
                last_queue_wait_ns: AtomicU64::new(0),
                last_service_ns: AtomicU64::new(0),
                completed_measurements: Mutex::new(Vec::new()),
            }),
        })
    }

    /// Wrap a verifier so all verification passes through the measured queue.
    pub fn wrap_verifier(&self, inner: Arc<dyn LeafVerifier>) -> Arc<dyn LeafVerifier> {
        Arc::new(MeasuredVerifierQueue {
            inner,
            monitor: self.clone(),
        })
    }

    /// Snapshot cumulative queue state.
    pub fn snapshot(&self) -> VerifierQueueSnapshot {
        VerifierQueueSnapshot {
            evidence_kind: "measured-wall-clock".into(),
            workers: self.inner.workers,
            submitted: self.inner.submitted.load(Ordering::Acquire),
            completed: self.inner.completed.load(Ordering::Acquire),
            queued_current: self.inner.queued_current.load(Ordering::Acquire),
            active_current: self.inner.active_current.load(Ordering::Acquire),
            max_queued: self.inner.max_queued.load(Ordering::Acquire),
            max_active: self.inner.max_active.load(Ordering::Acquire),
            total_queue_wait_ns: self.inner.total_queue_wait_ns.load(Ordering::Acquire),
            total_service_ns: self.inner.total_service_ns.load(Ordering::Acquire),
            last_queue_wait_ns: self.inner.last_queue_wait_ns.load(Ordering::Acquire),
            last_service_ns: self.inner.last_service_ns.load(Ordering::Acquire),
        }
    }

    /// Drain completed per-verification measurements since the previous drain.
    pub fn drain_measurements(&self) -> Vec<VerifierQueueMeasurement> {
        self.inner.completed_measurements.lock().drain(..).collect()
    }
}

struct MeasuredVerifierQueue {
    inner: Arc<dyn LeafVerifier>,
    monitor: VerifierQueueMonitor,
}

#[async_trait]
impl LeafVerifier for MeasuredVerifierQueue {
    fn manifest(&self) -> &ProofBackendManifest {
        self.inner.manifest()
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        let sequence = self.monitor.inner.submitted.fetch_add(1, Ordering::AcqRel);
        let queued = self
            .monitor
            .inner
            .queued_current
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        record_atomic_max(&self.monitor.inner.max_queued, queued);

        let queued_at = Instant::now();
        let permit = self
            .monitor
            .inner
            .semaphore
            .acquire()
            .await
            .map_err(|_| VerifyError::InternalVerifierError("verifier queue closed".into()))?;
        let queue_wait_ns = saturating_duration_ns(queued_at.elapsed());
        self.monitor
            .inner
            .queued_current
            .fetch_sub(1, Ordering::AcqRel);
        self.monitor
            .inner
            .last_queue_wait_ns
            .store(queue_wait_ns, Ordering::Release);
        self.monitor
            .inner
            .total_queue_wait_ns
            .fetch_add(queue_wait_ns, Ordering::AcqRel);

        let active = self
            .monitor
            .inner
            .active_current
            .fetch_add(1, Ordering::AcqRel)
            .saturating_add(1);
        record_atomic_max(&self.monitor.inner.max_active, active);

        let service_started = Instant::now();
        let result = self.inner.verify(proof, inputs).await;
        let service_ns = saturating_duration_ns(service_started.elapsed());
        self.monitor
            .inner
            .active_current
            .fetch_sub(1, Ordering::AcqRel);
        self.monitor
            .inner
            .last_service_ns
            .store(service_ns, Ordering::Release);
        self.monitor
            .inner
            .total_service_ns
            .fetch_add(service_ns, Ordering::AcqRel);
        self.monitor
            .inner
            .completed_measurements
            .lock()
            .push(VerifierQueueMeasurement {
                sequence,
                workers: self.monitor.inner.workers,
                queued_at_arrival: queued,
                active_at_start: active,
                queue_wait_ns,
                service_ns,
            });
        self.monitor.inner.completed.fetch_add(1, Ordering::AcqRel);
        drop(permit);

        result.map(|mut report| {
            report.warnings.push(format!(
                "verification passed through measured harness queue with {} workers",
                self.monitor.inner.workers
            ));
            report
        })
    }
}

fn record_atomic_max(target: &AtomicU64, candidate: u64) {
    let mut current = target.load(Ordering::Acquire);
    while candidate > current {
        match target.compare_exchange(current, candidate, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => break,
            Err(next) => current = next,
        }
    }
}

fn saturating_duration_ns(duration: Duration) -> u64 {
    duration.as_nanos().min(u64::MAX as u128) as u64
}

/// Deterministic latency distribution for logical-delay verifier runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogicalDelayModel {
    latency_ns: Arc<Vec<u128>>,
    seed: u64,
}

impl LogicalDelayModel {
    /// Create a model from calibration latency samples.
    pub fn new(latency_ns: Vec<u128>, seed: u64) -> HarnessResult<Self> {
        if latency_ns.is_empty() {
            return Err(HarnessError::InvalidConfig(
                "logical-delay calibration requires at least one latency sample".into(),
            ));
        }
        Ok(Self {
            latency_ns: Arc::new(latency_ns),
            seed,
        })
    }

    /// Deterministically sample a latency.
    pub fn sample_duration(&self, sample_index: u64) -> Duration {
        let mixed = sample_index
            .wrapping_add(self.seed.rotate_left(17))
            .wrapping_mul(1_099_511_628_211);
        let index = (mixed as usize) % self.latency_ns.len();
        let nanos = self.latency_ns[index].min(u64::MAX as u128) as u64;
        Duration::from_nanos(nanos)
    }

    /// Number of samples in the model.
    pub fn sample_count(&self) -> usize {
        self.latency_ns.len()
    }
}

struct LogicalDelayVerifier {
    inner: Arc<dyn LeafVerifier>,
    model: LogicalDelayModel,
    counter: AtomicU64,
}

#[async_trait]
impl LeafVerifier for LogicalDelayVerifier {
    fn manifest(&self) -> &ProofBackendManifest {
        self.inner.manifest()
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        let sample_index = self.counter.fetch_add(1, Ordering::AcqRel);
        let delay = self.model.sample_duration(sample_index);
        let mut report = self.inner.verify(proof, inputs).await?;
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        report.verification_time = delay;
        report.warnings.push(format!(
            "verification_time modeled by logical-delay calibration with {} samples",
            self.model.sample_count()
        ));
        Ok(report)
    }
}

struct ModeledQueueVerifier {
    inner: Arc<dyn LeafVerifier>,
    model: LogicalDelayModel,
    counter: AtomicU64,
}

#[async_trait]
impl LeafVerifier for ModeledQueueVerifier {
    fn manifest(&self) -> &ProofBackendManifest {
        self.inner.manifest()
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        let sample_index = self.counter.fetch_add(1, Ordering::AcqRel);
        let service_time = self.model.sample_duration(sample_index);
        let mut report = self.inner.verify(proof, inputs).await?;
        report.verification_time = service_time;
        report.warnings.push(format!(
            "verification_time modeled by deterministic modeled-queue calibration with {} samples; no wall-clock verifier delay was injected",
            self.model.sample_count()
        ));
        Ok(report)
    }
}

/// One replayable proof-corpus sample.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofCorpusEntry {
    /// Corpus schema version.
    pub schema_version: u32,
    /// Stable sample index.
    pub sample_index: usize,
    /// Proof backend manifest hash expected for this sample.
    pub manifest_hash: B256,
    /// Public input hash under the backend manifest.
    pub public_input_hash: B256,
    /// Serialized proof.
    pub proof: LeafProof,
    /// Public inputs bound by the proof.
    pub public_inputs: LeafPublicInputs,
    /// Proof byte size recorded during calibration.
    pub proof_size_bytes: usize,
}

impl ProofCorpusEntry {
    /// Create a proof-corpus entry and bind it to a verifier manifest.
    pub fn new(
        sample_index: usize,
        manifest: &ProofBackendManifest,
        proof: LeafProof,
        public_inputs: LeafPublicInputs,
    ) -> HarnessResult<Self> {
        Ok(Self {
            schema_version: 1,
            sample_index,
            manifest_hash: manifest.manifest_hash(),
            public_input_hash: proof_corpus_public_input_hash(manifest, &public_inputs)?,
            proof_size_bytes: proof.data.len(),
            proof,
            public_inputs,
        })
    }
}

/// Proof-corpus metadata recorded in run manifests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofCorpusMetadata {
    /// Deterministic hash over the JSONL corpus entries.
    pub hash: B256,
    /// Proof backend manifest hash shared by every corpus entry.
    pub manifest_hash: B256,
    /// Number of corpus entries.
    pub size: usize,
    /// Sampling policy label.
    pub sampling: String,
    /// Binding policy label.
    pub binding: String,
}

/// Build the canonical proof-corpus replay sampling label.
pub fn proof_corpus_sampling_label(seed: u64) -> String {
    format!("deterministic-seeded-round-robin:{seed}")
}

/// Parse the canonical proof-corpus replay sampling label.
pub fn parse_proof_corpus_sampling_seed(value: &str) -> Option<u64> {
    let suffix = value.strip_prefix("deterministic-seeded-round-robin:")?;
    let seed = suffix.parse::<u64>().ok()?;
    (suffix == seed.to_string()).then_some(seed)
}

/// Deterministic proof-corpus replay model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofCorpusReplayModel {
    entries: Arc<Vec<ProofCorpusEntry>>,
    seed: u64,
    metadata: ProofCorpusMetadata,
}

impl ProofCorpusReplayModel {
    /// Create a model from checked proof-corpus entries.
    pub fn new(entries: Vec<ProofCorpusEntry>, seed: u64) -> HarnessResult<Self> {
        if entries.is_empty() {
            return Err(HarnessError::InvalidConfig(
                "proof-corpus-replay requires at least one proof entry".into(),
            ));
        }
        validate_replay_corpus_entries(&entries)?;
        let hash = proof_corpus_hash(&entries)?;
        let manifest_hash = entries[0].manifest_hash;
        let size = entries.len();
        Ok(Self {
            entries: Arc::new(entries),
            seed,
            metadata: ProofCorpusMetadata {
                hash,
                manifest_hash,
                size,
                sampling: proof_corpus_sampling_label(seed),
                binding: "manifest-hash+public-input-hash".into(),
            },
        })
    }

    /// Corpus metadata.
    pub fn metadata(&self) -> &ProofCorpusMetadata {
        &self.metadata
    }

    fn sample(&self, sample_index: u64) -> &ProofCorpusEntry {
        let mixed = sample_index
            .wrapping_add(self.seed.rotate_left(11))
            .wrapping_mul(1_099_511_628_211);
        let index = (mixed as usize) % self.entries.len();
        &self.entries[index]
    }

    fn validate_against_manifest(&self, manifest: &ProofBackendManifest) -> HarnessResult<()> {
        for entry in self.entries.iter() {
            if entry.schema_version != 1 {
                return Err(HarnessError::InvalidConfig(format!(
                    "proof corpus entry {} has unsupported schema_version {}",
                    entry.sample_index, entry.schema_version
                )));
            }
            if entry.manifest_hash != manifest.manifest_hash() {
                return Err(HarnessError::InvalidConfig(format!(
                    "proof corpus entry {} manifest hash does not match selected verifier",
                    entry.sample_index
                )));
            }
            let expected = proof_corpus_public_input_hash(manifest, &entry.public_inputs)?;
            if entry.public_input_hash != expected {
                return Err(HarnessError::InvalidConfig(format!(
                    "proof corpus entry {} public input hash does not match its public inputs",
                    entry.sample_index
                )));
            }
            if entry.proof_size_bytes != entry.proof.data.len() {
                return Err(HarnessError::InvalidConfig(format!(
                    "proof corpus entry {} proof_size_bytes does not match proof payload",
                    entry.sample_index
                )));
            }
        }
        Ok(())
    }
}

fn validate_replay_corpus_entries(entries: &[ProofCorpusEntry]) -> HarnessResult<()> {
    let corpus_manifest_hash = entries.first().map(|entry| entry.manifest_hash);
    for (expected_index, entry) in entries.iter().enumerate() {
        if entry.schema_version != 1 {
            return Err(HarnessError::InvalidConfig(format!(
                "proof corpus entry {} has unsupported schema_version {}",
                entry.sample_index, entry.schema_version
            )));
        }
        if entry.sample_index != expected_index {
            return Err(HarnessError::InvalidConfig(format!(
                "proof corpus entry at row {expected_index} has sample_index {}; proof-corpus-replay requires zero-based contiguous sample indices",
                entry.sample_index
            )));
        }
        if Some(entry.manifest_hash) != corpus_manifest_hash {
            return Err(HarnessError::InvalidConfig(format!(
                "proof corpus entry {} manifest_hash {} does not match corpus manifest_hash {}",
                entry.sample_index,
                entry.manifest_hash,
                corpus_manifest_hash
                    .map(|hash| hash.to_string())
                    .unwrap_or_else(|| "none".into())
            )));
        }
        if entry.proof_size_bytes != entry.proof.data.len() {
            return Err(HarnessError::InvalidConfig(format!(
                "proof corpus entry {} proof_size_bytes does not match proof payload",
                entry.sample_index
            )));
        }
    }
    Ok(())
}

/// Deterministic hash over proof-corpus entries.
pub fn proof_corpus_hash(entries: &[ProofCorpusEntry]) -> HarnessResult<B256> {
    let mut bytes = Vec::new();
    for entry in entries {
        let line = serde_json::to_vec(entry)?;
        bytes.extend_from_slice(&line);
        bytes.push(b'\n');
    }
    Ok(keccak256(bytes))
}

fn proof_corpus_public_input_hash(
    manifest: &ProofBackendManifest,
    inputs: &LeafPublicInputs,
) -> HarnessResult<B256> {
    manifest.leaf_public_inputs_hash(inputs).map_err(|err| {
        HarnessError::InvalidConfig(format!("failed to bind proof corpus public inputs: {err}"))
    })
}

struct ProofCorpusReplayVerifier {
    inner: Arc<dyn LeafVerifier>,
    replay_verifier: Arc<dyn LeafVerifier>,
    model: ProofCorpusReplayModel,
    counter: AtomicU64,
}

#[async_trait]
impl LeafVerifier for ProofCorpusReplayVerifier {
    fn manifest(&self) -> &ProofBackendManifest {
        self.inner.manifest()
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        let mut report = self.inner.verify(proof, inputs).await?;
        let sample_index = self.counter.fetch_add(1, Ordering::AcqRel);
        let entry = self.model.sample(sample_index);
        let replay_report = self
            .replay_verifier
            .verify(&entry.proof, &entry.public_inputs)
            .await?;
        report.verification_time = replay_report.verification_time;
        report.warnings.push(format!(
            "verification_time modeled by proof-corpus-replay hash={} size={} sample={}",
            self.model.metadata.hash, self.model.metadata.size, entry.sample_index
        ));
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};
    use ghostpool_primitives::{
        ChainAnchor, CiphertextCommitment, NullifierIndex, PayloadCommitment, PublicMetaCommitment,
        TxCommit,
    };
    use ghostpool_proof_types::ProofBackendManifest;
    use ghostpool_verifier_backends::{InsecureFixtureVerifier, fixtures};

    fn test_leaf_inputs(manifest: &ProofBackendManifest) -> LeafPublicInputs {
        LeafPublicInputs::new(
            NullifierIndex::from_raw(B256::repeat_byte(0x01)),
            PayloadCommitment::from_raw(B256::repeat_byte(0x02)),
            CiphertextCommitment::from_raw(B256::repeat_byte(0x03)),
            PublicMetaCommitment::from_raw(B256::repeat_byte(0x04)),
            TxCommit::from_raw(B256::repeat_byte(0x05)),
            ChainAnchor::new(
                B256::repeat_byte(0x06),
                1,
                B256::repeat_byte(0x07),
                U256::from(8),
            ),
            1,
            manifest.protocol_hash().unwrap(),
            1,
        )
    }

    #[test]
    fn logical_delay_samples_are_seed_stable() {
        let model = LogicalDelayModel::new(vec![10, 20, 30], 3).unwrap();

        assert_eq!(model.sample_duration(0), model.sample_duration(0));
        assert!(model.sample_count() == 3);
    }

    #[tokio::test]
    async fn logical_delay_preserves_verifier_correctness_and_reports_model_time() {
        let verifier = Arc::new(InsecureFixtureVerifier::new());
        let model = ProofCostController::logical_delay(vec![0], 0).unwrap();
        let wrapped = model.wrap_verifier(verifier.clone()).unwrap();
        let inputs = test_leaf_inputs(verifier.manifest());
        let proof =
            fixtures::make_insecure_leaf_proof_with_manifest(verifier.manifest(), &inputs).unwrap();

        let report = wrapped.verify(&proof, &inputs).await.unwrap();

        assert_eq!(report.proof_size_bytes, proof.data.len());
        assert_eq!(report.verification_time, Duration::ZERO);
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("logical-delay calibration"))
        );
    }

    #[tokio::test]
    async fn modeled_queue_preserves_correctness_and_does_not_sleep() {
        let verifier = Arc::new(InsecureFixtureVerifier::new());
        let model = ProofCostController::modeled_queue(vec![5_000_000], 0).unwrap();
        let wrapped = model.wrap_verifier(verifier.clone()).unwrap();
        let inputs = test_leaf_inputs(verifier.manifest());
        let proof =
            fixtures::make_insecure_leaf_proof_with_manifest(verifier.manifest(), &inputs).unwrap();

        let started = Instant::now();
        let report = wrapped.verify(&proof, &inputs).await.unwrap();

        assert_eq!(report.proof_size_bytes, proof.data.len());
        assert_eq!(report.verification_time, Duration::from_millis(5));
        assert!(started.elapsed() < Duration::from_millis(5));
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("modeled-queue calibration"))
        );
    }

    #[tokio::test]
    async fn proof_corpus_replay_preserves_verifier_correctness_and_reports_binding() {
        let verifier = Arc::new(InsecureFixtureVerifier::new());
        let inputs = test_leaf_inputs(verifier.manifest());
        let proof =
            fixtures::make_insecure_leaf_proof_with_manifest(verifier.manifest(), &inputs).unwrap();
        let entry =
            ProofCorpusEntry::new(0, verifier.manifest(), proof.clone(), inputs.clone()).unwrap();
        let controller = ProofCostController::proof_corpus_replay(vec![entry], 0).unwrap();
        let wrapped = controller.wrap_verifier(verifier).unwrap();

        let report = wrapped.verify(&proof, &inputs).await.unwrap();

        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("proof-corpus-replay"))
        );
    }

    #[tokio::test]
    async fn measured_verifier_queue_records_concurrent_waits() {
        let verifier = Arc::new(InsecureFixtureVerifier::new());
        let inputs = test_leaf_inputs(verifier.manifest());
        let proof =
            fixtures::make_insecure_leaf_proof_with_manifest(verifier.manifest(), &inputs).unwrap();
        let delayed = ProofCostController::logical_delay(vec![5_000_000], 0)
            .unwrap()
            .wrap_verifier(verifier)
            .unwrap();
        let monitor = VerifierQueueMonitor::new(1).unwrap();
        let queued = monitor.wrap_verifier(delayed);

        let (first, second) = tokio::join!(
            queued.verify(&proof, &inputs),
            queued.verify(&proof, &inputs)
        );

        first.unwrap();
        second.unwrap();
        let snapshot = monitor.snapshot();
        assert_eq!(snapshot.workers, 1);
        assert_eq!(snapshot.submitted, 2);
        assert_eq!(snapshot.completed, 2);
        assert_eq!(snapshot.max_active, 1);
        assert!(snapshot.max_queued >= 1);
        assert!(snapshot.total_service_ns > 0);

        let measurements = monitor.drain_measurements();
        assert_eq!(measurements.len(), 2);
        assert!(
            measurements
                .iter()
                .all(|measurement| measurement.workers == 1)
        );
        assert!(
            measurements
                .iter()
                .all(|measurement| measurement.active_at_start == 1)
        );
        assert!(
            measurements
                .iter()
                .any(|measurement| measurement.queue_wait_ns > 0)
        );
        assert!(
            measurements
                .iter()
                .all(|measurement| measurement.service_ns > 0)
        );
        assert!(monitor.drain_measurements().is_empty());
    }

    #[test]
    fn logical_delay_rejects_empty_distribution() {
        assert!(ProofCostController::logical_delay(Vec::new(), 0).is_err());
    }

    #[test]
    fn modeled_queue_rejects_empty_distribution() {
        assert!(ProofCostController::modeled_queue(Vec::new(), 0).is_err());
    }

    #[test]
    fn proof_corpus_replay_rejects_empty_corpus() {
        assert!(ProofCostController::proof_corpus_replay(Vec::new(), 0).is_err());
    }

    #[test]
    fn proof_corpus_replay_rejects_non_contiguous_sample_indices() {
        let verifier = InsecureFixtureVerifier::new();
        let inputs = test_leaf_inputs(verifier.manifest());
        let proof =
            fixtures::make_insecure_leaf_proof_with_manifest(verifier.manifest(), &inputs).unwrap();
        let first =
            ProofCorpusEntry::new(0, verifier.manifest(), proof.clone(), inputs.clone()).unwrap();
        let second = ProofCorpusEntry::new(2, verifier.manifest(), proof, inputs).unwrap();

        let err = ProofCostController::proof_corpus_replay(vec![first, second], 0)
            .unwrap_err()
            .to_string();

        assert!(err.contains("zero-based contiguous sample indices"));
    }

    #[test]
    fn proof_corpus_replay_rejects_mixed_manifest_hashes() {
        let verifier = InsecureFixtureVerifier::new();
        let inputs = test_leaf_inputs(verifier.manifest());
        let proof =
            fixtures::make_insecure_leaf_proof_with_manifest(verifier.manifest(), &inputs).unwrap();
        let first =
            ProofCorpusEntry::new(0, verifier.manifest(), proof.clone(), inputs.clone()).unwrap();
        let mut second = ProofCorpusEntry::new(1, verifier.manifest(), proof, inputs).unwrap();
        second.manifest_hash = B256::repeat_byte(0x42);

        let err = ProofCostController::proof_corpus_replay(vec![first, second], 0)
            .unwrap_err()
            .to_string();

        assert!(err.contains("manifest_hash"));
        assert!(err.contains("does not match corpus manifest_hash"));
    }

    #[test]
    fn proof_corpus_replay_rejects_recorded_proof_size_drift() {
        let verifier = InsecureFixtureVerifier::new();
        let inputs = test_leaf_inputs(verifier.manifest());
        let proof =
            fixtures::make_insecure_leaf_proof_with_manifest(verifier.manifest(), &inputs).unwrap();
        let mut entry = ProofCorpusEntry::new(0, verifier.manifest(), proof, inputs).unwrap();
        entry.proof_size_bytes += 1;

        let err = ProofCostController::proof_corpus_replay(vec![entry], 0)
            .unwrap_err()
            .to_string();

        assert!(err.contains("proof_size_bytes does not match proof payload"));
    }

    #[test]
    fn proof_corpus_sampling_label_is_canonical() {
        assert_eq!(
            parse_proof_corpus_sampling_seed(&proof_corpus_sampling_label(42)),
            Some(42)
        );
        assert_eq!(
            parse_proof_corpus_sampling_seed("deterministic-seeded-round-robin:0042"),
            None
        );
        assert_eq!(parse_proof_corpus_sampling_seed("round-robin:42"), None);
    }
}
