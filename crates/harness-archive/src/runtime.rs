//! Shared runtime state for harness scenarios.

use std::sync::Arc;

use ghostpool_chain::{
    AnchorPolicy, BlockId, ChainEvent, ChainEventSource, ChainView,
    ethereum::{LocalSyntheticBlockProjection, LocalSyntheticProjectionReceipt},
};
use ghostpool_mempool::{GhostPool, PoolConfig};
use ghostpool_opening::{DecryptionTranscript, OpeningAdapter, OpeningState};
use ghostpool_primitives::{DomainBinding, NullifierIndex, TxCommit};

use crate::{
    HarnessBackend, HarnessError, HarnessLeafProver, HarnessResult, HarnessUser, LifecycleRecorder,
    ProofCostController, VerifierQueueMeasurement, VerifierQueueMonitor, VerifierQueueSnapshot,
};

/// Harness run configuration shared by scenarios.
#[derive(Debug, Clone)]
pub struct HarnessRunConfig {
    /// Anchor selection policy.
    pub anchor_policy: AnchorPolicy,
    /// Validator-side pool configuration.
    pub pool_config: PoolConfig,
    /// Verifier cost behavior.
    pub verifier_cost: ProofCostController,
    /// Optional measured verifier-worker queue.
    pub verifier_queue: Option<VerifierQueueMonitor>,
    /// Whether restricted replay-input records should be collected.
    pub record_replay_inputs: bool,
}

impl Default for HarnessRunConfig {
    fn default() -> Self {
        Self {
            anchor_policy: AnchorPolicy::default(),
            pool_config: PoolConfig {
                max_verified_size: 256,
                ..PoolConfig::default()
            }
            .with_insecure_test_backends(),
            verifier_cost: ProofCostController::default(),
            verifier_queue: None,
            record_replay_inputs: true,
        }
    }
}

/// Runtime owned by one scenario execution.
pub struct HarnessRuntime {
    /// Run configuration.
    pub config: HarnessRunConfig,
    /// Shared chain/witness backend.
    pub backend: Arc<dyn HarnessBackend>,
    /// Ordered chain event source.
    pub event_source: Box<dyn ChainEventSource>,
    /// Shared observed canonical chain view.
    pub chain_view: Arc<ChainView>,
    /// Validator-side pool bound to `chain_view`.
    pub pool: Arc<GhostPool>,
    /// Leaf prover selected for user client preparation.
    pub prover: HarnessLeafProver,
    /// User-client boundaries.
    pub users: Vec<HarnessUser>,
    /// Lifecycle recorder for emitted artifacts.
    pub recorder: LifecycleRecorder,
}

impl HarnessRuntime {
    /// Create a runtime.
    pub fn new(
        config: HarnessRunConfig,
        backend: Arc<dyn HarnessBackend>,
        prover: HarnessLeafProver,
        users: Vec<HarnessUser>,
        recorder: LifecycleRecorder,
    ) -> HarnessResult<Self> {
        let event_source = backend.chain_event_source()?;
        let chain_view = Arc::new(ChainView::new());
        let verifier = config.verifier_cost.wrap_verifier(prover.verifier()?)?;
        let verifier = if let Some(queue) = &config.verifier_queue {
            queue.wrap_verifier(verifier)
        } else {
            verifier
        };
        let pool = Arc::new(GhostPool::new(
            config.pool_config.clone(),
            backend.domain(),
            chain_view.clone(),
            verifier,
        )?);
        Ok(Self {
            config,
            backend,
            event_source,
            chain_view,
            pool,
            prover,
            users,
            recorder,
        })
    }

    /// Active domain.
    pub fn domain(&self) -> DomainBinding {
        self.backend.domain()
    }

    /// Observe, apply, and record the next canonical chain event.
    pub async fn observe_next_event(&mut self) -> HarnessResult<ChainEvent> {
        let event = self.event_source.next_event().await?.ok_or_else(|| {
            HarnessError::ScenarioAssertion("chain event source exhausted".into())
        })?;
        self.chain_view.apply_event(&event)?;
        self.pool.apply_chain_event(&event)?;
        self.recorder
            .record_chain_event(&event, self.backend.label());
        Ok(event)
    }

    /// Select an anchor from the observed canonical view.
    pub fn select_anchor(
        &self,
        policy: AnchorPolicy,
    ) -> HarnessResult<ghostpool_primitives::ChainAnchor> {
        self.chain_view.select_anchor(policy).map_err(Into::into)
    }

    /// Apply an opening transcript to an admitted pool entry.
    pub async fn apply_opening<A: OpeningAdapter + ?Sized>(
        &mut self,
        adapter: &A,
        nullifier: NullifierIndex,
        tx_commit: TxCommit,
        transcript: &DecryptionTranscript,
    ) -> HarnessResult<OpeningState> {
        self.pool
            .apply_opening(adapter, nullifier, tx_commit, transcript)
            .await
            .map_err(Into::into)
    }

    /// Return opened payload diagnostics after explicit opening-path revalidation.
    pub fn opened_payload_diagnostics(
        &self,
    ) -> HarnessResult<Vec<ghostpool_mempool::OpenedPayloadDiagnostic>> {
        self.pool.opened_payload_diagnostics().map_err(Into::into)
    }

    /// Return encrypted candidates eligible for local builder selection.
    pub fn encrypted_inclusion_candidates(
        &self,
    ) -> HarnessResult<Vec<ghostpool_mempool::EncryptedInclusionCandidate>> {
        self.pool
            .encrypted_inclusion_candidates()
            .map_err(Into::into)
    }

    /// Snapshot the measured verifier queue when enabled.
    pub fn verifier_queue_snapshot(&self) -> Option<VerifierQueueSnapshot> {
        self.config
            .verifier_queue
            .as_ref()
            .map(VerifierQueueMonitor::snapshot)
    }

    /// Drain completed verifier queue measurements when queue monitoring is enabled.
    pub fn drain_verifier_queue_measurements(&self) -> Vec<VerifierQueueMeasurement> {
        self.config
            .verifier_queue
            .as_ref()
            .map(VerifierQueueMonitor::drain_measurements)
            .unwrap_or_default()
    }

    /// Remove pool entries whose anchors have aged out of the current chain window.
    pub fn remove_stale_candidates(&self) -> HarnessResult<usize> {
        self.pool.remove_stale_candidates().map_err(Into::into)
    }

    /// Append a local synthetic projected block when supported by the backend.
    pub async fn append_local_projection(
        &mut self,
        parent: BlockId,
        projection: LocalSyntheticBlockProjection,
    ) -> HarnessResult<LocalSyntheticProjectionReceipt> {
        self.backend
            .append_projected_block(parent, projection)
            .await
    }
}
