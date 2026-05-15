//! Shared runtime state for harness scenarios.

use std::sync::Arc;

use ghostpool_chain::{AnchorPolicy, ChainEvent, ChainEventSource, ChainView};
use ghostpool_mempool::{GhostPool, PoolConfig};
use ghostpool_opening::{DecryptionTranscript, OpeningAdapter, OpeningState};
use ghostpool_primitives::{DomainBinding, NullifierIndex, TxCommit};

use crate::{
    HarnessBackend, HarnessError, HarnessLeafProver, HarnessResult, HarnessUser, LifecycleRecorder,
};

/// Harness run configuration shared by scenarios.
#[derive(Debug, Clone)]
pub struct HarnessRunConfig {
    /// Anchor selection policy.
    pub anchor_policy: AnchorPolicy,
    /// Validator-side pool configuration.
    pub pool_config: PoolConfig,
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
    pub pool: GhostPool,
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
        let verifier = prover.verifier()?;
        let pool = GhostPool::new(
            config.pool_config.clone(),
            backend.domain(),
            chain_view.clone(),
            verifier,
        )?;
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

    /// Return payloads ready for builder handoff after pool revalidation.
    pub fn builder_ready_payloads(
        &self,
    ) -> HarnessResult<Vec<ghostpool_mempool::BuilderReadyPayload>> {
        self.pool.builder_ready_payloads().map_err(Into::into)
    }

    /// Publish a local-only confirmation block when supported by the backend.
    pub async fn publish_local_confirmation(
        &mut self,
        artifacts: Vec<ghostpool_primitives::ConfirmedNullifierArtifact>,
    ) -> HarnessResult<ghostpool_chain::BlockInfo> {
        self.backend.publish_confirmation_block(artifacts).await
    }
}
