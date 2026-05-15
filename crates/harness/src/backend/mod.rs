//! Shared chain and witness backend boundaries.

use std::sync::Arc;

use async_trait::async_trait;
use ghostpool_chain::{BlockInfo, ChainEventSource};
use ghostpool_client::{
    AccountProofRequest, AccountProofResponse, PrivateWitnessProvider, SigningWitnessRequest,
    SigningWitnessResponse,
};
use ghostpool_primitives::{ConfirmedNullifierArtifact, DomainBinding};

use crate::{HarnessError, HarnessResult};

#[cfg(feature = "json-rpc")]
mod json_rpc;
pub mod local;
pub mod recorded;
pub mod reth;

#[cfg(feature = "json-rpc")]
pub use json_rpc::JsonRpcHarnessBackend;
pub use local::{LocalBackend, LocalEnv, LocalUserSpec};
pub use recorded::RecordedBackend;
pub use reth::RethBackendPlan;

/// Chain backend family selected by a harness run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ChainBackendKind {
    /// Synthetic in-process chain and account proof backend.
    LocalSynthetic,
    /// Recorded chain/witness backend for replay.
    Recorded,
    /// JSON-RPC exact-block anchor and witness backend.
    JsonRpc,
    /// Reth-backed provider.
    Reth,
}

pub use ghostpool_chain::AnchorPolicy;

/// Backend capabilities recorded in run manifests and enforced by scenarios.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BackendCapabilities {
    /// Backend provides an ordered canonical chain event source.
    pub chain_events: bool,
    /// Backend provides exact-block account witnesses for client preparation.
    pub exact_block_witnesses: bool,
    /// Backend can publish local-only confirmation blocks for lifecycle tests.
    pub local_confirmation_publisher: bool,
    /// Backend extracts confirmed nullifiers from canonical events.
    pub confirmed_nullifier_events: bool,
}

impl BackendCapabilities {
    /// Capabilities for the local synthetic backend.
    pub const fn local_synthetic() -> Self {
        Self {
            chain_events: true,
            exact_block_witnesses: true,
            local_confirmation_publisher: true,
            confirmed_nullifier_events: true,
        }
    }

    /// Placeholder capabilities for incomplete backends.
    pub const fn unavailable() -> Self {
        Self {
            chain_events: false,
            exact_block_witnesses: false,
            local_confirmation_publisher: false,
            confirmed_nullifier_events: false,
        }
    }
}

/// Cloneable wrapper around a dynamically selected private witness provider.
#[derive(Clone)]
pub struct SharedWitnessProvider(Arc<dyn PrivateWitnessProvider>);

impl SharedWitnessProvider {
    /// Wrap a provider for use by user clients.
    pub fn new(provider: Arc<dyn PrivateWitnessProvider>) -> Self {
        Self(provider)
    }
}

#[async_trait]
impl PrivateWitnessProvider for SharedWitnessProvider {
    async fn account_proof(
        &self,
        request: &AccountProofRequest,
    ) -> ghostpool_client::ClientResult<AccountProofResponse> {
        self.0.account_proof(request).await
    }
}

/// Cloneable wrapper around a user-local signing witness provider.
#[derive(Clone)]
pub struct SharedSignerWitnessProvider(Arc<dyn ghostpool_client::LocalSignerWitnessProvider>);

impl SharedSignerWitnessProvider {
    /// Wrap a signer provider for use by a harness user.
    pub fn new(provider: Arc<dyn ghostpool_client::LocalSignerWitnessProvider>) -> Self {
        Self(provider)
    }
}

#[async_trait]
impl ghostpool_client::LocalSignerWitnessProvider for SharedSignerWitnessProvider {
    async fn signing_witness(
        &self,
        request: &SigningWitnessRequest,
    ) -> ghostpool_client::ClientResult<SigningWitnessResponse> {
        self.0.signing_witness(request).await
    }
}

/// Provider-injected chain backend consumed by harness scenarios.
#[async_trait]
pub trait HarnessBackend: Send + Sync {
    /// Backend family.
    fn kind(&self) -> ChainBackendKind;

    /// Human-readable backend label recorded in artifacts.
    fn label(&self) -> &str;

    /// Confirmation artifact source label.
    fn confirmation_label(&self) -> &str;

    /// Active GhostPool domain.
    fn domain(&self) -> DomainBinding;

    /// Backend capabilities.
    fn capabilities(&self) -> BackendCapabilities;

    /// Create one ordered canonical chain event source for a scenario run.
    fn chain_event_source(&self) -> HarnessResult<Box<dyn ChainEventSource>>;

    /// Client/prover-side exact-block account witness provider.
    fn witness_provider(&self) -> SharedWitnessProvider;

    /// Publish or synthesize the next canonical block for confirmation tests.
    async fn publish_confirmation_block(
        &self,
        _confirmed_artifacts: Vec<ConfirmedNullifierArtifact>,
    ) -> HarnessResult<BlockInfo> {
        Err(HarnessError::Unsupported(format!(
            "{} backend does not publish confirmation blocks",
            self.label()
        )))
    }
}
