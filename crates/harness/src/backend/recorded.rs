//! Recorded replay backend.

use std::sync::Arc;

use async_trait::async_trait;
use ghostpool_chain::ChainEventSource;
use ghostpool_client::{AccountProofRequest, AccountProofResponse, PrivateWitnessProvider};
use ghostpool_primitives::DomainBinding;

use super::{BackendCapabilities, ChainBackendKind, HarnessBackend};
use crate::{HarnessError, HarnessResult, SharedWitnessProvider};

/// Backend for deterministic replay from recorded chain/witness artifacts.
pub struct RecordedBackend {
    label: String,
    domain: DomainBinding,
    witness_provider: SharedWitnessProvider,
}

impl RecordedBackend {
    /// Create an empty recorded backend.
    pub fn empty(domain: DomainBinding) -> Self {
        Self {
            label: "recorded".into(),
            domain,
            witness_provider: SharedWitnessProvider::new(Arc::new(MissingRecordedWitnessProvider)),
        }
    }
}

#[async_trait]
impl HarnessBackend for RecordedBackend {
    fn kind(&self) -> ChainBackendKind {
        ChainBackendKind::Recorded
    }

    fn label(&self) -> &str {
        &self.label
    }

    fn confirmation_label(&self) -> &str {
        "recorded"
    }

    fn domain(&self) -> DomainBinding {
        self.domain.clone()
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::unavailable()
    }

    fn chain_event_source(&self) -> HarnessResult<Box<dyn ChainEventSource>> {
        Err(HarnessError::Unsupported(
            "recorded backend cannot execute scenarios until replay chain events are implemented"
                .into(),
        ))
    }

    fn witness_provider(&self) -> SharedWitnessProvider {
        self.witness_provider.clone()
    }
}

struct MissingRecordedWitnessProvider;

#[async_trait]
impl PrivateWitnessProvider for MissingRecordedWitnessProvider {
    async fn account_proof(
        &self,
        _request: &AccountProofRequest,
    ) -> ghostpool_client::ClientResult<AccountProofResponse> {
        Err(ghostpool_client::ClientError::UnsupportedOperation(
            "recorded witness lookup is not implemented",
        ))
    }
}
