//! JSON-RPC harness backend assembly.

use std::sync::Arc;

use async_trait::async_trait;
use ghostpool_chain::ChainEventSource;
use ghostpool_chain::ethereum::JsonRpcChainProvider;
use ghostpool_client::ChainAccountWitnessProvider;
use ghostpool_primitives::DomainBinding;

use super::{BackendCapabilities, ChainBackendKind, HarnessBackend};
use crate::{HarnessError, HarnessResult, SharedWitnessProvider};

/// JSON-RPC backed harness chain backend.
pub struct JsonRpcHarnessBackend {
    label: String,
    domain: DomainBinding,
    witness_provider: SharedWitnessProvider,
}

impl JsonRpcHarnessBackend {
    /// Create a JSON-RPC harness backend.
    pub fn new(endpoint: impl Into<String>, domain: DomainBinding) -> Self {
        let provider = Arc::new(JsonRpcChainProvider::new(endpoint));
        let witness_provider = SharedWitnessProvider::new(Arc::new(
            ChainAccountWitnessProvider::json_rpc(provider.clone()),
        ));
        Self {
            label: "json-rpc".into(),
            domain,
            witness_provider,
        }
    }
}

#[async_trait]
impl HarnessBackend for JsonRpcHarnessBackend {
    fn kind(&self) -> ChainBackendKind {
        ChainBackendKind::JsonRpc
    }

    fn label(&self) -> &str {
        &self.label
    }

    fn confirmation_label(&self) -> &str {
        "external-or-none"
    }

    fn domain(&self) -> DomainBinding {
        self.domain.clone()
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            chain_events: false,
            exact_block_witnesses: true,
            live_submission_transport: false,
            local_projection_appender: false,
            confirmed_nullifier_events: false,
        }
    }

    fn chain_event_source(&self) -> HarnessResult<Box<dyn ChainEventSource>> {
        Err(HarnessError::Unsupported(
            "json-rpc backend cannot execute scenarios until canonical event polling is implemented"
                .into(),
        ))
    }

    fn witness_provider(&self) -> SharedWitnessProvider {
        self.witness_provider.clone()
    }
}
