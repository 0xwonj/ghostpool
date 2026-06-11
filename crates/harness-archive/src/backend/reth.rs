//! Reth backend integration.

#[cfg(feature = "reth")]
use std::{collections::VecDeque, path::Path, sync::Arc};

#[cfg(feature = "reth")]
use async_trait::async_trait;
#[cfg(feature = "reth")]
use ghostpool_chain::{
    BlockId, ChainEvent, ChainEventSource, ChainProvider, NewBlockEvent,
    ethereum::RethChainProvider,
};
#[cfg(feature = "reth")]
use ghostpool_client::{AccountProofRequest, AccountProofResponse, ClientError};
#[cfg(feature = "reth")]
use ghostpool_primitives::DomainBinding;

#[cfg(feature = "reth")]
use super::{BackendCapabilities, ChainBackendKind, HarnessBackend, SharedWitnessProvider};
#[cfg(feature = "reth")]
use crate::{HarnessError, HarnessResult};

/// Status summary for the Reth-backed harness integration.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RethBackendPlan {
    /// Human-readable plan label.
    pub label: String,
    /// Whether canonical update integration is implemented.
    pub canonical_updates: bool,
    /// Whether block-scoped confirmed-nullifier extraction is implemented.
    pub confirmed_nullifier_extraction: bool,
    /// Whether direct txpool or payload-builder handoff is implemented.
    pub direct_builder_integration: bool,
}

impl Default for RethBackendPlan {
    fn default() -> Self {
        Self {
            label: "reth".into(),
            canonical_updates: cfg!(feature = "reth"),
            confirmed_nullifier_extraction: false,
            direct_builder_integration: false,
        }
    }
}

/// Read-only Reth backend for canonical block observation.
#[cfg(feature = "reth")]
pub struct RethHarnessBackend {
    label: String,
    domain: DomainBinding,
    events: Vec<ChainEvent>,
    witness_provider: SharedWitnessProvider,
    exact_block_witnesses: bool,
}

#[cfg(feature = "reth")]
impl RethHarnessBackend {
    /// Open a Reth MDBX database and prepare a finite canonical block event stream.
    pub fn open(
        db_path: impl AsRef<Path>,
        domain: DomainBinding,
        start_block: Option<u64>,
        block_count: u64,
    ) -> HarnessResult<Self> {
        if block_count == 0 {
            return Err(HarnessError::InvalidConfig(
                "reth-live requires --block-count > 0".into(),
            ));
        }
        let provider = RethChainProvider::open(db_path.as_ref())?;
        let tip = provider.current_height();
        let start = start_block.unwrap_or_else(|| tip.saturating_sub(block_count - 1));
        let end = start
            .checked_add(block_count - 1)
            .ok_or_else(|| HarnessError::InvalidConfig("reth-live block range overflow".into()))?;
        if end > tip {
            return Err(HarnessError::InvalidConfig(format!(
                "reth-live block range {start}..={end} exceeds canonical tip {tip}"
            )));
        }

        let mut events = Vec::with_capacity(block_count as usize);
        for number in start..=end {
            let Some(block) = provider.block_info(BlockId::Number(number))? else {
                return Err(HarnessError::InvalidConfig(format!(
                    "reth-live canonical block {number} is missing from the Reth database"
                )));
            };
            events.push(ChainEvent::NewBlock(NewBlockEvent::empty(block)));
        }

        Ok(Self {
            label: "reth".into(),
            domain,
            events,
            witness_provider: SharedWitnessProvider::new(Arc::new(MissingRethWitnessProvider)),
            exact_block_witnesses: false,
        })
    }

    /// Open a Reth MDBX database and attach an exact-block witness provider.
    ///
    /// This keeps canonical event observation Reth-backed while allowing a
    /// separate exact-block witness backend, such as JSON-RPC `eth_getProof`,
    /// to support client-preparation smoke evidence.
    pub fn open_with_exact_witness_provider(
        db_path: impl AsRef<Path>,
        domain: DomainBinding,
        start_block: Option<u64>,
        block_count: u64,
        witness_provider: SharedWitnessProvider,
    ) -> HarnessResult<Self> {
        let mut backend = Self::open(db_path, domain, start_block, block_count)?;
        backend.witness_provider = witness_provider;
        backend.exact_block_witnesses = true;
        Ok(backend)
    }

    /// Number of finite chain events prepared from the database.
    pub fn event_count(&self) -> usize {
        self.events.len()
    }
}

#[cfg(feature = "reth")]
#[async_trait]
impl HarnessBackend for RethHarnessBackend {
    fn kind(&self) -> ChainBackendKind {
        ChainBackendKind::Reth
    }

    fn label(&self) -> &str {
        &self.label
    }

    fn confirmation_label(&self) -> &str {
        "reth-canonical-header-observation"
    }

    fn domain(&self) -> DomainBinding {
        self.domain.clone()
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities {
            chain_events: true,
            exact_block_witnesses: self.exact_block_witnesses,
            live_submission_transport: false,
            local_projection_appender: false,
            confirmed_nullifier_events: false,
        }
    }

    fn chain_event_source(&self) -> HarnessResult<Box<dyn ChainEventSource>> {
        Ok(Box::new(RethFiniteEventSource {
            events: self.events.clone().into(),
        }))
    }

    fn witness_provider(&self) -> SharedWitnessProvider {
        self.witness_provider.clone()
    }
}

#[cfg(feature = "reth")]
struct RethFiniteEventSource {
    events: VecDeque<ChainEvent>,
}

#[cfg(feature = "reth")]
#[async_trait]
impl ChainEventSource for RethFiniteEventSource {
    async fn next_event(&mut self) -> ghostpool_chain::Result<Option<ChainEvent>> {
        Ok(self.events.pop_front())
    }
}

#[cfg(feature = "reth")]
struct MissingRethWitnessProvider;

#[cfg(feature = "reth")]
#[async_trait]
impl ghostpool_client::PrivateWitnessProvider for MissingRethWitnessProvider {
    async fn account_proof(
        &self,
        _request: &AccountProofRequest,
    ) -> ghostpool_client::ClientResult<AccountProofResponse> {
        Err(ClientError::WitnessProvider(
            "reth-live canonical-header backend does not expose exact account witnesses; use a dedicated exact-block witness provider before client-path runs"
                .into(),
        ))
    }
}
