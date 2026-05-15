//! Harness user-client boundary.

use alloy_primitives::Address;
use serde::{Deserialize, Serialize};

use crate::{
    HarnessResult, SharedSignerWitnessProvider, SignedTxSource, TxSourceContext, TxSourceOutput,
};

/// Serializable user metadata for artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessUserManifest {
    /// Stable user label.
    pub label: String,
    /// User address.
    pub address: Address,
    /// Transaction source label.
    pub tx_source: String,
    /// Nonce plan label.
    pub nonce_plan: String,
}

/// One user-side GhostPool client boundary.
pub struct HarnessUser {
    /// Stable user label.
    pub label: String,
    /// User address.
    pub address: Address,
    /// User-scoped signed transaction source.
    pub tx_source: Box<dyn SignedTxSource>,
    /// User-local signing witness provider.
    pub signer_provider: SharedSignerWitnessProvider,
}

impl HarnessUser {
    /// Create a harness user.
    pub fn new(
        label: impl Into<String>,
        address: Address,
        tx_source: Box<dyn SignedTxSource>,
        signer_provider: SharedSignerWitnessProvider,
    ) -> Self {
        Self {
            label: label.into(),
            address,
            tx_source,
            signer_provider,
        }
    }

    /// Pull the next signed transaction for this user.
    pub async fn next_tx(
        &mut self,
        chain_id: u64,
        anchor: ghostpool_primitives::ChainAnchor,
        workload_id: impl Into<String>,
    ) -> HarnessResult<Option<TxSourceOutput>> {
        self.tx_source
            .next_tx(TxSourceContext {
                chain_id,
                anchor,
                user_label: self.label.clone(),
                user_address: self.address,
                workload_id: workload_id.into(),
            })
            .await
    }

    /// Artifact metadata for this user.
    pub fn manifest(
        &self,
        tx_source: impl Into<String>,
        nonce_plan: impl Into<String>,
    ) -> HarnessUserManifest {
        HarnessUserManifest {
            label: self.label.clone(),
            address: self.address,
            tx_source: tx_source.into(),
            nonce_plan: nonce_plan.into(),
        }
    }
}
