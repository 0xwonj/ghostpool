//! Harness user-client boundary.

use std::collections::BTreeSet;

use alloy_primitives::Address;
use serde::{Deserialize, Serialize};

use crate::{
    HarnessResult, SharedSignerWitnessProvider, SignedTxSource, TxSourceContext, TxSourceOutput,
};

/// Serializable user metadata for artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessUserManifest {
    /// Artifact privacy class.
    pub privacy_class: String,
    /// Stable user label.
    pub label: String,
    /// User address.
    pub address: Address,
    /// Transaction source label.
    pub tx_source: String,
    /// Nonce plan label.
    pub nonce_plan: String,
}

/// Result of asking one user actor for a transaction at a selected anchor.
#[derive(Debug, Clone)]
pub enum HarnessUserTxRequest {
    /// The user signed a transaction using the exact-anchor account nonce.
    Signed(TxSourceOutput),
    /// The selected anchor still reports a nonce already confirmed for this user.
    StaleAnchor { nonce: u64 },
    /// The selected anchor nonce is already reserved by this user.
    PendingAnchor { nonce: u64 },
    /// The user's configured transaction source is exhausted.
    SourceExhausted,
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
    /// Nonces confirmed for this user, used only to skip stale anchors.
    confirmed_nonces: BTreeSet<u64>,
    /// User-owned submitted nonces not yet confirmed or terminally filtered.
    pending_reservation_nonces: BTreeSet<u64>,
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
            confirmed_nonces: BTreeSet::new(),
            pending_reservation_nonces: BTreeSet::new(),
        }
    }

    /// Record that a user nonce has been confirmed by a canonical event.
    pub fn record_confirmed_nonce(&mut self, nonce: u64) {
        self.confirmed_nonces.insert(nonce);
    }

    /// Whether an anchor nonce is stale because this user already saw it confirmed.
    pub fn should_skip_anchor_nonce(&self, anchor_nonce: u64) -> bool {
        self.confirmed_nonces.contains(&anchor_nonce)
    }

    /// Number of user-owned pending reservations.
    pub fn pending_reservations(&self) -> usize {
        self.pending_reservation_nonces.len()
    }

    /// Whether this user can create another non-replacement transaction.
    pub fn has_pending_capacity(&self, max_in_flight: usize) -> bool {
        self.pending_reservations() < max_in_flight
    }

    /// Whether a user-owned nonce already has a pending reservation.
    pub fn has_pending_reservation_nonce(&self, nonce: u64) -> bool {
        self.pending_reservation_nonces.contains(&nonce)
    }

    /// Record a submitted local reservation for a user-owned nonce.
    pub fn record_pending_reservation(&mut self, nonce: u64) {
        self.pending_reservation_nonces.insert(nonce);
    }

    /// Clear a pending reservation after terminal confirmation/filtering.
    pub fn clear_pending_reservation(&mut self, nonce: u64) {
        self.pending_reservation_nonces.remove(&nonce);
    }

    /// Pull the next signed transaction for this user.
    pub async fn next_tx(
        &mut self,
        chain_id: u64,
        anchor: ghostpool_primitives::ChainAnchor,
        anchor_account_state: ghostpool_chain::AccountState,
        workload_id: impl Into<String>,
    ) -> HarnessResult<HarnessUserTxRequest> {
        if self.should_skip_anchor_nonce(anchor_account_state.nonce) {
            return Ok(HarnessUserTxRequest::StaleAnchor {
                nonce: anchor_account_state.nonce,
            });
        }
        if self.has_pending_reservation_nonce(anchor_account_state.nonce) {
            return Ok(HarnessUserTxRequest::PendingAnchor {
                nonce: anchor_account_state.nonce,
            });
        }
        match self
            .tx_source
            .next_tx(TxSourceContext {
                chain_id,
                anchor,
                anchor_account_state,
                user_label: self.label.clone(),
                user_address: self.address,
                workload_id: workload_id.into(),
            })
            .await?
        {
            Some(output) => Ok(HarnessUserTxRequest::Signed(output)),
            None => Ok(HarnessUserTxRequest::SourceExhausted),
        }
    }

    /// Artifact metadata for this user.
    pub fn manifest(
        &self,
        tx_source: impl Into<String>,
        nonce_plan: impl Into<String>,
    ) -> HarnessUserManifest {
        HarnessUserManifest {
            privacy_class: "restricted-diagnostic".into(),
            label: self.label.clone(),
            address: self.address,
            tx_source: tx_source.into(),
            nonce_plan: nonce_plan.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::VecDeque, sync::Arc};

    use alloy_primitives::{B256, U256};
    use bytes::Bytes;
    use ghostpool_client::InMemorySignerWitnessProvider;
    use ghostpool_crypto::SigningScalar;
    use ghostpool_primitives::ChainAnchor;

    use super::*;
    use crate::{StaticSignedTxSource, TxSourceOutput};

    #[tokio::test]
    async fn confirmed_nonce_history_skips_stale_anchor_without_signing_next_nonce() {
        let secret = SigningScalar::from_bytes([7u8; 32]).unwrap();
        let address = secret.ethereum_address();
        let mut user = HarnessUser::new(
            "user-0",
            address,
            Box::new(StaticSignedTxSource::new(VecDeque::from([
                TxSourceOutput {
                    signed_tx: Bytes::from_static(b"signed"),
                    sender: address,
                    nonce: 7,
                    label: "static".into(),
                },
            ]))),
            SharedSignerWitnessProvider::new(Arc::new(InMemorySignerWitnessProvider::new(
                31337, secret,
            ))),
        );
        user.record_confirmed_nonce(7);

        let output = user
            .next_tx(
                31337,
                ChainAnchor::new(
                    B256::repeat_byte(0xAA),
                    100,
                    B256::repeat_byte(0xBB),
                    U256::from(10),
                ),
                ghostpool_chain::AccountState::new(U256::from(1_000_000u64), 7),
                "test",
            )
            .await
            .unwrap();

        assert!(matches!(
            output,
            HarnessUserTxRequest::StaleAnchor { nonce: 7 }
        ));
    }

    #[tokio::test]
    async fn pending_reservation_skips_same_anchor_nonce_without_signing_replacement() {
        let secret = SigningScalar::from_bytes([8u8; 32]).unwrap();
        let address = secret.ethereum_address();
        let mut user = HarnessUser::new(
            "user-0",
            address,
            Box::new(StaticSignedTxSource::new(VecDeque::from([
                TxSourceOutput {
                    signed_tx: Bytes::from_static(b"signed"),
                    sender: address,
                    nonce: 7,
                    label: "static".into(),
                },
            ]))),
            SharedSignerWitnessProvider::new(Arc::new(InMemorySignerWitnessProvider::new(
                31337, secret,
            ))),
        );
        user.record_pending_reservation(7);

        let output = user
            .next_tx(
                31337,
                ChainAnchor::new(
                    B256::repeat_byte(0xAA),
                    100,
                    B256::repeat_byte(0xBB),
                    U256::from(10),
                ),
                ghostpool_chain::AccountState::new(U256::from(1_000_000u64), 7),
                "test",
            )
            .await
            .unwrap();

        assert!(matches!(
            output,
            HarnessUserTxRequest::PendingAnchor { nonce: 7 }
        ));
    }
}
