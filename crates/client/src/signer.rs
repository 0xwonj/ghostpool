//! Local signer witness provider boundary.

use alloy_primitives::{Address, B256};
use async_trait::async_trait;
use ghostpool_crypto::SigningScalar;
use ghostpool_primitives::ChainAnchor;
use serde::{Deserialize, Serialize};

use crate::ClientResult;

/// Request for local account secret material needed by the nullifier relation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningWitnessRequest {
    /// Expected EVM chain ID.
    pub chain_id: u64,
    /// Recovered transaction sender address.
    pub address: Address,
    /// Exact anchor for this preparation.
    pub anchor: ChainAnchor,
    /// EIP-1559 transaction signing hash.
    pub tx_signing_hash: B256,
}

/// Disclosure report for local signing witness access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningWitnessReport {
    /// Whether raw signing scalar material left the local client/prover boundary.
    pub signing_secret_exported: bool,
    /// Human-readable disclosure statement.
    pub disclosure: String,
}

impl SigningWitnessReport {
    /// Report for local-only scalar use.
    pub fn local_only() -> Self {
        Self {
            signing_secret_exported: false,
            disclosure:
                "local signing witness provider; scalar stays inside local client/prover boundary"
                    .into(),
        }
    }
}

/// Successful local signing witness response.
#[derive(Debug)]
pub struct SigningWitnessResponse {
    /// Native statement signing scalar witness.
    pub signing_scalar: SigningScalar,
    /// Disclosure and provenance report.
    pub report: SigningWitnessReport,
}

/// Local provider for nullifier signing witness material.
#[async_trait]
pub trait LocalSignerWitnessProvider: Send + Sync {
    /// Fetch the signing scalar witness for a recovered account address.
    async fn signing_witness(
        &self,
        request: &SigningWitnessRequest,
    ) -> ClientResult<SigningWitnessResponse>;
}

/// In-memory local signer witness provider.
#[derive(Debug, Clone)]
pub struct InMemorySignerWitnessProvider {
    expected_chain_id: u64,
    signing_scalar: SigningScalar,
}

impl InMemorySignerWitnessProvider {
    /// Create a provider for a single signing scalar.
    pub fn new(expected_chain_id: u64, signing_scalar: SigningScalar) -> Self {
        Self {
            expected_chain_id,
            signing_scalar,
        }
    }
}

#[async_trait]
impl LocalSignerWitnessProvider for InMemorySignerWitnessProvider {
    async fn signing_witness(
        &self,
        request: &SigningWitnessRequest,
    ) -> ClientResult<SigningWitnessResponse> {
        if request.chain_id != self.expected_chain_id {
            return Err(crate::ClientError::ExactBlockWitness(
                "chain_id mismatch".into(),
            ));
        }
        if request.address != self.signing_scalar.ethereum_address() {
            return Err(crate::ClientError::ExactBlockWitness(
                "signing witness address mismatch".into(),
            ));
        }
        if request.anchor.block_hash == B256::ZERO {
            return Err(crate::ClientError::ExactBlockWitness(
                "anchor block_hash must be nonzero".into(),
            ));
        }
        Ok(SigningWitnessResponse {
            signing_scalar: self.signing_scalar.clone(),
            report: SigningWitnessReport::local_only(),
        })
    }
}

/// Backwards-compatible test name for the in-memory signer provider.
#[cfg(any(test, feature = "test-utils"))]
pub type StaticSignerWitnessProvider = InMemorySignerWitnessProvider;

#[cfg(test)]
mod tests {
    use alloy_primitives::{U256, address};
    use ghostpool_crypto::SigningScalar;
    use ghostpool_primitives::ChainAnchor;

    use super::*;

    #[tokio::test]
    async fn static_signer_witness_provider_rejects_wrong_address() {
        let provider =
            StaticSignerWitnessProvider::new(31337, SigningScalar::from_bytes([7u8; 32]).unwrap());
        let request = SigningWitnessRequest {
            chain_id: 31337,
            address: address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6"),
            anchor: ChainAnchor::new(
                B256::repeat_byte(0xAA),
                100,
                B256::repeat_byte(0xBB),
                U256::from(1),
            ),
            tx_signing_hash: B256::repeat_byte(0xCC),
        };

        assert!(provider.signing_witness(&request).await.is_err());
    }
}
