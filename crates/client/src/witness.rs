//! Private witness provider boundary.

use alloy_primitives::{Address, B256};
use async_trait::async_trait;
use ghostpool_primitives::ChainAnchor;
use ghostpool_statement::AccountProofWitness;
use serde::{Deserialize, Serialize};

use crate::{ClientError, ClientResult};

/// Request for an exact-block account proof witness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountProofRequest {
    /// Expected EVM chain ID.
    pub chain_id: u64,
    /// Account address whose witness is required.
    pub address: Address,
    /// Exact anchor. Providers must query by `anchor.block_hash`, not `latest`.
    pub anchor: ChainAnchor,
}

impl AccountProofRequest {
    /// Validate that the request is pinned to an exact block hash.
    pub fn validate_exact_block(&self) -> ClientResult<()> {
        if self.chain_id == 0 {
            return Err(ClientError::InvalidRequest("chain_id must be nonzero"));
        }
        if self.anchor.block_hash == B256::ZERO {
            return Err(ClientError::ExactBlockWitness(
                "anchor block_hash must be nonzero".into(),
            ));
        }
        Ok(())
    }
}

/// Kind of witness provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum WitnessProviderKind {
    /// Deterministic local test provider.
    Mock,
    /// Synthetic local chain provider with Ethereum-rule-valid trie proofs.
    LocalSynthetic,
    /// JSON-RPC EIP-1186 provider using exact EIP-1898 block-hash queries.
    JsonRpc,
    /// Local Reth database provider.
    Reth,
    /// Externally defined provider.
    Custom(String),
}

/// Witness provider disclosure report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessProviderReport {
    /// Provider kind.
    pub provider_kind: WitnessProviderKind,
    /// Exact block hash queried.
    pub exact_block_hash: B256,
    /// Chain ID used for the request.
    pub chain_id: u64,
    /// Whether the provider saw the queried account address.
    pub address_disclosed: bool,
    /// Whether the provider saw account nonce data.
    pub nonce_disclosed: bool,
    /// Whether a remote endpoint was used.
    pub remote_endpoint_used: bool,
    /// Human-readable disclosure statement.
    pub disclosure: String,
}

impl WitnessProviderReport {
    /// Report for a deterministic local provider.
    pub fn local_mock(request: &AccountProofRequest) -> Self {
        Self {
            provider_kind: WitnessProviderKind::Mock,
            exact_block_hash: request.anchor.block_hash,
            chain_id: request.chain_id,
            address_disclosed: false,
            nonce_disclosed: false,
            remote_endpoint_used: false,
            disclosure: "local mock witness provider; no remote endpoint used".into(),
        }
    }

    /// Report for a synthetic local chain provider.
    pub fn local_synthetic(request: &AccountProofRequest) -> Self {
        Self {
            provider_kind: WitnessProviderKind::LocalSynthetic,
            exact_block_hash: request.anchor.block_hash,
            chain_id: request.chain_id,
            address_disclosed: false,
            nonce_disclosed: false,
            remote_endpoint_used: false,
            disclosure:
                "local synthetic account proof provider; Ethereum trie rules with synthetic state"
                    .into(),
        }
    }

    /// Report for an exact-block JSON-RPC provider.
    pub fn json_rpc(request: &AccountProofRequest) -> Self {
        Self {
            provider_kind: WitnessProviderKind::JsonRpc,
            exact_block_hash: request.anchor.block_hash,
            chain_id: request.chain_id,
            address_disclosed: true,
            nonce_disclosed: true,
            remote_endpoint_used: true,
            disclosure:
                "JSON-RPC eth_getProof witness provider; endpoint sees queried address and block hash"
            .into(),
        }
    }

    /// Report for a local Reth-backed account proof provider.
    pub fn reth(request: &AccountProofRequest) -> Self {
        Self {
            provider_kind: WitnessProviderKind::Reth,
            exact_block_hash: request.anchor.block_hash,
            chain_id: request.chain_id,
            address_disclosed: false,
            nonce_disclosed: false,
            remote_endpoint_used: false,
            disclosure:
                "local Reth account proof provider; address and nonce remain on the local host"
                    .into(),
        }
    }
}

/// Successful account proof response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountProofResponse {
    /// Native statement account proof witness.
    pub witness: AccountProofWitness,
    /// Disclosure and provenance report.
    pub report: WitnessProviderReport,
}

/// Request for the RLP-encoded anchor block header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorHeaderRequest {
    /// Expected EVM chain ID.
    pub chain_id: u64,
    /// Exact anchor whose header is required.
    pub anchor: ChainAnchor,
}

/// Successful anchor header response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorHeaderResponse {
    /// RLP-encoded header bytes; must hash to `anchor.block_hash`.
    pub header_rlp: alloy_primitives::Bytes,
}

/// Client-side provider for private account witnesses.
#[async_trait]
pub trait PrivateWitnessProvider: Send + Sync {
    /// Fetch an exact-block account proof witness.
    async fn account_proof(
        &self,
        request: &AccountProofRequest,
    ) -> ClientResult<AccountProofResponse>;

    /// Fetch the RLP-encoded anchor block header for in-statement binding.
    ///
    /// The client verifies the returned bytes against the anchor before
    /// proving, so providers do not have to be trusted for header integrity.
    async fn anchor_header(
        &self,
        request: &AnchorHeaderRequest,
    ) -> ClientResult<AnchorHeaderResponse>;
}

/// Deterministic local witness provider for tests and offline pipelines.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone)]
pub struct StaticWitnessProvider {
    expected_chain_id: u64,
    expected_address: Address,
    expected_anchor: ChainAnchor,
    witness: AccountProofWitness,
    anchor_header_rlp: alloy_primitives::Bytes,
}

#[cfg(any(test, feature = "test-utils"))]
impl StaticWitnessProvider {
    /// Create a provider that accepts exactly one account/anchor tuple.
    pub fn new(
        expected_chain_id: u64,
        expected_address: Address,
        expected_anchor: ChainAnchor,
        witness: AccountProofWitness,
        anchor_header_rlp: impl Into<alloy_primitives::Bytes>,
    ) -> Self {
        Self {
            expected_chain_id,
            expected_address,
            expected_anchor,
            witness,
            anchor_header_rlp: anchor_header_rlp.into(),
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
#[async_trait]
impl PrivateWitnessProvider for StaticWitnessProvider {
    async fn account_proof(
        &self,
        request: &AccountProofRequest,
    ) -> ClientResult<AccountProofResponse> {
        request.validate_exact_block()?;
        if request.chain_id != self.expected_chain_id {
            return Err(ClientError::ExactBlockWitness("chain_id mismatch".into()));
        }
        if request.address != self.expected_address {
            return Err(ClientError::ExactBlockWitness("address mismatch".into()));
        }
        if request.anchor != self.expected_anchor {
            return Err(ClientError::ExactBlockWitness("anchor mismatch".into()));
        }
        Ok(AccountProofResponse {
            witness: self.witness.clone(),
            report: WitnessProviderReport::local_mock(request),
        })
    }

    async fn anchor_header(
        &self,
        request: &AnchorHeaderRequest,
    ) -> ClientResult<AnchorHeaderResponse> {
        if request.chain_id != self.expected_chain_id {
            return Err(ClientError::ExactBlockWitness("chain_id mismatch".into()));
        }
        if request.anchor != self.expected_anchor {
            return Err(ClientError::ExactBlockWitness("anchor mismatch".into()));
        }
        Ok(AnchorHeaderResponse {
            header_rlp: self.anchor_header_rlp.clone(),
        })
    }
}

/// Client witness adapter for chain-owned account proof providers.
#[cfg(feature = "chain-provider")]
#[derive(Clone)]
pub struct ChainAccountWitnessProvider {
    provider: std::sync::Arc<dyn ghostpool_chain::AccountProofProvider>,
    report_kind: WitnessProviderKind,
}

#[cfg(feature = "chain-provider")]
impl ChainAccountWitnessProvider {
    /// Wrap a provider for synthetic local state.
    pub fn local_synthetic(
        provider: std::sync::Arc<dyn ghostpool_chain::AccountProofProvider>,
    ) -> Self {
        Self {
            provider,
            report_kind: WitnessProviderKind::LocalSynthetic,
        }
    }

    /// Wrap a provider for exact-block JSON-RPC state.
    pub fn json_rpc(provider: std::sync::Arc<dyn ghostpool_chain::AccountProofProvider>) -> Self {
        Self {
            provider,
            report_kind: WitnessProviderKind::JsonRpc,
        }
    }

    /// Wrap a provider for local Reth-backed state.
    pub fn reth(provider: std::sync::Arc<dyn ghostpool_chain::AccountProofProvider>) -> Self {
        Self {
            provider,
            report_kind: WitnessProviderKind::Reth,
        }
    }

    /// Wrap a provider with a custom disclosure label.
    pub fn custom(
        provider: std::sync::Arc<dyn ghostpool_chain::AccountProofProvider>,
        label: impl Into<String>,
    ) -> Self {
        Self {
            provider,
            report_kind: WitnessProviderKind::Custom(label.into()),
        }
    }

    fn report(&self, request: &AccountProofRequest) -> WitnessProviderReport {
        match &self.report_kind {
            WitnessProviderKind::Mock => WitnessProviderReport::local_mock(request),
            WitnessProviderKind::LocalSynthetic => WitnessProviderReport::local_synthetic(request),
            WitnessProviderKind::JsonRpc => WitnessProviderReport::json_rpc(request),
            WitnessProviderKind::Reth => WitnessProviderReport::reth(request),
            WitnessProviderKind::Custom(label) => WitnessProviderReport {
                provider_kind: WitnessProviderKind::Custom(label.clone()),
                exact_block_hash: request.anchor.block_hash,
                chain_id: request.chain_id,
                address_disclosed: true,
                nonce_disclosed: true,
                remote_endpoint_used: false,
                disclosure: format!("custom chain account proof provider: {label}"),
            },
        }
    }
}

#[cfg(feature = "chain-provider")]
#[async_trait]
impl PrivateWitnessProvider for ChainAccountWitnessProvider {
    async fn account_proof(
        &self,
        request: &AccountProofRequest,
    ) -> ClientResult<AccountProofResponse> {
        request.validate_exact_block()?;
        let witness = self
            .provider
            .account_proof_at(&ghostpool_chain::AccountProofAtRequest {
                chain_id: request.chain_id,
                address: request.address,
                anchor: request.anchor,
            })
            .await
            .map_err(|err| ClientError::WitnessProvider(err.to_string()))?;
        Ok(AccountProofResponse {
            witness,
            report: self.report(request),
        })
    }

    async fn anchor_header(
        &self,
        request: &AnchorHeaderRequest,
    ) -> ClientResult<AnchorHeaderResponse> {
        let header_rlp = self
            .provider
            .anchor_header_rlp_at(&ghostpool_chain::AnchorHeaderAtRequest {
                chain_id: request.chain_id,
                anchor: request.anchor,
            })
            .await
            .map_err(|err| ClientError::WitnessProvider(err.to_string()))?;
        Ok(AnchorHeaderResponse { header_rlp })
    }
}

#[cfg(feature = "json-rpc")]
mod json_rpc {
    use ghostpool_chain::ethereum::JsonRpcChainProvider;
    use serde_json::Value;

    use super::*;

    /// JSON-RPC EIP-1186 witness adapter using chain-owned RPC logic.
    #[derive(Clone)]
    pub struct JsonRpcWitnessProvider {
        endpoint: String,
        inner: ChainAccountWitnessProvider,
    }

    impl JsonRpcWitnessProvider {
        /// Create a JSON-RPC witness provider.
        pub fn new(endpoint: impl Into<String>) -> Self {
            let endpoint = endpoint.into();
            let provider = std::sync::Arc::new(JsonRpcChainProvider::new(endpoint.clone()));
            Self {
                endpoint,
                inner: ChainAccountWitnessProvider::json_rpc(provider),
            }
        }

        /// JSON-RPC endpoint URL.
        pub fn endpoint(&self) -> &str {
            &self.endpoint
        }

        /// Build the exact-block `eth_getProof` request body.
        pub fn eth_get_proof_request_body(
            request: &AccountProofRequest,
            id: u64,
        ) -> ClientResult<Value> {
            request.validate_exact_block()?;
            JsonRpcChainProvider::eth_get_proof_request_body(
                request.address,
                request.anchor.block_hash,
                id,
            )
            .map_err(|err| ClientError::WitnessProvider(err.to_string()))
        }
    }

    #[async_trait]
    impl PrivateWitnessProvider for JsonRpcWitnessProvider {
        async fn account_proof(
            &self,
            request: &AccountProofRequest,
        ) -> ClientResult<AccountProofResponse> {
            self.inner.account_proof(request).await
        }

        async fn anchor_header(
            &self,
            request: &AnchorHeaderRequest,
        ) -> ClientResult<AnchorHeaderResponse> {
            self.inner.anchor_header(request).await
        }
    }

    #[cfg(test)]
    mod tests {
        use alloy_primitives::{U256, address};
        use ghostpool_primitives::ChainAnchor;

        use super::*;

        #[test]
        fn eth_get_proof_request_uses_block_hash_not_latest() {
            let request = AccountProofRequest {
                chain_id: 31337,
                address: address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6"),
                anchor: ChainAnchor::new(
                    B256::repeat_byte(0xAA),
                    100,
                    B256::repeat_byte(0xBB),
                    U256::from(1),
                ),
            };

            let body = JsonRpcWitnessProvider::eth_get_proof_request_body(&request, 7).unwrap();
            let raw = serde_json::to_string(&body).unwrap();

            assert!(raw.contains("\"eth_getProof\""));
            assert!(raw.contains("\"blockHash\""));
            assert!(raw.contains("\"requireCanonical\":true"));
            assert!(!raw.contains("latest"));
        }

        #[test]
        fn eth_get_proof_request_rejects_missing_block_hash() {
            let request = AccountProofRequest {
                chain_id: 31337,
                address: address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6"),
                anchor: ChainAnchor::new(B256::ZERO, 100, B256::repeat_byte(0xBB), U256::from(1)),
            };

            assert!(JsonRpcWitnessProvider::eth_get_proof_request_body(&request, 7).is_err());
        }
    }
}

#[cfg(feature = "json-rpc")]
pub use json_rpc::JsonRpcWitnessProvider;

#[cfg(test)]
mod tests {
    use alloy_primitives::{U256, address};
    use ghostpool_primitives::ChainAnchor;

    use super::*;

    #[tokio::test]
    async fn static_witness_provider_requires_exact_anchor() {
        let address = address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6");
        let anchor = ChainAnchor::new(
            B256::repeat_byte(0xAA),
            100,
            B256::repeat_byte(0xBB),
            U256::from(1),
        );
        let provider = StaticWitnessProvider::new(
            31337,
            address,
            anchor,
            AccountProofWitness {
                account_rlp: None,
                proof_nodes: Vec::new(),
            },
            alloy_primitives::Bytes::from_static(b"static-header-rlp"),
        );
        let request = AccountProofRequest {
            chain_id: 31337,
            address,
            anchor,
        };

        let response = provider.account_proof(&request).await.unwrap();
        assert_eq!(response.report.provider_kind, WitnessProviderKind::Mock);

        let mut wrong = request;
        wrong.anchor.block_hash = B256::repeat_byte(0xCC);
        assert!(provider.account_proof(&wrong).await.is_err());
    }
}
