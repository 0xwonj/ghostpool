//! Private witness provider boundary.

use alloy_primitives::{Address, B256};
use async_trait::async_trait;
use ghostpool_primitives::ChainAnchor;
use ghostpool_statement::AccountProofWitness;
use serde::{Deserialize, Serialize};

use crate::ClientResult;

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

/// Kind of witness provider used for evidence labeling.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum WitnessProviderKind {
    /// Deterministic local test provider.
    Mock,
    /// JSON-RPC EIP-1186 provider using exact EIP-1898 block-hash queries.
    JsonRpc,
    /// Later externally defined provider.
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

/// Successful account proof response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountProofResponse {
    /// Native statement account proof witness.
    pub witness: AccountProofWitness,
    /// Disclosure and provenance report.
    pub report: WitnessProviderReport,
}

/// Client-side provider for private account witnesses.
#[async_trait]
pub trait PrivateWitnessProvider: Send + Sync {
    /// Fetch an exact-block account proof witness.
    async fn account_proof(
        &self,
        request: &AccountProofRequest,
    ) -> ClientResult<AccountProofResponse>;
}
