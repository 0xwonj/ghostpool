//! RPC client for communicating with a GhostPool validator node.

use ghostpool_primitives::TxEnvelope;
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Pool statistics returned by the validator.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolStats {
    pub verified_count: usize,
    pub verified_size_bytes: usize,
    pub current_height: u64,
}

/// Response from transaction submission.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubmitResponse {
    pub accepted: bool,
    pub nullifier: String,
    pub result: String,
}

/// Health check response.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthResponse {
    pub status: String,
    pub version: String,
}

/// Error response from the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ErrorBody {
    error: String,
}

/// HTTP RPC client for a GhostPool validator.
pub struct RpcClient {
    base_url: String,
    http: reqwest::Client,
}

impl RpcClient {
    /// Create a new RPC client pointing at the given base URL.
    pub fn new(base_url: impl Into<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
        }
    }

    /// Submit a transaction envelope to the validator.
    pub async fn submit_tx(&self, envelope: &TxEnvelope) -> Result<SubmitResponse> {
        let url = format!("{}/api/v1/tx/submit", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(envelope)
            .send()
            .await
            .map_err(|e| Error::Rpc(format!("request failed: {e}")))?;

        if resp.status().is_success() {
            resp.json()
                .await
                .map_err(|e| Error::Rpc(format!("invalid response: {e}")))
        } else {
            let body: ErrorBody = resp
                .json()
                .await
                .map_err(|e| Error::Rpc(format!("invalid error response: {e}")))?;
            Err(Error::Rpc(body.error))
        }
    }

    /// Get transaction by nullifier hex string.
    pub async fn get_tx(&self, nullifier_hex: &str) -> Result<Option<TxEnvelope>> {
        let url = format!("{}/api/v1/tx/{nullifier_hex}", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| Error::Rpc(format!("request failed: {e}")))?;

        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }

        if resp.status().is_success() {
            let tx = resp
                .json()
                .await
                .map_err(|e| Error::Rpc(format!("invalid response: {e}")))?;
            Ok(Some(tx))
        } else {
            let body: ErrorBody = resp
                .json()
                .await
                .map_err(|e| Error::Rpc(format!("invalid error response: {e}")))?;
            Err(Error::Rpc(body.error))
        }
    }

    /// Get pool statistics.
    pub async fn pool_stats(&self) -> Result<PoolStats> {
        let url = format!("{}/api/v1/pool/stats", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| Error::Rpc(format!("request failed: {e}")))?;

        if resp.status().is_success() {
            resp.json()
                .await
                .map_err(|e| Error::Rpc(format!("invalid response: {e}")))
        } else {
            let body: ErrorBody = resp
                .json()
                .await
                .map_err(|e| Error::Rpc(format!("invalid error response: {e}")))?;
            Err(Error::Rpc(body.error))
        }
    }

    /// Health check.
    pub async fn health(&self) -> Result<HealthResponse> {
        let url = format!("{}/api/v1/health", self.base_url);
        let resp = self
            .http
            .get(&url)
            .send()
            .await
            .map_err(|e| Error::Rpc(format!("request failed: {e}")))?;

        if resp.status().is_success() {
            resp.json()
                .await
                .map_err(|e| Error::Rpc(format!("invalid response: {e}")))
        } else {
            Err(Error::Rpc("health check failed".to_string()))
        }
    }
}
