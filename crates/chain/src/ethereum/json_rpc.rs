//! JSON-RPC chain and exact-block account proof provider.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use alloy_primitives::{Address, B256, Bytes as AlloyBytes, U256};
use alloy_rlp::Encodable;
use alloy_trie::TrieAccount;
use async_trait::async_trait;
use parking_lot::RwLock;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AccountProofAtRequest, AccountProofProvider, BlockId, BlockInfo, ChainProvider, Error, Result,
};

/// JSON-RPC provider for public chain anchors and exact-block account proofs.
#[derive(Clone)]
pub struct JsonRpcChainProvider {
    endpoint: String,
    client: reqwest::Client,
    cache: Arc<JsonRpcBlockCache>,
    allow_insecure_transport: bool,
}

impl JsonRpcChainProvider {
    /// Create a JSON-RPC provider for an endpoint URL.
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            client: reqwest::Client::new(),
            cache: Arc::new(JsonRpcBlockCache::default()),
            allow_insecure_transport: false,
        }
    }

    /// Allow plaintext HTTP transport to non-loopback hosts.
    ///
    /// Witness queries disclose the queried address to the endpoint; sending
    /// them over plaintext HTTP additionally discloses it to the network path.
    /// This is rejected by default and must be opted into explicitly.
    pub fn allow_insecure_transport(mut self) -> Self {
        self.allow_insecure_transport = true;
        self
    }

    /// Endpoint URL.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn ensure_transport_allowed(&self) -> Result<()> {
        if self.allow_insecure_transport {
            return Ok(());
        }
        let url = reqwest::Url::parse(&self.endpoint)
            .map_err(|err| Error::InvalidRequest(format!("invalid JSON-RPC endpoint: {err}")))?;
        match url.scheme() {
            "https" => Ok(()),
            "http" => {
                let host = url.host_str().unwrap_or("");
                let trimmed = host.trim_start_matches('[').trim_end_matches(']');
                let is_loopback = trimmed == "localhost"
                    || trimmed
                        .parse::<std::net::IpAddr>()
                        .map(|ip| ip.is_loopback())
                        .unwrap_or(false);
                if is_loopback {
                    Ok(())
                } else {
                    Err(Error::InvalidRequest(
                        "plaintext http JSON-RPC endpoints are only allowed for loopback hosts; \
                         use https or allow_insecure_transport()"
                            .into(),
                    ))
                }
            }
            other => Err(Error::InvalidRequest(format!(
                "unsupported JSON-RPC endpoint scheme: {other}"
            ))),
        }
    }

    /// Build an exact-block `eth_getProof` JSON-RPC request body.
    pub fn eth_get_proof_request_body(
        address: Address,
        block_hash: B256,
        id: u64,
    ) -> Result<Value> {
        if block_hash == B256::ZERO {
            return Err(Error::InvalidRequest(
                "account proof block_hash must be nonzero".into(),
            ));
        }
        Ok(json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": "eth_getProof",
            "params": [
                hex_prefixed(address.as_slice()),
                Vec::<String>::new(),
                {
                    "blockHash": hex_prefixed(block_hash.as_slice()),
                    "requireCanonical": true
                }
            ]
        }))
    }

    async fn rpc<T: for<'de> Deserialize<'de>>(
        &self,
        method: &str,
        params: Value,
        id: u64,
    ) -> Result<T> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        self.rpc_body(body).await
    }

    async fn rpc_body<T: for<'de> Deserialize<'de>>(&self, body: Value) -> Result<T> {
        self.ensure_transport_allowed()?;
        let response = self
            .client
            .post(&self.endpoint)
            .json(&body)
            .send()
            .await
            .map_err(|err| Error::Provider(format!("JSON-RPC send failed: {err}")))?
            .json::<JsonRpcResponse<T>>()
            .await
            .map_err(|err| Error::Provider(format!("JSON-RPC decode failed: {err}")))?;
        response.into_result()
    }

    async fn endpoint_chain_id(&self) -> Result<u64> {
        parse_hex_u64(&self.rpc::<String>("eth_chainId", json!([]), 1).await?)
    }
}

impl ChainProvider for JsonRpcChainProvider {
    fn current_height(&self) -> u64 {
        self.cache.current_height.load(Ordering::Acquire)
    }

    fn block_info(&self, id: BlockId) -> Result<Option<BlockInfo>> {
        match id {
            BlockId::Number(number) => Ok(self.cache.blocks_by_number.read().get(&number).cloned()),
            BlockId::Hash(hash) => {
                let by_hash = self.cache.blocks_by_hash.read();
                let Some(number) = by_hash.get(&hash).copied() else {
                    return Ok(None);
                };
                drop(by_hash);
                Ok(self.cache.blocks_by_number.read().get(&number).cloned())
            }
        }
    }

    fn finalized_height(&self) -> Result<Option<u64>> {
        let height = self.cache.finalized_height.load(Ordering::Acquire);
        Ok(if height == 0 { None } else { Some(height) })
    }
}

#[async_trait]
impl AccountProofProvider for JsonRpcChainProvider {
    async fn account_proof_at(
        &self,
        request: &AccountProofAtRequest,
    ) -> Result<ghostpool_statement::AccountProofWitness> {
        request.validate_exact_block()?;
        let chain_id = self.endpoint_chain_id().await?;
        if chain_id != request.chain_id {
            return Err(Error::InvalidRequest(
                "JSON-RPC endpoint chain_id mismatch".into(),
            ));
        }
        let proof_response = self
            .rpc_body::<RpcAccountProof>(Self::eth_get_proof_request_body(
                request.address,
                request.anchor.block_hash,
                2,
            )?)
            .await?;
        if proof_response.address != request.address {
            return Err(Error::InvalidRequest(
                "JSON-RPC account proof address mismatch".into(),
            ));
        }
        proof_response.into_witness()
    }

    async fn anchor_header_rlp_at(
        &self,
        request: &crate::AnchorHeaderAtRequest,
    ) -> Result<AlloyBytes> {
        request.validate_exact_block()?;
        let chain_id = self.endpoint_chain_id().await?;
        if chain_id != request.chain_id {
            return Err(Error::InvalidRequest(
                "JSON-RPC endpoint chain_id mismatch".into(),
            ));
        }
        let header: alloy_consensus::Header = self
            .rpc(
                "eth_getBlockByHash",
                json!([hex_prefixed(request.anchor.block_hash.as_slice()), false]),
                3,
            )
            .await?;
        let encoded = alloy_rlp::encode(&header);
        // Fail closed: any serde/field mismatch surfaces as a hash mismatch
        // instead of silently re-encoding a wrong header.
        if alloy_primitives::keccak256(&encoded) != request.anchor.block_hash {
            return Err(Error::Provider(
                "eth_getBlockByHash header does not hash to the requested anchor block hash".into(),
            ));
        }
        Ok(encoded.into())
    }
}

#[derive(Default)]
struct JsonRpcBlockCache {
    current_height: AtomicU64,
    finalized_height: AtomicU64,
    blocks_by_number: RwLock<HashMap<u64, BlockInfo>>,
    blocks_by_hash: RwLock<HashMap<B256, u64>>,
}

#[derive(Debug, Deserialize)]
struct JsonRpcResponse<T> {
    result: Option<T>,
    error: Option<JsonRpcError>,
}

impl<T> JsonRpcResponse<T> {
    fn into_result(self) -> Result<T> {
        match (self.result, self.error) {
            (Some(result), None) => Ok(result),
            (_, Some(error)) => Err(Error::Provider(format!(
                "JSON-RPC error {}: {}",
                error.code, error.message
            ))),
            (None, None) => Err(Error::Provider("JSON-RPC response missing result".into())),
        }
    }
}

#[derive(Debug, Deserialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RpcAccountProof {
    address: Address,
    account_proof: Vec<String>,
    balance: String,
    code_hash: B256,
    nonce: String,
    storage_hash: B256,
}

impl RpcAccountProof {
    fn into_witness(self) -> Result<ghostpool_statement::AccountProofWitness> {
        let account = TrieAccount {
            nonce: parse_hex_u64(&self.nonce)?,
            balance: parse_hex_u256(&self.balance)?,
            storage_root: self.storage_hash,
            code_hash: self.code_hash,
        };
        let mut account_rlp = Vec::new();
        account.encode(&mut account_rlp);
        let proof_nodes = self
            .account_proof
            .iter()
            .map(|node| parse_hex_bytes(node).map(AlloyBytes::from))
            .collect::<Result<Vec<_>>>()?;

        Ok(ghostpool_statement::AccountProofWitness {
            account_rlp: Some(account_rlp),
            proof_nodes,
        })
    }
}

fn hex_prefixed(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(2 + bytes.len() * 2);
    out.push_str("0x");
    for byte in bytes {
        use core::fmt::Write as _;
        write!(&mut out, "{byte:02x}").expect("write to string");
    }
    out
}

fn parse_hex_u64(value: &str) -> Result<u64> {
    let raw = strip_hex_prefix(value)?;
    u64::from_str_radix(if raw.is_empty() { "0" } else { raw }, 16)
        .map_err(|_| Error::Provider(format!("invalid hex u64 quantity: {value}")))
}

fn parse_hex_u256(value: &str) -> Result<U256> {
    let raw = strip_hex_prefix(value)?;
    U256::from_str_radix(if raw.is_empty() { "0" } else { raw }, 16)
        .map_err(|_| Error::Provider(format!("invalid hex U256 quantity: {value}")))
}

fn parse_hex_bytes(value: &str) -> Result<Vec<u8>> {
    let raw = strip_hex_prefix(value)?;
    if raw.len() % 2 != 0 {
        return Err(Error::Provider("hex byte string has odd length".into()));
    }
    alloy_primitives::hex::decode(raw)
        .map_err(|_| Error::Provider("invalid hex byte string".into()))
}

fn strip_hex_prefix(value: &str) -> Result<&str> {
    value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
        .ok_or_else(|| Error::Provider(format!("hex value missing 0x prefix: {value}")))
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, address};

    use super::*;

    #[test]
    fn plaintext_http_transport_is_loopback_only() {
        assert!(
            JsonRpcChainProvider::new("https://rpc.example.org")
                .ensure_transport_allowed()
                .is_ok()
        );
        assert!(
            JsonRpcChainProvider::new("http://127.0.0.1:8545")
                .ensure_transport_allowed()
                .is_ok()
        );
        assert!(
            JsonRpcChainProvider::new("http://localhost:8545")
                .ensure_transport_allowed()
                .is_ok()
        );
        assert!(
            JsonRpcChainProvider::new("http://[::1]:8545")
                .ensure_transport_allowed()
                .is_ok()
        );
        assert!(
            JsonRpcChainProvider::new("http://rpc.example.org")
                .ensure_transport_allowed()
                .is_err()
        );
        assert!(
            JsonRpcChainProvider::new("http://rpc.example.org")
                .allow_insecure_transport()
                .ensure_transport_allowed()
                .is_ok()
        );
    }

    #[test]
    fn eth_get_proof_request_uses_block_hash_not_latest() {
        let body = JsonRpcChainProvider::eth_get_proof_request_body(
            address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6"),
            B256::repeat_byte(0xAA),
            7,
        )
        .unwrap();
        let raw = serde_json::to_string(&body).unwrap();

        assert!(raw.contains("\"eth_getProof\""));
        assert!(raw.contains("\"blockHash\""));
        assert!(raw.contains("\"requireCanonical\":true"));
        assert!(!raw.contains("latest"));
    }
}
