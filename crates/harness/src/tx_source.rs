//! User-scoped signed transaction sources.

use std::collections::VecDeque;

use alloy_primitives::{Address, Bytes as AlloyBytes, U256, address};
use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_client::SignedEip1559TxBuilder;
use ghostpool_crypto::SigningScalar;
use ghostpool_primitives::ChainAnchor;

use crate::{HarnessError, HarnessResult};

/// Context passed to a user-scoped transaction source.
#[derive(Debug, Clone)]
pub struct TxSourceContext {
    /// EVM chain ID.
    pub chain_id: u64,
    /// Exact anchor selected for this scenario run.
    pub anchor: ChainAnchor,
    /// Stable harness user label.
    pub user_label: String,
    /// Address expected for this user.
    pub user_address: Address,
    /// Workload identifier.
    pub workload_id: String,
}

/// Output from a signed transaction source.
#[derive(Debug, Clone)]
pub struct TxSourceOutput {
    /// Exact EIP-2718 signed EIP-1559 transaction bytes.
    pub signed_tx: Bytes,
    /// Expected sender address.
    pub sender: Address,
    /// Account nonce consumed by the transaction.
    pub nonce: u64,
    /// Source label recorded in artifacts.
    pub label: String,
}

/// Source of signed EIP-1559 transaction bytes for one harness user.
#[async_trait]
pub trait SignedTxSource: Send {
    /// Produce the next signed transaction. `None` means the source is exhausted.
    async fn next_tx(&mut self, context: TxSourceContext) -> HarnessResult<Option<TxSourceOutput>>;
}

/// Deterministic generated EIP-1559 transaction source for one user.
#[derive(Debug, Clone)]
pub struct GeneratedEip1559TxSource {
    secret: SigningScalar,
    next_nonce: u64,
    remaining: usize,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    to: Address,
    value: U256,
    input: AlloyBytes,
}

impl GeneratedEip1559TxSource {
    /// Create a generated transaction source for one user.
    pub fn for_user(secret: SigningScalar, start_nonce: u64, tx_count: usize) -> Self {
        Self {
            secret,
            next_nonce: start_nonce,
            remaining: tx_count,
            gas_limit: 50_000,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 2,
            to: address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6"),
            value: U256::from(10),
            input: AlloyBytes::from(vec![0, 1, 2, 0]),
        }
    }

    /// Sender derived from the signing scalar.
    pub fn sender(&self) -> Address {
        self.secret.ethereum_address()
    }

    fn sign(&self, chain_id: u64, nonce: u64) -> HarnessResult<Bytes> {
        SignedEip1559TxBuilder::new(self.secret.clone(), nonce, self.to)
            .gas_limit(self.gas_limit)
            .max_fee_per_gas(self.max_fee_per_gas)
            .max_priority_fee_per_gas(self.max_priority_fee_per_gas)
            .value(self.value)
            .input(self.input.clone())
            .sign(chain_id)
            .map_err(|err| HarnessError::InvalidConfig(err.to_string()))
    }
}

#[async_trait]
impl SignedTxSource for GeneratedEip1559TxSource {
    async fn next_tx(&mut self, context: TxSourceContext) -> HarnessResult<Option<TxSourceOutput>> {
        if self.remaining == 0 {
            return Ok(None);
        }
        let sender = self.sender();
        if sender != context.user_address {
            return Err(HarnessError::InvalidConfig(format!(
                "tx source sender {sender} does not match harness user {} ({})",
                context.user_label, context.user_address
            )));
        }
        let nonce = self.next_nonce;
        self.next_nonce = self
            .next_nonce
            .checked_add(1)
            .ok_or_else(|| HarnessError::InvalidConfig("generated nonce overflow".into()))?;
        self.remaining -= 1;
        Ok(Some(TxSourceOutput {
            signed_tx: self.sign(context.chain_id, nonce)?,
            sender,
            nonce,
            label: "generated-eip1559".into(),
        }))
    }
}

/// Static signed transaction source for replay/corpus-based runs.
#[derive(Debug, Clone)]
pub struct StaticSignedTxSource {
    txs: VecDeque<TxSourceOutput>,
}

impl StaticSignedTxSource {
    /// Create a static signed transaction source.
    pub fn new(txs: impl Into<VecDeque<TxSourceOutput>>) -> Self {
        Self { txs: txs.into() }
    }
}

#[async_trait]
impl SignedTxSource for StaticSignedTxSource {
    async fn next_tx(&mut self, context: TxSourceContext) -> HarnessResult<Option<TxSourceOutput>> {
        let Some(tx) = self.txs.pop_front() else {
            return Ok(None);
        };
        if tx.sender != context.user_address {
            return Err(HarnessError::InvalidConfig(format!(
                "static tx sender {} does not match harness user {} ({})",
                tx.sender, context.user_label, context.user_address
            )));
        }
        Ok(Some(tx))
    }
}
