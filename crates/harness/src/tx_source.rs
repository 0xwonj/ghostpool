//! User-scoped signed transaction sources.

use std::collections::VecDeque;

use alloy_primitives::{Address, Bytes as AlloyBytes, U256, address};
use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_chain::AccountState;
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
    /// Account state read from the exact selected anchor.
    pub anchor_account_state: AccountState,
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

/// Configuration for deterministic generated EIP-1559 transaction sources.
#[derive(Debug, Clone)]
pub struct GeneratedEip1559TxConfig {
    /// Gas limit encoded in each signed transaction.
    pub gas_limit: u64,
    /// EIP-1559 maximum fee per gas.
    pub max_fee_per_gas: u128,
    /// EIP-1559 maximum priority fee per gas.
    pub max_priority_fee_per_gas: u128,
    /// Recipient address.
    pub to: Address,
    /// ETH value.
    pub value: U256,
    /// Calldata.
    pub input: AlloyBytes,
    /// Source label recorded in transaction artifacts.
    pub label: String,
}

impl Default for GeneratedEip1559TxConfig {
    fn default() -> Self {
        Self {
            gas_limit: 50_000,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 2,
            to: address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6"),
            value: U256::from(10),
            input: AlloyBytes::from(vec![0, 1, 2, 0]),
            label: "generated-eip1559".into(),
        }
    }
}

impl GeneratedEip1559TxConfig {
    /// Override gas limit.
    pub fn gas_limit(mut self, gas_limit: u64) -> Self {
        self.gas_limit = gas_limit;
        self
    }

    /// Override max fee per gas.
    pub fn max_fee_per_gas(mut self, max_fee_per_gas: u128) -> Self {
        self.max_fee_per_gas = max_fee_per_gas;
        self
    }

    /// Override max priority fee per gas.
    pub fn max_priority_fee_per_gas(mut self, max_priority_fee_per_gas: u128) -> Self {
        self.max_priority_fee_per_gas = max_priority_fee_per_gas;
        self
    }

    /// Override artifact source label.
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = label.into();
        self
    }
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
    remaining: usize,
    config: GeneratedEip1559TxConfig,
}

impl GeneratedEip1559TxSource {
    /// Create a generated transaction source for one user.
    pub fn for_user(secret: SigningScalar, tx_count: usize) -> Self {
        Self::for_user_with_config(secret, tx_count, GeneratedEip1559TxConfig::default())
    }

    /// Create a generated transaction source with explicit transaction parameters.
    pub fn for_user_with_config(
        secret: SigningScalar,
        tx_count: usize,
        config: GeneratedEip1559TxConfig,
    ) -> Self {
        Self {
            secret,
            remaining: tx_count,
            config,
        }
    }

    /// Sender derived from the signing scalar.
    pub fn sender(&self) -> Address {
        self.secret.ethereum_address()
    }

    fn sign(&self, chain_id: u64, nonce: u64) -> HarnessResult<Bytes> {
        SignedEip1559TxBuilder::new(self.secret.clone(), nonce, self.config.to)
            .gas_limit(self.config.gas_limit)
            .max_fee_per_gas(self.config.max_fee_per_gas)
            .max_priority_fee_per_gas(self.config.max_priority_fee_per_gas)
            .value(self.config.value)
            .input(self.config.input.clone())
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
        let nonce = context.anchor_account_state.nonce;
        self.remaining -= 1;
        Ok(Some(TxSourceOutput {
            signed_tx: self.sign(context.chain_id, nonce)?,
            sender,
            nonce,
            label: self.config.label.clone(),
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
        if tx.nonce != context.anchor_account_state.nonce {
            return Err(HarnessError::InvalidConfig(format!(
                "static tx nonce {} does not match anchor account nonce {} for harness user {}",
                tx.nonce, context.anchor_account_state.nonce, context.user_label
            )));
        }
        Ok(Some(tx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;

    fn secret(byte: u8) -> SigningScalar {
        let mut raw = [0u8; 32];
        raw[31] = byte;
        SigningScalar::from_bytes(raw).unwrap()
    }

    fn context(secret: &SigningScalar, nonce: u64) -> TxSourceContext {
        TxSourceContext {
            chain_id: 31337,
            anchor: ChainAnchor::new(
                B256::repeat_byte(0xAA),
                100,
                B256::repeat_byte(0xBB),
                U256::from(10),
            ),
            anchor_account_state: AccountState::new(U256::from(1_000_000u64), nonce),
            user_label: "user-0".into(),
            user_address: secret.ethereum_address(),
            workload_id: "test".into(),
        }
    }

    #[tokio::test]
    async fn generated_source_uses_requested_anchor_nonce() {
        let secret = secret(7);
        let mut source = GeneratedEip1559TxSource::for_user(secret.clone(), 2);

        let first = source.next_tx(context(&secret, 7)).await.unwrap().unwrap();
        let second = source.next_tx(context(&secret, 42)).await.unwrap().unwrap();

        assert_eq!(first.nonce, 7);
        assert_eq!(second.nonce, 42);
    }

    #[tokio::test]
    async fn generated_source_records_configured_label() {
        let secret = secret(7);
        let config = GeneratedEip1559TxConfig::default().label("generated-eip1559:underpriced");
        let mut source = GeneratedEip1559TxSource::for_user_with_config(secret.clone(), 1, config);

        let tx = source.next_tx(context(&secret, 7)).await.unwrap().unwrap();

        assert_eq!(tx.label, "generated-eip1559:underpriced");
    }

    #[tokio::test]
    async fn static_source_rejects_nonce_that_does_not_match_anchor_state() {
        let secret = secret(8);
        let sender = secret.ethereum_address();
        let mut source = StaticSignedTxSource::new(VecDeque::from([TxSourceOutput {
            signed_tx: Bytes::from_static(b"signed"),
            sender,
            nonce: 9,
            label: "static".into(),
        }]));

        let err = source.next_tx(context(&secret, 7)).await.unwrap_err();
        assert!(matches!(err, HarnessError::InvalidConfig(_)));
    }
}
