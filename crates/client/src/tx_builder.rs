//! Helpers for constructing user-side signed Ethereum transactions.

use alloy_consensus::{SignableTransaction, TxEip1559, crypto::secp256k1::sign_message};
use alloy_eips::{Encodable2718, eip2930::AccessList};
use alloy_primitives::{Address, B256, Bytes as AlloyBytes, TxKind, U256};
use bytes::Bytes;
use ghostpool_crypto::SigningScalar;

use crate::{ClientError, ClientResult};

/// Builder for locally signed EIP-1559 transaction bytes.
#[derive(Debug, Clone)]
pub struct SignedEip1559TxBuilder {
    secret: SigningScalar,
    nonce: u64,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    to: Address,
    value: U256,
    input: AlloyBytes,
}

impl SignedEip1559TxBuilder {
    /// Create a builder for one signer and nonce.
    pub fn new(secret: SigningScalar, nonce: u64, to: Address) -> Self {
        Self {
            secret,
            nonce,
            gas_limit: 50_000,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 2,
            to,
            value: U256::from(10),
            input: AlloyBytes::from(vec![0, 1, 2, 0]),
        }
    }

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

    /// Override value.
    pub fn value(mut self, value: U256) -> Self {
        self.value = value;
        self
    }

    /// Override calldata.
    pub fn input(mut self, input: AlloyBytes) -> Self {
        self.input = input;
        self
    }

    /// Sender derived from the signing scalar.
    pub fn sender(&self) -> Address {
        self.secret.ethereum_address()
    }

    /// Nonce consumed by the transaction.
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// Sign and encode the transaction as EIP-2718 bytes.
    pub fn sign(&self, chain_id: u64) -> ClientResult<Bytes> {
        let tx = TxEip1559 {
            chain_id,
            nonce: self.nonce,
            gas_limit: self.gas_limit,
            max_fee_per_gas: self.max_fee_per_gas,
            max_priority_fee_per_gas: self.max_priority_fee_per_gas,
            to: TxKind::Call(self.to),
            value: self.value,
            access_list: AccessList::default(),
            input: self.input.clone(),
        };
        let signature = sign_message(B256::from(*self.secret.to_bytes()), tx.signature_hash())
            .map_err(|err| ClientError::Signing(format!("failed to sign EIP-1559 tx: {err}")))?;
        Ok(Bytes::from(
            tx.into_signed(signature).encoded_2718().to_vec(),
        ))
    }
}
