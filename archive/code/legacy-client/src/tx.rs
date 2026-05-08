//! Test envelope builder for the base GhostPool flow.

use alloy_primitives::{B256, U256};
use bytes::Bytes;
use ghostpool_primitives::{
    DomainBinding, Nullifier, PROTOCOL_VERSION, PublicMeta, TxEnvelope, TxEnvelopeBuilder,
    compute_ciphertext_commit, compute_meta_commit, compute_tx_commit,
};
use ghostpool_proof::{LeafPublicInputs, StubBackend};

use crate::error::{Error, Result};

/// Fluent builder for deterministic base-protocol envelopes.
///
/// This is a fixture/helper API. Production wallets should supply real
/// ciphertext, nullifier, witness, and proof material through a separate flow.
pub struct TxBuilder {
    ciphertext: Option<Bytes>,
    nullifier: Option<Nullifier>,
    gas_limit: u64,
    max_fee_per_gas: U256,
    max_priority_fee_per_gas: U256,
    anchor_block_hash: Option<B256>,
}

impl TxBuilder {
    /// Create a new builder with Ethereum transfer-like defaults.
    pub fn new() -> Self {
        Self {
            ciphertext: None,
            nullifier: None,
            gas_limit: 21_000,
            max_fee_per_gas: U256::ZERO,
            max_priority_fee_per_gas: U256::ZERO,
            anchor_block_hash: None,
        }
    }

    /// Set the encrypted transaction payload.
    pub fn ciphertext(mut self, data: impl Into<Bytes>) -> Self {
        self.ciphertext = Some(data.into());
        self
    }

    /// Set the public nullifier.
    pub fn nullifier(mut self, nullifier: Nullifier) -> Self {
        self.nullifier = Some(nullifier);
        self
    }

    /// Set the EIP-1559 maximum fee per gas.
    pub fn max_fee_per_gas(mut self, fee: U256) -> Self {
        self.max_fee_per_gas = fee;
        self
    }

    /// Set the EIP-1559 maximum priority fee per gas.
    pub fn max_priority_fee_per_gas(mut self, fee: U256) -> Self {
        self.max_priority_fee_per_gas = fee;
        self
    }

    /// Set the gas limit.
    pub fn gas_limit(mut self, gas_limit: u64) -> Self {
        self.gas_limit = gas_limit;
        self
    }

    /// Set the canonical anchor block hash.
    pub fn anchor_block_hash(mut self, hash: B256) -> Self {
        self.anchor_block_hash = Some(hash);
        self
    }

    /// Compatibility alias for older local tests.
    pub fn anchor(self, hash: B256) -> Self {
        self.anchor_block_hash(hash)
    }

    /// Build an envelope with a deterministic stub leaf proof.
    pub fn build_stub(self, domain: &DomainBinding) -> Result<TxEnvelope> {
        let ciphertext = self.ciphertext.ok_or(Error::MissingField("ciphertext"))?;
        let nullifier = self.nullifier.ok_or(Error::MissingField("nullifier"))?;
        let anchor_block_hash = self
            .anchor_block_hash
            .ok_or(Error::MissingField("anchor_block_hash"))?;

        let meta = PublicMeta::new(
            self.gas_limit,
            self.max_fee_per_gas,
            self.max_priority_fee_per_gas,
            PROTOCOL_VERSION,
        );
        let ciphertext_commitment = compute_ciphertext_commit(domain, &ciphertext);
        let meta_commitment = compute_meta_commit(domain, &meta);
        let tx_commit = compute_tx_commit(
            domain,
            &ciphertext_commitment,
            &nullifier,
            &meta_commitment,
            &anchor_block_hash,
        );

        let inputs = LeafPublicInputs::new(
            nullifier,
            ciphertext_commitment,
            anchor_block_hash,
            domain.chain_id,
            domain.params_hash(),
            domain.version,
            meta_commitment,
            tx_commit,
        );
        let leaf_proof = StubBackend::make_leaf_proof(&inputs);

        TxEnvelopeBuilder::new()
            .ciphertext(ciphertext)
            .ciphertext_commitment(ciphertext_commitment)
            .nullifier(nullifier)
            .leaf_proof(leaf_proof)
            .public_meta(meta)
            .tx_commit(tx_commit)
            .anchor_block_hash(anchor_block_hash)
            .chain_id(domain.chain_id)
            .build()
            .map_err(|e| Error::Rpc(format!("failed to build envelope: {e}")))
    }
}

impl Default for TxBuilder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_domain() -> DomainBinding {
        DomainBinding::local()
    }

    #[test]
    fn build_base_tx() {
        let envelope = TxBuilder::new()
            .ciphertext(vec![1, 2, 3, 4])
            .nullifier(Nullifier::from_raw(B256::repeat_byte(0x01)))
            .max_fee_per_gas(U256::from(1_000_000_000u64))
            .max_priority_fee_per_gas(U256::from(1_000_000u64))
            .gas_limit(21_000)
            .anchor_block_hash(B256::repeat_byte(0xFF))
            .build_stub(&test_domain())
            .unwrap();

        assert_eq!(envelope.replacement_fee_cap(), U256::from(1_000_000_000u64));
        assert_eq!(envelope.gas_limit(), 21_000);
        assert_eq!(envelope.chain_id(), test_domain().chain_id);
    }

    #[test]
    fn missing_ciphertext_fails() {
        let result = TxBuilder::new()
            .nullifier(Nullifier::from_raw(B256::repeat_byte(0x01)))
            .anchor_block_hash(B256::repeat_byte(0xFF))
            .build_stub(&test_domain());

        assert!(matches!(result, Err(Error::MissingField("ciphertext"))));
    }

    #[test]
    fn missing_nullifier_fails() {
        let result = TxBuilder::new()
            .ciphertext(vec![1, 2, 3])
            .anchor_block_hash(B256::repeat_byte(0xFF))
            .build_stub(&test_domain());

        assert!(matches!(result, Err(Error::MissingField("nullifier"))));
    }
}
