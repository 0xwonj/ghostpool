//! Transaction envelope for the base GhostPool admission protocol.

use alloy_primitives::{B256, U256};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{LeafProof, Nullifier, PublicMeta};

/// Commitment to a transaction for binding across the envelope and proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TxCommit(B256);

impl TxCommit {
    /// Create from raw bytes.
    #[inline]
    pub const fn from_raw(bytes: B256) -> Self {
        Self(bytes)
    }

    /// Get the underlying bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &B256 {
        &self.0
    }
}

impl core::fmt::Display for TxCommit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TxCommit({})", self.0)
    }
}

/// Error from building a [`TxEnvelope`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BuildError {
    /// A required field was not set.
    #[error("missing required field: {0}")]
    MissingField(&'static str),
}

/// Complete transaction submission container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxEnvelope {
    /// Encrypted transaction payload.
    ciphertext: Bytes,

    /// Commitment to `ciphertext` under the domain binding.
    ciphertext_commitment: B256,

    /// Public nullifier for deduplication and replacement.
    nullifier: Nullifier,

    /// Leaf proof proving intrinsic transaction validity.
    leaf_proof: LeafProof,

    /// Public metadata required by admission and builder policy.
    public_meta: PublicMeta,

    /// Transaction commitment bound by the leaf proof.
    tx_commit: TxCommit,

    /// Canonical block hash used as the freshness anchor.
    anchor_block_hash: B256,

    /// EVM chain ID for replay protection.
    chain_id: u64,
}

impl TxEnvelope {
    /// Create a new transaction envelope.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ciphertext: impl Into<Bytes>,
        ciphertext_commitment: B256,
        nullifier: Nullifier,
        leaf_proof: LeafProof,
        public_meta: PublicMeta,
        tx_commit: TxCommit,
        anchor_block_hash: B256,
        chain_id: u64,
    ) -> Self {
        Self {
            ciphertext: ciphertext.into(),
            ciphertext_commitment,
            nullifier,
            leaf_proof,
            public_meta,
            tx_commit,
            anchor_block_hash,
            chain_id,
        }
    }

    /// Get the encrypted ciphertext.
    #[inline]
    pub fn ciphertext(&self) -> &Bytes {
        &self.ciphertext
    }

    /// Get the ciphertext commitment.
    #[inline]
    pub fn ciphertext_commitment(&self) -> B256 {
        self.ciphertext_commitment
    }

    /// Get the nullifier.
    #[inline]
    pub fn nullifier(&self) -> Nullifier {
        self.nullifier
    }

    /// Get the leaf proof.
    #[inline]
    pub fn leaf_proof(&self) -> &LeafProof {
        &self.leaf_proof
    }

    /// Get the public metadata.
    #[inline]
    pub fn public_meta(&self) -> &PublicMeta {
        &self.public_meta
    }

    /// Get the transaction commitment.
    #[inline]
    pub fn tx_commit(&self) -> TxCommit {
        self.tx_commit
    }

    /// Get the anchor block hash.
    #[inline]
    pub fn anchor_block_hash(&self) -> B256 {
        self.anchor_block_hash
    }

    /// Get the chain ID.
    #[inline]
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Get the transaction key for deduplication.
    #[inline]
    pub fn tx_key(&self) -> Nullifier {
        self.nullifier
    }

    /// Get the total size of the envelope in bytes.
    pub fn size(&self) -> usize {
        self.ciphertext.len()
            + 32 // ciphertext commitment
            + 32 // nullifier
            + self.leaf_proof.data.len()
            + 73 // public_meta
            + 32 // tx_commit
            + 32 // anchor_block_hash
            + 8 // chain_id
    }

    /// Get the fee cap used for replacement policy.
    #[inline]
    pub fn replacement_fee_cap(&self) -> U256 {
        self.public_meta.replacement_fee_cap()
    }

    /// Get the gas limit.
    #[inline]
    pub fn gas_limit(&self) -> u64 {
        self.public_meta.gas_limit
    }

    /// Get the protocol version.
    #[inline]
    pub fn version(&self) -> u8 {
        self.public_meta.version
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl TxEnvelope {
    /// Set the protocol version.
    pub fn set_version(&mut self, version: u8) {
        self.public_meta.version = version;
    }

    /// Set the anchor block hash.
    pub fn set_anchor_block_hash(&mut self, hash: B256) {
        self.anchor_block_hash = hash;
    }

    /// Set the leaf proof.
    pub fn set_leaf_proof(&mut self, proof: LeafProof) {
        self.leaf_proof = proof;
    }

    /// Set the nullifier.
    pub fn set_nullifier(&mut self, nullifier: Nullifier) {
        self.nullifier = nullifier;
    }

    /// Set the ciphertext commitment.
    pub fn set_ciphertext_commitment(&mut self, commitment: B256) {
        self.ciphertext_commitment = commitment;
    }

    /// Set the transaction commitment.
    pub fn set_tx_commit(&mut self, commitment: TxCommit) {
        self.tx_commit = commitment;
    }
}

/// Builder for constructing [`TxEnvelope`] values.
#[derive(Debug, Default)]
pub struct TxEnvelopeBuilder {
    ciphertext: Option<Bytes>,
    ciphertext_commitment: Option<B256>,
    nullifier: Option<Nullifier>,
    leaf_proof: Option<LeafProof>,
    public_meta: Option<PublicMeta>,
    tx_commit: Option<TxCommit>,
    anchor_block_hash: Option<B256>,
    chain_id: Option<u64>,
}

impl TxEnvelopeBuilder {
    /// Create a new builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the encrypted ciphertext.
    pub fn ciphertext(mut self, ciphertext: impl Into<Bytes>) -> Self {
        self.ciphertext = Some(ciphertext.into());
        self
    }

    /// Set the ciphertext commitment.
    pub fn ciphertext_commitment(mut self, commitment: B256) -> Self {
        self.ciphertext_commitment = Some(commitment);
        self
    }

    /// Set the nullifier.
    pub fn nullifier(mut self, nullifier: Nullifier) -> Self {
        self.nullifier = Some(nullifier);
        self
    }

    /// Set the leaf proof.
    pub fn leaf_proof(mut self, proof: LeafProof) -> Self {
        self.leaf_proof = Some(proof);
        self
    }

    /// Set the public metadata.
    pub fn public_meta(mut self, meta: PublicMeta) -> Self {
        self.public_meta = Some(meta);
        self
    }

    /// Set the transaction commitment.
    pub fn tx_commit(mut self, commit: TxCommit) -> Self {
        self.tx_commit = Some(commit);
        self
    }

    /// Set the anchor block hash.
    pub fn anchor_block_hash(mut self, hash: B256) -> Self {
        self.anchor_block_hash = Some(hash);
        self
    }

    /// Set the chain ID.
    pub fn chain_id(mut self, chain_id: u64) -> Self {
        self.chain_id = Some(chain_id);
        self
    }

    /// Build the envelope.
    pub fn build(self) -> Result<TxEnvelope, BuildError> {
        Ok(TxEnvelope {
            ciphertext: self
                .ciphertext
                .ok_or(BuildError::MissingField("ciphertext"))?,
            ciphertext_commitment: self
                .ciphertext_commitment
                .ok_or(BuildError::MissingField("ciphertext_commitment"))?,
            nullifier: self
                .nullifier
                .ok_or(BuildError::MissingField("nullifier"))?,
            leaf_proof: self
                .leaf_proof
                .ok_or(BuildError::MissingField("leaf_proof"))?,
            public_meta: self
                .public_meta
                .ok_or(BuildError::MissingField("public_meta"))?,
            tx_commit: self
                .tx_commit
                .ok_or(BuildError::MissingField("tx_commit"))?,
            anchor_block_hash: self
                .anchor_block_hash
                .ok_or(BuildError::MissingField("anchor_block_hash"))?,
            chain_id: self.chain_id.unwrap_or(0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;

    fn create_test_envelope() -> TxEnvelope {
        TxEnvelopeBuilder::new()
            .ciphertext(vec![1, 2, 3, 4])
            .ciphertext_commitment(B256::repeat_byte(0xAA))
            .nullifier(Nullifier::from_raw(B256::repeat_byte(0x01)))
            .leaf_proof(LeafProof::new(vec![5, 6, 7, 8]))
            .public_meta(PublicMeta::new(21_000, U256::from(100), U256::from(2), 1))
            .tx_commit(TxCommit::from_raw(B256::repeat_byte(0x02)))
            .anchor_block_hash(B256::repeat_byte(0x03))
            .chain_id(31337)
            .build()
            .unwrap()
    }

    #[test]
    fn envelope_builder() {
        let envelope = create_test_envelope();
        assert_eq!(envelope.replacement_fee_cap(), U256::from(100));
        assert_eq!(envelope.gas_limit(), 21_000);
        assert_eq!(envelope.chain_id(), 31337);
    }

    #[test]
    fn envelope_size() {
        let envelope = create_test_envelope();
        assert!(envelope.size() > 0);
    }

    #[test]
    fn envelope_getters() {
        let envelope = create_test_envelope();
        assert_eq!(
            envelope.nullifier(),
            Nullifier::from_raw(B256::repeat_byte(0x01))
        );
        assert_eq!(
            envelope.tx_commit(),
            TxCommit::from_raw(B256::repeat_byte(0x02))
        );
        assert_eq!(envelope.anchor_block_hash(), B256::repeat_byte(0x03));
        assert_eq!(envelope.version(), 1);
        assert_eq!(envelope.ciphertext().as_ref(), &[1, 2, 3, 4]);
    }

    #[test]
    fn builder_missing_field_error() {
        let result = TxEnvelopeBuilder::new().build();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("ciphertext"));
    }

    #[test]
    fn test_utils_mutation() {
        let mut envelope = create_test_envelope();
        envelope.set_version(99);
        assert_eq!(envelope.version(), 99);

        envelope.set_anchor_block_hash(B256::ZERO);
        assert_eq!(envelope.anchor_block_hash(), B256::ZERO);
    }
}
