//! Transaction envelope for the base GhostPool admission protocol.

use alloy_primitives::{B256, U256};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::encoding::{
    CanonicalEncode, encode_b256, encode_bytes, encode_u8, encode_u16, encode_u64, encode_u256,
};
use crate::{
    CiphertextCommitment, LeafProof, NullifierIndex, PROTOCOL_VERSION, PayloadCommitment,
    PublicMeta, PublicMetaCommitment, TxCommit,
};

/// Public encryption metadata needed to bind ciphertexts at admission time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionHeader {
    /// Encryption scheme identifier.
    pub scheme_id: u16,

    /// Public key provider or committee identifier.
    pub key_provider_id: B256,

    /// Scheme-specific key ID, epoch, or round identifier.
    pub key_id_or_epoch: Bytes,

    /// Public encryption transcript bytes excluded from `ciphertext`.
    pub public_encryption_transcript: Bytes,
}

impl EncryptionHeader {
    /// Create a new encryption header.
    pub fn new(
        scheme_id: u16,
        key_provider_id: B256,
        key_id_or_epoch: impl Into<Bytes>,
        public_encryption_transcript: impl Into<Bytes>,
    ) -> Self {
        Self {
            scheme_id,
            key_provider_id,
            key_id_or_epoch: key_id_or_epoch.into(),
            public_encryption_transcript: public_encryption_transcript.into(),
        }
    }

    /// Approximate serialized contribution to envelope size.
    pub fn size(&self) -> usize {
        2 + 32 + 4 + self.key_id_or_epoch.len() + 4 + self.public_encryption_transcript.len()
    }
}

impl CanonicalEncode for EncryptionHeader {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_u16(out, self.scheme_id);
        encode_b256(out, self.key_provider_id);
        encode_bytes(out, &self.key_id_or_epoch);
        encode_bytes(out, &self.public_encryption_transcript);
    }
}

/// Spec §7.4 `EncryptionContext` domain string.
///
/// This is the single normative encoding shared by the ciphertext commitment
/// (`ghostpool-commitments`) and the ECIES binding AAD/KDF transcript
/// (`ghostpool-crypto`); both must consume [`EncryptionBindingContext::encode_canonical`].
pub const DOMAIN_ENCRYPTION_BINDING_CONTEXT: &[u8] = b"ghostpool/encryption-binding/v1";

/// Public context that a verifiable encryption binding must authenticate.
#[derive(Debug, Clone, Copy)]
pub struct EncryptionBindingContext<'a> {
    /// EVM chain ID.
    pub chain_id: u64,
    /// GhostPool protocol version.
    pub protocol_version: u8,
    /// Public encryption header.
    pub encryption_header: &'a EncryptionHeader,
    /// Public chain anchor.
    pub anchor: &'a ChainAnchor,
    /// Public metadata commitment.
    pub public_meta_commitment: PublicMetaCommitment,
    /// Slot nullifier index.
    pub nullifier: NullifierIndex,
    /// Hidden payload commitment.
    pub payload_commitment: PayloadCommitment,
}

impl EncryptionBindingContext<'_> {
    /// Canonical spec §7.4 `EncryptionContext` bytes (domain-prefixed).
    ///
    /// Shared by the ciphertext commitment and the encrypted-envelope binding
    /// AAD so the two relations cannot silently diverge.
    pub fn encode_canonical(&self, out: &mut Vec<u8>) {
        encode_bytes(out, DOMAIN_ENCRYPTION_BINDING_CONTEXT);
        self.encode(out);
    }
}

impl CanonicalEncode for EncryptionBindingContext<'_> {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_u64(out, self.chain_id);
        encode_u8(out, self.protocol_version);
        encode_u16(out, self.encryption_header.scheme_id);
        encode_b256(out, self.encryption_header.key_provider_id);
        encode_bytes(out, &self.encryption_header.key_id_or_epoch);
        encode_b256(out, self.anchor.block_hash);
        encode_b256(out, self.anchor.state_root);
        self.public_meta_commitment.encode(out);
        self.nullifier.encode(out);
        self.payload_commitment.encode(out);
    }
}

/// Public chain anchor bound by admission and proof verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainAnchor {
    /// Canonical block hash used as freshness anchor.
    pub block_hash: B256,

    /// Canonical block number.
    pub block_number: u64,

    /// State root at `block_hash`.
    pub state_root: B256,

    /// Base fee recorded for the anchor block.
    pub base_fee_per_gas: U256,
}

impl ChainAnchor {
    /// Create a new chain anchor.
    pub const fn new(
        block_hash: B256,
        block_number: u64,
        state_root: B256,
        base_fee_per_gas: U256,
    ) -> Self {
        Self {
            block_hash,
            block_number,
            state_root,
            base_fee_per_gas,
        }
    }

    /// Approximate serialized contribution to envelope size.
    pub const fn size(&self) -> usize {
        32 + 8 + 32 + 32
    }
}

impl CanonicalEncode for ChainAnchor {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_b256(out, self.block_hash);
        encode_u64(out, self.block_number);
        encode_b256(out, self.state_root);
        encode_u256(out, self.base_fee_per_gas);
    }
}

/// Error from building a [`TxEnvelope`].
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BuildError {
    /// A required field was not set.
    #[error("missing required field: {0}")]
    MissingField(&'static str),

    /// Chain ID must be explicit and nonzero.
    #[error("invalid chain id: {0}")]
    InvalidChainId(u64),

    /// Unsupported protocol version.
    #[error("invalid protocol version: {0}")]
    InvalidProtocolVersion(u8),
}

/// Complete transaction submission container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxEnvelope {
    /// Encrypted transaction payload.
    ciphertext: Bytes,

    /// Public encryption metadata and transcript bytes.
    encryption_header: EncryptionHeader,

    /// Commitment to the decrypted payload bytes.
    payload_commitment: PayloadCommitment,

    /// Commitment to ciphertext bytes and encryption context.
    ciphertext_commitment: CiphertextCommitment,

    /// Public pool key derived from the hidden account slot.
    nullifier: NullifierIndex,

    /// Leaf proof proving intrinsic transaction validity.
    leaf_proof: LeafProof,

    /// Public metadata required by admission and builder policy.
    public_meta: PublicMeta,

    /// Transaction commitment bound by the leaf proof.
    tx_commit: TxCommit,

    /// Chain anchor bound by the envelope.
    anchor: ChainAnchor,

    /// EVM chain ID for replay protection.
    chain_id: u64,

    /// Active protocol version.
    protocol_version: u8,
}

impl TxEnvelope {
    /// Create a new transaction envelope.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ciphertext: impl Into<Bytes>,
        encryption_header: EncryptionHeader,
        payload_commitment: PayloadCommitment,
        ciphertext_commitment: CiphertextCommitment,
        nullifier: NullifierIndex,
        leaf_proof: LeafProof,
        public_meta: PublicMeta,
        tx_commit: TxCommit,
        anchor: ChainAnchor,
        chain_id: u64,
        protocol_version: u8,
    ) -> Result<Self, BuildError> {
        Self::validate_domain(chain_id, protocol_version)?;

        Ok(Self {
            ciphertext: ciphertext.into(),
            encryption_header,
            payload_commitment,
            ciphertext_commitment,
            nullifier,
            leaf_proof,
            public_meta,
            tx_commit,
            anchor,
            chain_id,
            protocol_version,
        })
    }

    fn validate_domain(chain_id: u64, protocol_version: u8) -> Result<(), BuildError> {
        if chain_id == 0 {
            return Err(BuildError::InvalidChainId(chain_id));
        }

        if protocol_version != PROTOCOL_VERSION {
            return Err(BuildError::InvalidProtocolVersion(protocol_version));
        }

        Ok(())
    }

    /// Get the encrypted ciphertext.
    #[inline]
    pub fn ciphertext(&self) -> &Bytes {
        &self.ciphertext
    }

    /// Get the encryption header.
    #[inline]
    pub fn encryption_header(&self) -> &EncryptionHeader {
        &self.encryption_header
    }

    /// Get the payload commitment.
    #[inline]
    pub fn payload_commitment(&self) -> PayloadCommitment {
        self.payload_commitment
    }

    /// Get the ciphertext commitment.
    #[inline]
    pub fn ciphertext_commitment(&self) -> CiphertextCommitment {
        self.ciphertext_commitment
    }

    /// Get the nullifier index.
    #[inline]
    pub fn nullifier(&self) -> NullifierIndex {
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

    /// Get the full chain anchor.
    #[inline]
    pub fn anchor(&self) -> ChainAnchor {
        self.anchor
    }

    /// Get the anchor block hash.
    #[inline]
    pub fn anchor_block_hash(&self) -> B256 {
        self.anchor.block_hash
    }

    /// Get the anchor block number.
    #[inline]
    pub fn anchor_block_number(&self) -> u64 {
        self.anchor.block_number
    }

    /// Get the anchor state root.
    #[inline]
    pub fn anchor_state_root(&self) -> B256 {
        self.anchor.state_root
    }

    /// Get the anchor base fee.
    #[inline]
    pub fn anchor_base_fee_per_gas(&self) -> U256 {
        self.anchor.base_fee_per_gas
    }

    /// Get the chain ID.
    #[inline]
    pub fn chain_id(&self) -> u64 {
        self.chain_id
    }

    /// Get the transaction key for deduplication.
    #[inline]
    pub fn tx_key(&self) -> NullifierIndex {
        self.nullifier
    }

    /// Get the protocol version.
    #[inline]
    pub fn protocol_version(&self) -> u8 {
        self.protocol_version
    }

    /// Get the total size of the envelope in bytes.
    pub fn size(&self) -> usize {
        self.ciphertext.len()
            + self.encryption_header.size()
            + 32 // payload commitment
            + 32 // ciphertext commitment
            + 32 // nullifier index
            + self.leaf_proof.data.len()
            + self.public_meta.to_bytes().len()
            + 32 // tx_commit
            + self.anchor.size()
            + 8 // chain_id
            + 1 // protocol_version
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
}

#[cfg(any(test, feature = "test-utils"))]
impl TxEnvelope {
    /// Set the protocol version.
    pub fn set_protocol_version(&mut self, protocol_version: u8) {
        self.protocol_version = protocol_version;
    }

    /// Set the chain ID.
    pub fn set_chain_id(&mut self, chain_id: u64) {
        self.chain_id = chain_id;
    }

    /// Set the anchor.
    pub fn set_anchor(&mut self, anchor: ChainAnchor) {
        self.anchor = anchor;
    }

    /// Set the leaf proof.
    pub fn set_leaf_proof(&mut self, proof: LeafProof) {
        self.leaf_proof = proof;
    }

    /// Set the nullifier index.
    pub fn set_nullifier(&mut self, nullifier: NullifierIndex) {
        self.nullifier = nullifier;
    }

    /// Set the payload commitment.
    pub fn set_payload_commitment(&mut self, commitment: PayloadCommitment) {
        self.payload_commitment = commitment;
    }

    /// Set the ciphertext commitment.
    pub fn set_ciphertext_commitment(&mut self, commitment: CiphertextCommitment) {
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
    encryption_header: Option<EncryptionHeader>,
    payload_commitment: Option<PayloadCommitment>,
    ciphertext_commitment: Option<CiphertextCommitment>,
    nullifier: Option<NullifierIndex>,
    leaf_proof: Option<LeafProof>,
    public_meta: Option<PublicMeta>,
    tx_commit: Option<TxCommit>,
    anchor: Option<ChainAnchor>,
    chain_id: Option<u64>,
    protocol_version: Option<u8>,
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

    /// Set the encryption header.
    pub fn encryption_header(mut self, header: EncryptionHeader) -> Self {
        self.encryption_header = Some(header);
        self
    }

    /// Set the payload commitment.
    pub fn payload_commitment(mut self, commitment: PayloadCommitment) -> Self {
        self.payload_commitment = Some(commitment);
        self
    }

    /// Set the ciphertext commitment.
    pub fn ciphertext_commitment(mut self, commitment: CiphertextCommitment) -> Self {
        self.ciphertext_commitment = Some(commitment);
        self
    }

    /// Set the nullifier index.
    pub fn nullifier(mut self, nullifier: NullifierIndex) -> Self {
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

    /// Set the chain anchor.
    pub fn anchor(mut self, anchor: ChainAnchor) -> Self {
        self.anchor = Some(anchor);
        self
    }

    /// Set the chain ID.
    pub fn chain_id(mut self, chain_id: u64) -> Self {
        self.chain_id = Some(chain_id);
        self
    }

    /// Set the protocol version.
    pub fn protocol_version(mut self, protocol_version: u8) -> Self {
        self.protocol_version = Some(protocol_version);
        self
    }

    /// Build the envelope.
    pub fn build(self) -> Result<TxEnvelope, BuildError> {
        let chain_id = self.chain_id.ok_or(BuildError::MissingField("chain_id"))?;
        let protocol_version = self
            .protocol_version
            .ok_or(BuildError::MissingField("protocol_version"))?;
        TxEnvelope::validate_domain(chain_id, protocol_version)?;

        Ok(TxEnvelope {
            ciphertext: self
                .ciphertext
                .ok_or(BuildError::MissingField("ciphertext"))?,
            encryption_header: self
                .encryption_header
                .ok_or(BuildError::MissingField("encryption_header"))?,
            payload_commitment: self
                .payload_commitment
                .ok_or(BuildError::MissingField("payload_commitment"))?,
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
            anchor: self.anchor.ok_or(BuildError::MissingField("anchor"))?,
            chain_id,
            protocol_version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_envelope() -> TxEnvelope {
        TxEnvelopeBuilder::new()
            .ciphertext(vec![1, 2, 3, 4])
            .encryption_header(EncryptionHeader::new(
                1,
                B256::repeat_byte(0xE1),
                vec![0x01],
                vec![0x02, 0x03],
            ))
            .payload_commitment(PayloadCommitment::from_raw(B256::repeat_byte(0xB0)))
            .ciphertext_commitment(CiphertextCommitment::from_raw(B256::repeat_byte(0xAA)))
            .nullifier(NullifierIndex::from_raw(B256::repeat_byte(0x01)))
            .leaf_proof(LeafProof::new(vec![5, 6, 7, 8]))
            .public_meta(PublicMeta::new(21_000, U256::from(100), U256::from(2)))
            .tx_commit(TxCommit::from_raw(B256::repeat_byte(0x02)))
            .anchor(ChainAnchor::new(
                B256::repeat_byte(0x03),
                100,
                B256::repeat_byte(0x04),
                U256::from(7),
            ))
            .chain_id(31337)
            .protocol_version(PROTOCOL_VERSION)
            .build()
            .unwrap()
    }

    #[test]
    fn envelope_builder() {
        let envelope = create_test_envelope();
        assert_eq!(envelope.replacement_fee_cap(), U256::from(100));
        assert_eq!(envelope.gas_limit(), 21_000);
        assert_eq!(envelope.chain_id(), 31337);
        assert_eq!(envelope.protocol_version(), PROTOCOL_VERSION);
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
            NullifierIndex::from_raw(B256::repeat_byte(0x01))
        );
        assert_eq!(
            envelope.tx_commit(),
            TxCommit::from_raw(B256::repeat_byte(0x02))
        );
        assert_eq!(envelope.anchor_block_hash(), B256::repeat_byte(0x03));
        assert_eq!(envelope.anchor_block_number(), 100);
        assert_eq!(envelope.anchor_state_root(), B256::repeat_byte(0x04));
        assert_eq!(envelope.anchor_base_fee_per_gas(), U256::from(7));
        assert_eq!(envelope.ciphertext().as_ref(), &[1, 2, 3, 4]);
    }

    #[test]
    fn builder_missing_field_error() {
        let result = TxEnvelopeBuilder::new().build();
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("chain_id"));
    }

    #[test]
    fn builder_rejects_wildcard_chain_id() {
        let result = TxEnvelopeBuilder::new()
            .chain_id(0)
            .protocol_version(PROTOCOL_VERSION)
            .build();
        assert!(matches!(result, Err(BuildError::InvalidChainId(0))));
    }

    #[test]
    fn builder_rejects_wrong_protocol_version() {
        let result = TxEnvelopeBuilder::new()
            .chain_id(31337)
            .protocol_version(PROTOCOL_VERSION + 1)
            .build();
        assert!(matches!(
            result,
            Err(BuildError::InvalidProtocolVersion(version)) if version == PROTOCOL_VERSION + 1
        ));
    }

    #[test]
    fn test_utils_mutation() {
        let mut envelope = create_test_envelope();
        envelope.set_protocol_version(99);
        assert_eq!(envelope.protocol_version(), 99);

        let anchor = ChainAnchor::new(B256::ZERO, 0, B256::ZERO, U256::ZERO);
        envelope.set_anchor(anchor);
        assert_eq!(envelope.anchor(), anchor);
    }
}
