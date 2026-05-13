//! Zero-knowledge proof payload types.
//!
//! This crate only defines serialized proof containers. Verification logic lives
//! behind the `ghostpool-verifier` port and concrete verifier-backend crates.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::encoding::{CanonicalEncode, encode_u8, encode_u64};
use crate::{
    ChainAnchor, CiphertextCommitment, NullifierIndex, PayloadCommitment, ProtocolHash,
    PublicMetaCommitment, TxCommit,
};

/// Leaf proof proving intrinsic transaction validity under privacy.
///
/// The active base protocol has exactly one proof per envelope. It binds the
/// encrypted payload commitment, nullifier, public metadata, anchor block, chain
/// ID, protocol version, and transaction commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafProof {
    /// Serialized proof data.
    pub data: Bytes,

    /// Size hint for verification cost estimation.
    pub size_hint: u32,
}

/// Public inputs for leaf proof verification.
///
/// The proof must bind to exactly these public values so the envelope cannot
/// swap payload, ciphertext, metadata, anchor, nullifier, chain, protocol
/// version, or protocol statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafPublicInputs {
    /// Public nullifier index.
    pub nullifier: NullifierIndex,

    /// Commitment to decrypted payload bytes.
    pub payload_commitment: PayloadCommitment,

    /// Commitment to ciphertext bytes and encryption context.
    pub ciphertext_commitment: CiphertextCommitment,

    /// Commitment to public fee/gas metadata.
    pub public_meta_commitment: PublicMetaCommitment,

    /// Envelope-level transaction commitment.
    pub tx_commit: TxCommit,

    /// Public chain anchor.
    pub anchor: ChainAnchor,

    /// Chain ID for replay protection.
    pub chain_id: u64,

    /// Protocol statement/backend/fork binding.
    pub protocol_hash: ProtocolHash,

    /// Protocol version.
    pub protocol_version: u8,
}

impl LeafPublicInputs {
    /// Create new leaf public inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        nullifier: NullifierIndex,
        payload_commitment: PayloadCommitment,
        ciphertext_commitment: CiphertextCommitment,
        public_meta_commitment: PublicMetaCommitment,
        tx_commit: TxCommit,
        anchor: ChainAnchor,
        chain_id: u64,
        protocol_hash: ProtocolHash,
        protocol_version: u8,
    ) -> Self {
        Self {
            nullifier,
            payload_commitment,
            ciphertext_commitment,
            public_meta_commitment,
            tx_commit,
            anchor,
            chain_id,
            protocol_hash,
            protocol_version,
        }
    }
}

impl CanonicalEncode for LeafPublicInputs {
    fn encode(&self, out: &mut Vec<u8>) {
        self.nullifier.encode(out);
        self.payload_commitment.encode(out);
        self.ciphertext_commitment.encode(out);
        self.public_meta_commitment.encode(out);
        self.tx_commit.encode(out);
        self.anchor.encode(out);
        encode_u64(out, self.chain_id);
        self.protocol_hash.encode(out);
        encode_u8(out, self.protocol_version);
    }
}

impl LeafProof {
    /// Create a new leaf proof.
    pub fn new(data: impl Into<Bytes>) -> Self {
        let data = data.into();
        let size_hint = data.len() as u32;
        Self { data, size_hint }
    }

    /// Check if this is an empty placeholder proof.
    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_proof_creation() {
        let proof = LeafProof::new(vec![1, 2, 3, 4]);
        assert!(!proof.is_empty());
        assert_eq!(proof.size_hint, 4);
    }

    #[test]
    fn leaf_inputs_canonical_encoding_deterministic() {
        let inputs = LeafPublicInputs::new(
            NullifierIndex::from_raw(alloy_primitives::B256::repeat_byte(0x01)),
            PayloadCommitment::from_raw(alloy_primitives::B256::repeat_byte(0x02)),
            CiphertextCommitment::from_raw(alloy_primitives::B256::repeat_byte(0x03)),
            PublicMetaCommitment::from_raw(alloy_primitives::B256::repeat_byte(0x04)),
            TxCommit::from_raw(alloy_primitives::B256::repeat_byte(0x05)),
            ChainAnchor::new(
                alloy_primitives::B256::repeat_byte(0x06),
                1,
                alloy_primitives::B256::repeat_byte(0x07),
                alloy_primitives::U256::from(8),
            ),
            1,
            ProtocolHash::from_raw(alloy_primitives::B256::repeat_byte(0x09)),
            1,
        );

        let mut a = Vec::new();
        let mut b = Vec::new();
        inputs.encode(&mut a);
        inputs.encode(&mut b);
        assert_eq!(a, b);
    }
}
