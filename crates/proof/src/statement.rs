//! Public inputs for leaf proof verification.

use alloy_primitives::B256;
use ghostpool_primitives::{Nullifier, TxCommit};
use serde::{Deserialize, Serialize};

/// Public inputs for leaf proof verification.
///
/// The proof must bind to exactly these public values so the envelope cannot
/// swap ciphertext, metadata, anchor, nullifier, chain, or protocol version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafPublicInputs {
    /// The public nullifier.
    pub nullifier: Nullifier,

    /// Commitment to the encrypted payload.
    pub ciphertext_commitment: B256,

    /// Canonical block hash used as the freshness anchor.
    pub anchor_block_hash: B256,

    /// Chain ID for replay protection.
    pub chain_id: u64,

    /// Protocol parameters hash.
    pub protocol_hash: B256,

    /// Protocol version.
    pub version: u8,

    /// Commitment to public metadata.
    pub public_meta_commitment: B256,

    /// Transaction commitment.
    pub tx_commit: TxCommit,
}

impl LeafPublicInputs {
    /// Create new leaf public inputs.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        nullifier: Nullifier,
        ciphertext_commitment: B256,
        anchor_block_hash: B256,
        chain_id: u64,
        protocol_hash: B256,
        version: u8,
        public_meta_commitment: B256,
        tx_commit: TxCommit,
    ) -> Self {
        Self {
            nullifier,
            ciphertext_commitment,
            anchor_block_hash,
            chain_id,
            protocol_hash,
            version,
            public_meta_commitment,
            tx_commit,
        }
    }

    /// Compute a hash of all public inputs for deterministic test proofs.
    pub fn hash(&self) -> B256 {
        use sha3::{Digest, Keccak256};

        let mut hasher = Keccak256::new();
        hasher.update(self.nullifier.as_bytes().as_slice());
        hasher.update(self.ciphertext_commitment.as_slice());
        hasher.update(self.anchor_block_hash.as_slice());
        hasher.update(self.chain_id.to_be_bytes());
        hasher.update(self.protocol_hash.as_slice());
        hasher.update([self.version]);
        hasher.update(self.public_meta_commitment.as_slice());
        hasher.update(self.tx_commit.as_bytes().as_slice());
        B256::from_slice(&hasher.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leaf_inputs_hash_deterministic() {
        let inputs = LeafPublicInputs::new(
            Nullifier::from_raw(B256::repeat_byte(0x01)),
            B256::repeat_byte(0x02),
            B256::repeat_byte(0x03),
            1,
            B256::repeat_byte(0x04),
            1,
            B256::repeat_byte(0x05),
            TxCommit::from_raw(B256::repeat_byte(0x06)),
        );

        assert_eq!(inputs.hash(), inputs.hash());
    }
}
