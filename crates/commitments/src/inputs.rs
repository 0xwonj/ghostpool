//! Input structs for commitment-suite operations.

use ghostpool_primitives::{
    ChainAnchor, CiphertextCommitment, EncryptionHeader, NullifierIndex, PayloadCommitment,
    ProtocolHash, PublicMetaCommitment,
};

/// Input to ciphertext commitment calculation.
#[derive(Debug, Clone, Copy)]
pub struct CiphertextCommitmentInput<'a> {
    /// EVM chain ID.
    pub chain_id: u64,
    /// GhostPool protocol version.
    pub protocol_version: u8,
    /// Public encryption metadata.
    pub encryption_header: &'a EncryptionHeader,
    /// Public chain anchor.
    pub anchor: &'a ChainAnchor,
    /// Commitment to public metadata.
    pub public_meta_commitment: PublicMetaCommitment,
    /// Public nullifier index.
    pub nullifier: NullifierIndex,
    /// Commitment to decrypted payload.
    pub payload_commitment: PayloadCommitment,
    /// Encrypted payload bytes.
    pub ciphertext: &'a [u8],
}

/// Input to transaction commitment calculation.
#[derive(Debug, Clone, Copy)]
pub struct TxCommitInput<'a> {
    /// EVM chain ID.
    pub chain_id: u64,
    /// GhostPool protocol version.
    pub protocol_version: u8,
    /// Protocol hash from configured proof and suite binding.
    pub protocol_hash: ProtocolHash,
    /// Commitment to decrypted payload.
    pub payload_commitment: PayloadCommitment,
    /// Commitment to ciphertext bytes and encryption context.
    pub ciphertext_commitment: CiphertextCommitment,
    /// Public nullifier index.
    pub nullifier: NullifierIndex,
    /// Commitment to public metadata.
    pub public_meta_commitment: PublicMetaCommitment,
    /// Public chain anchor.
    pub anchor: &'a ChainAnchor,
}
