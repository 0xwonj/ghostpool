//! Domain binding for cross-chain and cross-version separation.

use alloy_primitives::B256;

use crate::poseidon2;

/// Protocol identifier.
pub const PROTOCOL_ID: &str = "ghostpool";

/// Current protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// Domain binding configuration for cryptographic operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainBinding {
    /// Protocol identifier.
    pub protocol_id: &'static str,

    /// Protocol version.
    pub version: u8,

    /// EVM chain ID.
    pub chain_id: u64,
}

impl DomainBinding {
    /// Create a new domain binding.
    pub const fn new(chain_id: u64) -> Self {
        Self {
            protocol_id: PROTOCOL_ID,
            version: PROTOCOL_VERSION,
            chain_id,
        }
    }

    /// Create binding for Ethereum mainnet.
    pub const fn mainnet() -> Self {
        Self::new(1)
    }

    /// Create binding for Sepolia.
    pub const fn sepolia() -> Self {
        Self::new(11155111)
    }

    /// Create binding for local development.
    pub const fn local() -> Self {
        Self::new(31337)
    }

    /// Compute binding prefix bytes.
    ///
    /// Format: `protocol_id || version (1 byte) || chain_id (8 bytes BE)`.
    pub fn prefix_bytes(&self) -> Vec<u8> {
        let mut prefix = Vec::with_capacity(self.protocol_id.len() + 1 + 8);
        prefix.extend_from_slice(self.protocol_id.as_bytes());
        prefix.push(self.version);
        prefix.extend_from_slice(&self.chain_id.to_be_bytes());
        prefix
    }

    /// Compute a hash of the binding parameters.
    pub fn params_hash(&self) -> B256 {
        let digest = poseidon2::poseidon2_hash(0, &self.prefix_bytes());
        poseidon2::digest_to_b256(&digest)
    }
}

impl Default for DomainBinding {
    fn default() -> Self {
        Self::mainnet()
    }
}

/// Purpose tags for domain separation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PurposeTag {
    /// Slot nullifier derivation or binding.
    Nullifier,

    /// Transaction commitment.
    TxCommit,

    /// Ciphertext commitment.
    CiphertextCommit,

    /// Public metadata commitment.
    MetaCommit,
}

impl PurposeTag {
    /// Get the tag bytes for debugging and tests.
    pub const fn as_bytes(&self) -> &'static [u8] {
        match self {
            Self::Nullifier => b"NULLIFIER",
            Self::TxCommit => b"TX-COMMIT",
            Self::CiphertextCommit => b"CIPHERTEXT-COMMIT",
            Self::MetaCommit => b"META-COMMIT",
        }
    }

    /// Get the Poseidon2 domain tag.
    pub const fn domain_tag(&self) -> u64 {
        match self {
            Self::Nullifier => 0x01,
            Self::TxCommit => 0x02,
            Self::CiphertextCommit => 0x03,
            Self::MetaCommit => 0x04,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_binding_prefix() {
        let binding = DomainBinding::mainnet();
        let prefix = binding.prefix_bytes();

        assert_eq!(prefix.len(), 9 + 1 + 8);
        assert!(prefix.starts_with(b"ghostpool"));
    }

    #[test]
    fn different_chains_different_hashes() {
        let mainnet = DomainBinding::mainnet();
        let sepolia = DomainBinding::sepolia();

        assert_ne!(mainnet.params_hash(), sepolia.params_hash());
    }

    #[test]
    fn purpose_tag_uniqueness() {
        use std::collections::HashSet;

        let tags = [
            PurposeTag::Nullifier,
            PurposeTag::TxCommit,
            PurposeTag::CiphertextCommit,
            PurposeTag::MetaCommit,
        ];

        let bytes: HashSet<_> = tags.iter().map(|t| t.as_bytes()).collect();
        assert_eq!(bytes.len(), tags.len());

        let domain_tags: HashSet<_> = tags.iter().map(|t| t.domain_tag()).collect();
        assert_eq!(domain_tags.len(), tags.len());
    }
}
