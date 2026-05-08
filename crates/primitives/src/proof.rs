//! Zero-knowledge proof payload types.
//!
//! This crate only defines serialized proof containers. Verification logic lives
//! in `ghostpool-proof`.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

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
}
