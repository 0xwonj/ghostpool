//! Nullifier index type for privacy-preserving transaction identity.
//!
//! The active pool key is `nullifier_index`, a suite-derived digest of a
//! canonical slot-nullifier group element. The curve point and DLEQ statement
//! are implemented in the crypto crate; primitives only owns the public index.

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

use crate::encoding::{CanonicalEncode, encode_b256};

/// Public pool key for deduplication and replacement without revealing sender or nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NullifierIndex(B256);

impl NullifierIndex {
    /// Create a nullifier index from raw bytes.
    ///
    /// Direct construction is intended for test fixtures and backend adapters.
    #[inline]
    pub const fn from_raw(bytes: B256) -> Self {
        Self(bytes)
    }

    /// Get the underlying bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &B256 {
        &self.0
    }

    /// Convert to the underlying bytes.
    #[inline]
    pub const fn into_inner(self) -> B256 {
        self.0
    }
}

impl AsRef<[u8]> for NullifierIndex {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl From<NullifierIndex> for B256 {
    fn from(value: NullifierIndex) -> Self {
        value.0
    }
}

impl CanonicalEncode for NullifierIndex {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_b256(out, self.0);
    }
}

impl core::fmt::Display for NullifierIndex {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NullifierIndex({})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nullifier_equality() {
        let n1 = NullifierIndex::from_raw(B256::repeat_byte(0x42));
        let n2 = NullifierIndex::from_raw(B256::repeat_byte(0x42));
        let n3 = NullifierIndex::from_raw(B256::repeat_byte(0x43));

        assert_eq!(n1, n2);
        assert_ne!(n1, n3);
    }

    #[test]
    fn nullifier_hash() {
        use std::collections::HashSet;

        let mut set = HashSet::new();
        let n1 = NullifierIndex::from_raw(B256::repeat_byte(0x01));
        let n2 = NullifierIndex::from_raw(B256::repeat_byte(0x02));

        set.insert(n1);
        assert!(set.contains(&n1));
        assert!(!set.contains(&n2));
    }
}
