//! Nullifier type for privacy-preserving transaction identity.
//!
//! The active paper story treats the nullifier as an opaque encoding of a
//! slot-nullifier construction such as `N = sk * H2C(slot)`, with a ZK proof
//! attesting that the hidden sender key and hidden account slot are consistent
//! with the referenced chain state. The concrete curve encoding and DLEQ
//! statement are intentionally kept behind this type until the cryptographic
//! backend is finalized.

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

/// A public key for deduplication and replacement without revealing sender or nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Nullifier(B256);

impl Nullifier {
    /// Create a nullifier from raw bytes.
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

impl AsRef<[u8]> for Nullifier {
    fn as_ref(&self) -> &[u8] {
        self.0.as_ref()
    }
}

impl From<Nullifier> for B256 {
    fn from(value: Nullifier) -> Self {
        value.0
    }
}

impl core::fmt::Display for Nullifier {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Nullifier({})", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nullifier_equality() {
        let n1 = Nullifier::from_raw(B256::repeat_byte(0x42));
        let n2 = Nullifier::from_raw(B256::repeat_byte(0x42));
        let n3 = Nullifier::from_raw(B256::repeat_byte(0x43));

        assert_eq!(n1, n2);
        assert_ne!(n1, n3);
    }

    #[test]
    fn nullifier_hash() {
        use std::collections::HashSet;

        let mut set = HashSet::new();
        let n1 = Nullifier::from_raw(B256::repeat_byte(0x01));
        let n2 = Nullifier::from_raw(B256::repeat_byte(0x02));

        set.insert(n1);
        assert!(set.contains(&n1));
        assert!(!set.contains(&n2));
    }
}
