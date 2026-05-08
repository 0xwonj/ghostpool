//! Reference set types for dependency membership proofs.
//!
//! GhostPool's future-transaction support is built on windowed, verifiable reference sets.
//! - [`RefDigest`] - Commitment to a reference set
//! - [`EpochId`] - Monotonic index for reference set snapshots
//! - [`RefSnapshot`] - Complete reference set snapshot
//! - [`RefDelta`] - Incremental update to a reference set
//! - [`ProducerId`] - Identifier for tick artifact producers

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

/// Commitment/digest to a windowed verified-nullifier reference set.
///
/// # Protocol Role (Section 6.1)
///
/// `ref_digest = CommitSet(S_epoch)` where `S_epoch` is the set of nullifiers
/// eligible as parents for future transactions at a particular epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RefDigest(B256);

impl RefDigest {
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

    /// The empty/genesis digest (for epoch 0).
    pub const EMPTY: Self = Self(B256::ZERO);
}

impl core::fmt::Display for RefDigest {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "RefDigest({})", self.0)
    }
}

impl Default for RefDigest {
    fn default() -> Self {
        Self::EMPTY
    }
}

/// Epoch index for reference set snapshots.
///
/// # Protocol Role (Section 3.4.3)
///
/// - Monotonically increasing for a given producer
/// - `(producer_id, epoch_id)` is the unique epoch namespace
/// - Used to bind dependency proofs to specific reference set states
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct EpochId(u64);

impl EpochId {
    /// Genesis epoch.
    pub const GENESIS: Self = Self(0);

    /// Create a new epoch ID.
    #[inline]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Get the raw epoch number.
    #[inline]
    pub const fn as_u64(&self) -> u64 {
        self.0
    }

    /// Get the next epoch, or `None` on overflow.
    #[inline]
    pub const fn next(&self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Check if this epoch is after another.
    #[inline]
    pub const fn is_after(&self, other: &Self) -> bool {
        self.0 > other.0
    }
}

impl From<u64> for EpochId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl core::fmt::Display for EpochId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Epoch({})", self.0)
    }
}

impl Default for EpochId {
    fn default() -> Self {
        Self::GENESIS
    }
}

/// Identifier for tick artifact producers.
///
/// In a permissionless setting, multiple producers can generate tick artifacts.
/// Each producer maintains its own epoch sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProducerId(B256);

impl ProducerId {
    /// Create from raw bytes (typically a hash of the producer's public key).
    #[inline]
    pub const fn from_raw(bytes: B256) -> Self {
        Self(bytes)
    }

    /// Get the underlying bytes.
    #[inline]
    pub const fn as_bytes(&self) -> &B256 {
        &self.0
    }

    /// Local producer ID (for single-node testing).
    pub const LOCAL: Self = Self(B256::ZERO);
}

impl core::fmt::Display for ProducerId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Producer({})", self.0)
    }
}

impl Default for ProducerId {
    fn default() -> Self {
        Self::LOCAL
    }
}

/// Complete reference set snapshot.
///
/// # Protocol Role (Section 5.4)
///
/// Users obtain a recent snapshot to generate dependency proofs.
/// The `(producer_id, epoch_id, ref_digest)` tuple uniquely identifies the set state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefSnapshot {
    /// Producer who created this snapshot
    pub producer_id: ProducerId,

    /// Epoch index
    pub epoch_id: EpochId,

    /// Commitment to the reference set
    pub ref_digest: RefDigest,

    /// Hash of protocol parameters (for compatibility check)
    pub params_hash: B256,

    /// Block height when this snapshot was created
    pub created_at_block: u64,
}

impl RefSnapshot {
    /// Create a new snapshot.
    pub fn new(
        producer_id: ProducerId,
        epoch_id: EpochId,
        ref_digest: RefDigest,
        params_hash: B256,
        created_at_block: u64,
    ) -> Self {
        Self {
            producer_id,
            epoch_id,
            ref_digest,
            params_hash,
            created_at_block,
        }
    }
}

/// Incremental update to a reference set.
///
/// Contains the nullifiers added in a tick, allowing nodes to update
/// their local reference set view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefDelta {
    /// Source epoch
    pub from_epoch: EpochId,

    /// Target epoch
    pub to_epoch: EpochId,

    /// Nullifiers added in this delta
    pub additions: Vec<crate::Nullifier>,

    /// Commitment to additions (for verification)
    pub additions_commit: B256,
}

impl RefDelta {
    /// Create a new delta.
    pub fn new(
        from_epoch: EpochId,
        to_epoch: EpochId,
        additions: Vec<crate::Nullifier>,
        additions_commit: B256,
    ) -> Self {
        Self {
            from_epoch,
            to_epoch,
            additions,
            additions_commit,
        }
    }

    /// Check if this is an empty delta.
    pub fn is_empty(&self) -> bool {
        self.additions.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_ordering() {
        let e1 = EpochId::new(1);
        let e2 = EpochId::new(2);
        let e3 = EpochId::new(2);

        assert!(e2.is_after(&e1));
        assert!(!e1.is_after(&e2));
        assert!(!e2.is_after(&e3));
        assert_eq!(e1.next(), Some(e2));
    }

    #[test]
    fn ref_digest_default() {
        let digest = RefDigest::default();
        assert_eq!(digest, RefDigest::EMPTY);
    }
}
