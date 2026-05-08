//! Tick artifact types for proof aggregation.
//!
//! A [`TickArtifact`] compresses verification for many transactions and
//! helps network-wide convergence by disseminating "what I verified".
//!
//! # Protocol Role (Section 10)
//!
//! - Cost amortization: Verify compact artifact instead of individual proofs
//! - Convergence aid: Reduce view divergence by shipping verified state
//! - DoS resilience: Pre-verified batches prevent poisoning attacks

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};

use crate::{EpochId, ProducerId, RefDelta, RefDigest, TickProof};

/// Tick identifier - strictly increasing per producer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TickId(u64);

impl TickId {
    /// First tick.
    pub const GENESIS: Self = Self(0);

    /// Create a new tick ID.
    #[inline]
    pub const fn new(id: u64) -> Self {
        Self(id)
    }

    /// Get the raw tick number.
    #[inline]
    pub const fn as_u64(&self) -> u64 {
        self.0
    }

    /// Get the next tick ID, or `None` on overflow.
    #[inline]
    pub const fn next(&self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }
}

impl core::fmt::Display for TickId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Tick({})", self.0)
    }
}

impl From<u64> for TickId {
    fn from(value: u64) -> Self {
        Self(value)
    }
}

impl Default for TickId {
    fn default() -> Self {
        Self::GENESIS
    }
}

/// Aggregated proof artifact from a tick.
///
/// # Contents (Section 10.4)
///
/// - Identifiers: `(producer_id, tick_id, epoch_id)`
/// - `tick_proof` - Recursive STARK aggregate proof
/// - `batch_commit` - Commitment to included envelopes
/// - `ref_delta` - Nullifier additions for this tick
/// - `params_hash` - Protocol parameters for compatibility
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TickArtifact {
    /// Producer who created this artifact.
    pub producer_id: ProducerId,

    /// Tick identifier (strictly increasing per producer).
    pub tick_id: TickId,

    /// Resulting epoch after this tick.
    pub epoch_id: EpochId,

    /// Aggregate proof covering the batch.
    pub tick_proof: TickProof,

    /// Commitment to the batch of envelopes.
    pub batch_commit: B256,

    /// Previous reference digest (for chaining).
    pub prev_ref_digest: RefDigest,

    /// New reference digest after this tick.
    pub new_ref_digest: RefDigest,

    /// Delta containing newly verified nullifiers.
    pub ref_delta: RefDelta,

    /// Hash of protocol parameters.
    pub params_hash: B256,

    /// Block height when this artifact was created.
    pub created_at_block: u64,
}

impl TickArtifact {
    /// Create a new tick artifact.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        producer_id: ProducerId,
        tick_id: TickId,
        epoch_id: EpochId,
        tick_proof: TickProof,
        batch_commit: B256,
        prev_ref_digest: RefDigest,
        new_ref_digest: RefDigest,
        ref_delta: RefDelta,
        params_hash: B256,
        created_at_block: u64,
    ) -> Self {
        Self {
            producer_id,
            tick_id,
            epoch_id,
            tick_proof,
            batch_commit,
            prev_ref_digest,
            new_ref_digest,
            ref_delta,
            params_hash,
            created_at_block,
        }
    }

    /// Get the number of transactions in this artifact.
    #[inline]
    pub fn tx_count(&self) -> u32 {
        self.tick_proof.tx_count
    }

    /// Check if this artifact is empty (no transactions).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.tick_proof.tx_count == 0
    }

    /// Get the identifier tuple for this artifact.
    #[inline]
    pub fn id_tuple(&self) -> (ProducerId, TickId) {
        (self.producer_id, self.tick_id)
    }
}

/// Summary of a tick artifact for lightweight gossip.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TickSummary {
    /// Producer ID.
    pub producer_id: ProducerId,

    /// Tick ID.
    pub tick_id: TickId,

    /// Epoch ID.
    pub epoch_id: EpochId,

    /// Number of transactions.
    pub tx_count: u32,

    /// Batch commitment (for dedup).
    pub batch_commit: B256,

    /// New reference digest.
    pub new_ref_digest: RefDigest,
}

impl From<&TickArtifact> for TickSummary {
    fn from(artifact: &TickArtifact) -> Self {
        Self {
            producer_id: artifact.producer_id,
            tick_id: artifact.tick_id,
            epoch_id: artifact.epoch_id,
            tx_count: artifact.tick_proof.tx_count,
            batch_commit: artifact.batch_commit,
            new_ref_digest: artifact.new_ref_digest,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Nullifier;
    use bytes::Bytes;

    #[test]
    fn tick_id_ordering() {
        let t1 = TickId::new(1);
        let t2 = TickId::new(2);

        assert!(t2 > t1);
        assert_eq!(t1.next(), Some(t2));
    }

    #[test]
    fn tick_artifact_summary() {
        let delta = RefDelta::new(
            EpochId::new(0),
            EpochId::new(1),
            vec![Nullifier::from_raw(B256::repeat_byte(0x01))],
            B256::repeat_byte(0x02),
        );

        let artifact = TickArtifact::new(
            ProducerId::LOCAL,
            TickId::new(1),
            EpochId::new(1),
            TickProof::new(Bytes::from_static(&[1, 2, 3]), 5),
            B256::repeat_byte(0x03),
            RefDigest::EMPTY,
            RefDigest::from_raw(B256::repeat_byte(0x04)),
            delta,
            B256::repeat_byte(0x05),
            100,
        );

        assert_eq!(artifact.tx_count(), 5);
        assert!(!artifact.is_empty());

        let summary = TickSummary::from(&artifact);
        assert_eq!(summary.tx_count, 5);
        assert_eq!(summary.tick_id, TickId::new(1));
    }
}
