//! Lifecycle-aware verified pool entries and handoff types.

use bytes::Bytes;
use ghostpool_opening::{LifecycleStamp, OpenedPayload, OpeningState};
use ghostpool_primitives::{
    ChainAnchor, NullifierIndex, PayloadCommitment, PublicMeta, TxCommit, TxEnvelope,
};

/// Proof-valid pool entry with post-admission lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEntry {
    envelope: TxEnvelope,
    tx_commit: TxCommit,
    nullifier: NullifierIndex,
    admitted_at: LifecycleStamp,
    admitted_height: u64,
    opening_state: OpeningState,
    last_revalidated_at: Option<LifecycleStamp>,
}

impl VerifiedEntry {
    /// Create a newly admitted entry.
    pub fn new(envelope: TxEnvelope, admitted_at: LifecycleStamp) -> Self {
        let tx_commit = envelope.tx_commit();
        let nullifier = envelope.nullifier();
        Self {
            envelope,
            tx_commit,
            nullifier,
            admitted_at,
            admitted_height: admitted_at.block_number,
            opening_state: OpeningState::AdmittedPreDecryption,
            last_revalidated_at: None,
        }
    }

    /// Borrow the raw admitted envelope.
    pub fn envelope(&self) -> &TxEnvelope {
        &self.envelope
    }

    /// Clone the raw admitted envelope for explicit RPC/debug APIs.
    pub fn clone_envelope(&self) -> TxEnvelope {
        self.envelope.clone()
    }

    /// Entry nullifier.
    pub fn nullifier(&self) -> NullifierIndex {
        self.nullifier
    }

    /// Entry transaction commitment.
    pub fn tx_commit(&self) -> TxCommit {
        self.tx_commit
    }

    /// Admission stamp.
    pub fn admitted_at(&self) -> LifecycleStamp {
        self.admitted_at
    }

    /// Admission height.
    pub fn admitted_height(&self) -> u64 {
        self.admitted_height
    }

    /// Opening state.
    pub fn opening_state(&self) -> &OpeningState {
        &self.opening_state
    }

    /// Replace the opening state.
    pub(crate) fn set_opening_state(&mut self, state: OpeningState) {
        self.opening_state = state;
    }

    /// Mark the entry as revalidated.
    pub(crate) fn set_last_revalidated_at(&mut self, stamp: LifecycleStamp) {
        self.last_revalidated_at = Some(stamp);
    }

    /// Last revalidation stamp.
    pub fn last_revalidated_at(&self) -> Option<LifecycleStamp> {
        self.last_revalidated_at
    }

    /// Approximate entry size tracked by pool stats.
    pub fn size(&self) -> usize {
        self.envelope.size()
    }
}

/// Narrow payload returned to txpool or builder consumers after revalidation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuilderReadyPayload {
    /// Slot nullifier.
    pub nullifier: NullifierIndex,
    /// Envelope transaction commitment.
    pub tx_commit: TxCommit,
    /// Decrypted payload bytes.
    pub payload: Bytes,
    /// Public fee/gas metadata.
    pub public_meta: PublicMeta,
    /// Recomputed payload commitment.
    pub payload_commitment: PayloadCommitment,
    /// Admission anchor.
    pub anchor: ChainAnchor,
    /// Admission stamp.
    pub admitted_at: LifecycleStamp,
    /// Opening stamp.
    pub opened_at: LifecycleStamp,
}

impl BuilderReadyPayload {
    /// Build a builder-ready payload from an opened and revalidated entry.
    pub(crate) fn from_entry(
        entry: &VerifiedEntry,
        payload: &OpenedPayload,
        opened_at: LifecycleStamp,
    ) -> Self {
        Self {
            nullifier: entry.nullifier,
            tx_commit: entry.tx_commit,
            payload: payload.payload.clone(),
            public_meta: entry.envelope.public_meta().clone(),
            payload_commitment: payload.payload_commitment,
            anchor: entry.envelope.anchor(),
            admitted_at: entry.admitted_at,
            opened_at,
        }
    }
}
