//! Lifecycle-aware verified pool entries and candidate/diagnostic surfaces.

use alloy_primitives::{B256, keccak256};
use ghostpool_opening::{LifecycleStamp, OpenedPayload, OpeningState};
use ghostpool_primitives::{
    ChainAnchor, CiphertextCommitment, NullifierIndex, PayloadCommitment, PublicMeta, TxCommit,
    TxEnvelope,
};

/// Proof-valid pool entry with post-admission lifecycle state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEntry {
    envelope: TxEnvelope,
    tx_commit: TxCommit,
    nullifier: NullifierIndex,
    admitted_at: LifecycleStamp,
    admitted_height: u64,
    candidate_sequence: u64,
    opening_state: OpeningState,
    last_revalidated_at: Option<LifecycleStamp>,
}

impl VerifiedEntry {
    /// Create a newly admitted entry.
    pub fn new(envelope: TxEnvelope, admitted_at: LifecycleStamp) -> Self {
        Self::new_with_sequence(envelope, admitted_at, 0)
    }

    /// Create a newly admitted entry with a stable encrypted-candidate sequence.
    pub fn new_with_sequence(
        envelope: TxEnvelope,
        admitted_at: LifecycleStamp,
        candidate_sequence: u64,
    ) -> Self {
        let tx_commit = envelope.tx_commit();
        let nullifier = envelope.nullifier();
        Self {
            envelope,
            tx_commit,
            nullifier,
            admitted_at,
            admitted_height: admitted_at.block_number,
            candidate_sequence,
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

    /// Stable ordering sequence assigned when the current entry was admitted.
    pub fn candidate_sequence(&self) -> u64 {
        self.candidate_sequence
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

/// Builder-policy-safe encrypted candidate exposed without opening/decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptedInclusionCandidate {
    /// Slot nullifier.
    pub nullifier: NullifierIndex,
    /// Envelope transaction commitment.
    pub tx_commit: TxCommit,
    /// Encrypted payload commitment.
    pub payload_commitment: PayloadCommitment,
    /// Ciphertext commitment.
    pub ciphertext_commitment: CiphertextCommitment,
    /// Public fee/gas metadata.
    pub public_meta: PublicMeta,
    /// Admission anchor.
    pub anchor: ChainAnchor,
    /// Admission stamp.
    pub admitted_at: LifecycleStamp,
    /// Stable ordering sequence for deterministic local builder policies.
    pub candidate_sequence: u64,
}

impl EncryptedInclusionCandidate {
    /// Canonical builder-visible wire size in bytes.
    ///
    /// Measured by serializing exactly the fields a builder receives, so
    /// bandwidth metrics report real serialized sizes rather than constants.
    pub fn wire_size(&self) -> usize {
        use ghostpool_primitives::{CanonicalEncode, encode_u64};
        let mut out = Vec::new();
        self.nullifier.encode(&mut out);
        self.tx_commit.encode(&mut out);
        self.payload_commitment.encode(&mut out);
        self.ciphertext_commitment.encode(&mut out);
        self.public_meta.encode(&mut out);
        self.anchor.encode(&mut out);
        encode_u64(&mut out, self.admitted_at.block_number);
        encode_u64(&mut out, self.candidate_sequence);
        out.len()
    }

    /// Build an encrypted inclusion candidate from the current verified entry.
    pub(crate) fn from_entry(entry: &VerifiedEntry) -> Self {
        Self {
            nullifier: entry.nullifier,
            tx_commit: entry.tx_commit,
            payload_commitment: entry.envelope.payload_commitment(),
            ciphertext_commitment: entry.envelope.ciphertext_commitment(),
            public_meta: entry.envelope.public_meta().clone(),
            anchor: entry.envelope.anchor(),
            admitted_at: entry.admitted_at,
            candidate_sequence: entry.candidate_sequence,
        }
    }
}

/// Restricted diagnostic payload returned only after an explicit opening path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenedPayloadDiagnostic {
    /// Slot nullifier.
    pub nullifier: NullifierIndex,
    /// Envelope transaction commitment.
    pub tx_commit: TxCommit,
    /// Decrypted payload length.
    pub payload_len: usize,
    /// Diagnostic hash of the decrypted payload.
    pub payload_hash: B256,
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

impl OpenedPayloadDiagnostic {
    /// Build an opened payload diagnostic from an opened and revalidated entry.
    pub(crate) fn from_entry(
        entry: &VerifiedEntry,
        payload: &OpenedPayload,
        opened_at: LifecycleStamp,
    ) -> Self {
        Self {
            nullifier: entry.nullifier,
            tx_commit: entry.tx_commit,
            payload_len: payload.payload.len(),
            payload_hash: keccak256(&payload.payload),
            public_meta: entry.envelope.public_meta().clone(),
            payload_commitment: payload.payload_commitment,
            anchor: entry.envelope.anchor(),
            admitted_at: entry.admitted_at,
            opened_at,
        }
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, U256};

    use super::*;

    #[test]
    fn candidate_wire_size_is_measured_serialization() {
        let candidate = EncryptedInclusionCandidate {
            nullifier: NullifierIndex::from_raw(B256::repeat_byte(0x01)),
            tx_commit: TxCommit::from_raw(B256::repeat_byte(0x02)),
            payload_commitment: PayloadCommitment::from_raw(B256::repeat_byte(0x03)),
            ciphertext_commitment: CiphertextCommitment::from_raw(B256::repeat_byte(0x04)),
            public_meta: PublicMeta::new(21_000, U256::from(100), U256::from(2)),
            anchor: ChainAnchor::new(
                B256::repeat_byte(0x05),
                7,
                B256::repeat_byte(0x06),
                U256::from(10),
            ),
            admitted_at: LifecycleStamp::at_block(7),
            candidate_sequence: 3,
        };

        // 4 commitments (32 each) + meta (8+32+32) + anchor (32+8+32+32)
        // + stamp u64 + sequence u64 = 320 bytes.
        assert_eq!(candidate.wire_size(), 320);
        assert!(candidate.wire_size() > 96);
    }
}
