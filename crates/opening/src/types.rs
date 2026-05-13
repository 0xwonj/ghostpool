//! Data model for the GhostPool opening boundary.

use alloy_primitives::{B256, keccak256};
use bytes::Bytes;
use ghostpool_commitments::CommitmentSuite;
use ghostpool_primitives::{
    ChainAnchor, CiphertextCommitment, EncryptionHeader, NullifierIndex, PayloadCommitment,
    PublicMetaCommitment, TxEnvelope,
};
use serde::{Deserialize, Serialize};

use crate::OpeningFailureKind;

/// Lifecycle observation stamp used by opening and pool state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LifecycleStamp {
    /// Chain height observed by the sidecar when the transition happened.
    pub block_number: u64,
    /// Optional wall-clock observation time for future replay artifacts.
    pub observed_at_unix_ms: Option<u64>,
    /// Optional monotonic event sequence for deterministic replay.
    pub sequence: Option<u64>,
}

impl LifecycleStamp {
    /// Construct a stamp with only a chain height.
    pub const fn at_block(block_number: u64) -> Self {
        Self {
            block_number,
            observed_at_unix_ms: None,
            sequence: None,
        }
    }
}

/// Public context required to open an admitted ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpeningContext {
    /// EVM chain ID bound by the envelope.
    pub chain_id: u64,
    /// GhostPool protocol version.
    pub protocol_version: u8,
    /// Public encryption metadata.
    pub encryption_header: EncryptionHeader,
    /// Public chain anchor.
    pub anchor: ChainAnchor,
    /// Commitment to public metadata.
    pub public_meta_commitment: PublicMetaCommitment,
    /// Nullifier key for the admitted entry.
    pub nullifier: NullifierIndex,
    /// Admitted payload commitment.
    pub payload_commitment: PayloadCommitment,
    /// Admitted ciphertext commitment.
    pub ciphertext_commitment: CiphertextCommitment,
    /// Encrypted payload bytes.
    pub ciphertext: Bytes,
}

impl OpeningContext {
    /// Build an opening context from the admitted envelope.
    pub fn from_envelope(suite: &impl CommitmentSuite, envelope: &TxEnvelope) -> Self {
        Self {
            chain_id: envelope.chain_id(),
            protocol_version: envelope.protocol_version(),
            encryption_header: envelope.encryption_header().clone(),
            anchor: envelope.anchor(),
            public_meta_commitment: suite.public_meta_commitment(envelope.public_meta()),
            nullifier: envelope.nullifier(),
            payload_commitment: envelope.payload_commitment(),
            ciphertext_commitment: envelope.ciphertext_commitment(),
            ciphertext: envelope.ciphertext().clone(),
        }
    }
}

/// Scheme-specific transcript or opening artifact.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptionTranscript {
    /// Encryption scheme identifier expected by the adapter.
    pub scheme_id: u16,
    /// Scheme-specific transcript bytes.
    pub bytes: Bytes,
}

impl core::fmt::Debug for DecryptionTranscript {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DecryptionTranscript")
            .field("scheme_id", &self.scheme_id)
            .field("bytes_len", &self.bytes.len())
            .field("bytes_hash", &self.hash())
            .finish()
    }
}

impl DecryptionTranscript {
    /// Create a decryption transcript.
    pub fn new(scheme_id: u16, bytes: impl Into<Bytes>) -> Self {
        Self {
            scheme_id,
            bytes: bytes.into(),
        }
    }

    /// Host-side diagnostic fingerprint without persisting transcript bytes.
    ///
    /// This is not a GhostPool public commitment and is not selected by
    /// `CommitmentSuite`.
    pub fn hash(&self) -> B256 {
        let mut input = Vec::with_capacity(32 + 2 + 4 + self.bytes.len());
        input.extend_from_slice(b"ghostpool/decryption-transcript/v1");
        input.extend_from_slice(&self.scheme_id.to_be_bytes());
        input.extend_from_slice(&(self.bytes.len() as u32).to_be_bytes());
        input.extend_from_slice(&self.bytes);
        keccak256(input)
    }
}

/// Decrypted payload plus its recomputed commitment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenedPayload {
    /// Canonical transaction payload bytes.
    pub payload: Bytes,
    /// Commitment recomputed from `payload`.
    pub payload_commitment: PayloadCommitment,
}

/// Persisted opening state for a pool entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpeningState {
    /// Proof-valid entry that has not been opened.
    AdmittedPreDecryption,
    /// Ciphertext opened to the admitted payload commitment.
    OpenedValid {
        /// Decrypted payload.
        payload: OpenedPayload,
        /// Observation stamp.
        opened_at: LifecycleStamp,
        /// Hash of the opening transcript.
        transcript_hash: B256,
    },
    /// Ciphertext opened, but not to the admitted payload commitment.
    OpenedInvalidPayloadCommitment {
        /// Observation stamp.
        opened_at: LifecycleStamp,
        /// Admitted payload commitment.
        expected: PayloadCommitment,
        /// Recomputed payload commitment.
        actual: PayloadCommitment,
        /// Hash of the opening transcript.
        transcript_hash: B256,
    },
    /// Ciphertext or transcript could not be authenticated.
    OpenedInvalidCiphertext {
        /// Observation stamp.
        opened_at: LifecycleStamp,
        /// Coarse failure class.
        reason: OpeningFailureKind,
        /// Hash of the opening transcript.
        transcript_hash: B256,
    },
    /// Entry was never opened before expiry.
    ExpiredUnopened {
        /// Observation stamp.
        expired_at: LifecycleStamp,
    },
}

impl OpeningState {
    /// Whether this state is builder-safe after pool revalidation.
    pub fn is_opened_valid(&self) -> bool {
        matches!(self, Self::OpenedValid { .. })
    }
}
