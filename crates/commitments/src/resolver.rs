//! Commitment-suite resolution.

use alloy_primitives::B256;
use ghostpool_primitives::{
    CiphertextCommitment, CommitmentSuiteId, LeafPublicInputs, NullifierIndex, PayloadCommitment,
    ProtocolBinding, ProtocolHash, PublicMeta, PublicMetaCommitment, TxCommit,
};

use crate::{
    CiphertextCommitmentInput, CommitmentError, CommitmentResult, CommitmentSuite, Keccak256WireV1,
    TxCommitInput,
};

/// Resolved supported commitment suite.
#[derive(Debug, Clone, Copy)]
pub enum ResolvedCommitmentSuite {
    /// Active v1 Keccak wire commitment suite.
    Keccak256WireV1(Keccak256WireV1),
}

impl CommitmentSuite for ResolvedCommitmentSuite {
    fn id(&self) -> CommitmentSuiteId {
        match self {
            Self::Keccak256WireV1(suite) => suite.id(),
        }
    }

    fn payload_commitment(
        &self,
        chain_id: u64,
        protocol_version: u8,
        payload: &[u8],
    ) -> PayloadCommitment {
        match self {
            Self::Keccak256WireV1(suite) => {
                suite.payload_commitment(chain_id, protocol_version, payload)
            }
        }
    }

    fn public_meta_commitment(&self, meta: &PublicMeta) -> PublicMetaCommitment {
        match self {
            Self::Keccak256WireV1(suite) => suite.public_meta_commitment(meta),
        }
    }

    fn ciphertext_commitment(&self, input: CiphertextCommitmentInput<'_>) -> CiphertextCommitment {
        match self {
            Self::Keccak256WireV1(suite) => suite.ciphertext_commitment(input),
        }
    }

    fn tx_commit(&self, input: TxCommitInput<'_>) -> TxCommit {
        match self {
            Self::Keccak256WireV1(suite) => suite.tx_commit(input),
        }
    }

    fn nullifier_index_from_sec1_gamma(&self, sec1_gamma: &[u8; 33]) -> NullifierIndex {
        match self {
            Self::Keccak256WireV1(suite) => suite.nullifier_index_from_sec1_gamma(sec1_gamma),
        }
    }

    fn leaf_public_input_encoding_hash(&self) -> B256 {
        match self {
            Self::Keccak256WireV1(suite) => suite.leaf_public_input_encoding_hash(),
        }
    }

    fn leaf_public_inputs_hash(&self, inputs: &LeafPublicInputs) -> B256 {
        match self {
            Self::Keccak256WireV1(suite) => suite.leaf_public_inputs_hash(inputs),
        }
    }

    fn protocol_hash(&self, binding: &ProtocolBinding) -> ProtocolHash {
        match self {
            Self::Keccak256WireV1(suite) => suite.protocol_hash(binding),
        }
    }
}

/// Resolve a commitment suite from a typed suite identifier.
pub fn resolve_commitment_suite(
    id: &CommitmentSuiteId,
) -> CommitmentResult<ResolvedCommitmentSuite> {
    if id.is_keccak256_wire_v1() {
        Ok(ResolvedCommitmentSuite::Keccak256WireV1(Keccak256WireV1))
    } else {
        Err(CommitmentError::UnsupportedCommitmentSuite {
            suite_id: id.to_bytes(),
        })
    }
}
