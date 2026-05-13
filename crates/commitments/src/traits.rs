//! Public commitment-suite interface.

use alloy_primitives::B256;
use ghostpool_primitives::{
    CiphertextCommitment, CommitmentSuiteId, LeafPublicInputs, NullifierIndex, PayloadCommitment,
    ProtocolBinding, ProtocolHash, PublicMeta, PublicMetaCommitment, TxCommit, TxEnvelope,
};

use crate::{CiphertextCommitmentInput, TxCommitInput};

/// GhostPool-owned public commitment suite.
pub trait CommitmentSuite {
    /// Suite identifier.
    fn id(&self) -> CommitmentSuiteId;

    /// Compute a payload commitment.
    fn payload_commitment(
        &self,
        chain_id: u64,
        protocol_version: u8,
        payload: &[u8],
    ) -> PayloadCommitment;

    /// Compute a public metadata commitment.
    fn public_meta_commitment(&self, meta: &PublicMeta) -> PublicMetaCommitment;

    /// Compute a ciphertext commitment.
    fn ciphertext_commitment(&self, input: CiphertextCommitmentInput<'_>) -> CiphertextCommitment;

    /// Compute an envelope transaction commitment.
    fn tx_commit(&self, input: TxCommitInput<'_>) -> TxCommit;

    /// Compute the public nullifier index from canonical compressed SEC1 `Gamma`.
    fn nullifier_index_from_sec1_gamma(&self, sec1_gamma: &[u8; 33]) -> NullifierIndex;

    /// Hash the frozen leaf public-input field schema.
    fn leaf_public_input_encoding_hash(&self) -> B256;

    /// Hash concrete leaf public inputs.
    fn leaf_public_inputs_hash(&self, inputs: &LeafPublicInputs) -> B256;

    /// Compute the protocol hash.
    fn protocol_hash(&self, binding: &ProtocolBinding) -> ProtocolHash;
}

/// Build public inputs from an envelope and protocol hash under this suite.
pub fn build_leaf_public_inputs(
    suite: &impl CommitmentSuite,
    envelope: &TxEnvelope,
    protocol_hash: ProtocolHash,
) -> LeafPublicInputs {
    LeafPublicInputs::new(
        envelope.nullifier(),
        envelope.payload_commitment(),
        envelope.ciphertext_commitment(),
        suite.public_meta_commitment(envelope.public_meta()),
        envelope.tx_commit(),
        envelope.anchor(),
        envelope.chain_id(),
        protocol_hash,
        envelope.protocol_version(),
    )
}
