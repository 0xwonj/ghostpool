use alloy_primitives::{B256, keccak256};
use ghostpool_commitments::{
    CommitmentResult, CommitmentSuite, ResolvedCommitmentSuite, resolve_commitment_suite,
};
use ghostpool_primitives::{LeafPublicInputs, ProtocolBinding, ProtocolHash};

use super::encoding::{encode_critical_fields, encode_protocol_fields};
use super::{DOMAIN_PROOF_BACKEND_MANIFEST, ProofBackendManifest};

impl ProofBackendManifest {
    /// Hash the critical manifest fields.
    pub fn manifest_hash(&self) -> B256 {
        let mut input = Vec::new();
        input.extend_from_slice(DOMAIN_PROOF_BACKEND_MANIFEST);
        encode_critical_fields(self, &mut input);
        keccak256(input)
    }

    /// Hash the manifest fields that define the proof/statement protocol binding.
    ///
    /// This intentionally excludes verifier implementation metadata and
    /// human-readable security assumptions so a verifier crate release or wording
    /// change does not force clients to rebuild transaction commitments.
    pub fn protocol_manifest_hash(&self) -> B256 {
        let mut input = Vec::new();
        input.extend_from_slice(DOMAIN_PROOF_BACKEND_MANIFEST);
        encode_protocol_fields(self, &mut input);
        keccak256(input)
    }

    /// Build the primitive protocol binding represented by this manifest.
    pub fn protocol_binding(&self) -> ProtocolBinding {
        ProtocolBinding {
            statement_id: self.statement_id.clone(),
            encoding_id: self.public_input_encoding_id.clone(),
            commitment_suite_id: self.commitment_suite_id.clone(),
            nullifier_h2c_suite_id: self.nullifier_h2c_suite_id.clone(),
            encryption_binding_suite_id: self.encryption_binding_suite_id.clone(),
            proof_binding_hash: self.protocol_manifest_hash(),
            fork_ruleset_id: self.fork_ruleset_id.clone(),
            admission_domain_id: self.admission_domain_id,
        }
    }

    /// Resolve the commitment suite declared by this backend manifest.
    pub fn commitment_suite(&self) -> CommitmentResult<ResolvedCommitmentSuite> {
        resolve_commitment_suite(&self.commitment_suite_id)
    }

    /// Derive the protocol hash for this backend manifest.
    pub fn protocol_hash(&self) -> CommitmentResult<ProtocolHash> {
        self.commitment_suite()
            .map(|suite| suite.protocol_hash(&self.protocol_binding()))
    }

    /// Expected hash of the frozen public-input encoding for this manifest's suite.
    pub fn expected_public_input_encoding_hash(&self) -> CommitmentResult<B256> {
        self.commitment_suite()
            .map(|suite| suite.leaf_public_input_encoding_hash())
    }

    /// Hash public inputs with this manifest's commitment suite.
    pub fn leaf_public_inputs_hash(&self, inputs: &LeafPublicInputs) -> CommitmentResult<B256> {
        self.commitment_suite()
            .map(|suite| suite.leaf_public_inputs_hash(inputs))
    }
}
