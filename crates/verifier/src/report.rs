//! Proof verification reports.

use std::time::Duration;

use alloy_primitives::B256;
use ghostpool_primitives::{LeafProof, LeafPublicInputs, ProtocolHash};
use ghostpool_proof_types::{
    ProofBackendKind, ProofBackendManifest, ProofMode, RemoteProverProfile,
};
use serde::{Deserialize, Serialize};

use crate::VerifyResult;

/// Privacy-relevant facts surfaced by a proof backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivacyProfile {
    /// Whether the proof mode is zero-knowledge.
    pub zero_knowledge: bool,
    /// Whether validator-side verification receives private witness material.
    pub private_witness_to_validator: bool,
    /// Whether remote proving is part of this backend profile.
    pub remote_prover: bool,
    /// Whether this manifest is eligible for production admission.
    pub admission_eligible: bool,
}

impl PrivacyProfile {
    /// Build a privacy profile from a backend manifest.
    pub fn from_manifest(manifest: &ProofBackendManifest) -> Self {
        Self {
            zero_knowledge: manifest.security.zero_knowledge,
            private_witness_to_validator: manifest.security.private_witness_to_validator,
            remote_prover: !matches!(
                manifest.security.remote_prover,
                RemoteProverProfile::LocalOnly
            ),
            admission_eligible: manifest.security.admission_eligible,
        }
    }
}

/// Successful verification report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofReport {
    /// Backend family.
    pub backend_kind: ProofBackendKind,
    /// Concrete proof mode.
    pub proof_mode: ProofMode,
    /// Hash of the critical backend manifest fields.
    pub manifest_hash: B256,
    /// Manifest-derived protocol hash used by admission.
    pub protocol_hash: ProtocolHash,
    /// Deterministic hash of the public inputs verified by the backend.
    pub public_input_hash: B256,
    /// Serialized proof size.
    pub proof_size_bytes: usize,
    /// Verifier implementation version.
    pub verifier_version: String,
    /// Verification wall-clock duration.
    pub verification_time: Duration,
    /// Privacy profile for this verification path.
    pub privacy_profile: PrivacyProfile,
    /// Non-fatal warnings surfaced by the backend.
    pub warnings: Vec<String>,
}

impl ProofReport {
    /// Build a report from a manifest, proof, inputs, and elapsed time.
    pub fn new(
        manifest: &ProofBackendManifest,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
        verification_time: Duration,
    ) -> VerifyResult<Self> {
        Ok(Self {
            backend_kind: manifest.backend_kind.clone(),
            proof_mode: manifest.proof_mode.clone(),
            manifest_hash: manifest.manifest_hash(),
            protocol_hash: manifest.protocol_hash()?,
            public_input_hash: manifest.leaf_public_inputs_hash(inputs)?,
            proof_size_bytes: proof.data.len(),
            verifier_version: manifest.verifier_identity.verifier_version.clone(),
            verification_time,
            privacy_profile: PrivacyProfile::from_manifest(manifest),
            warnings: Vec::new(),
        })
    }

    /// Add a backend warning.
    pub fn with_warning(mut self, warning: impl Into<String>) -> Self {
        self.warnings.push(warning.into());
        self
    }
}
