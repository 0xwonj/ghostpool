//! # ghostpool-prover
//!
//! Prover-side port and report types. Concrete proving hosts live outside this
//! crate so validator and mempool code cannot depend on prover implementations.

use std::time::Duration;

use alloy_primitives::B256;
use async_trait::async_trait;
use ghostpool_primitives::{LeafProof, LeafPublicInputs, ProtocolHash};
use ghostpool_proof_types::{ProofBackendKind, ProofBackendManifest, ProofMode};
use serde::{Deserialize, Serialize};

mod error;

pub use error::{ProverError, ProverResult};

/// Request for leaf proof generation.
pub struct LeafProvingRequest<Witness> {
    /// Public inputs that the generated proof must bind.
    pub inputs: LeafPublicInputs,
    /// Private witness or witness handle consumed by the concrete prover host.
    pub witness: Witness,
}

/// Successful proving output.
#[derive(Debug, Clone)]
pub struct LeafProvingOutput {
    /// Serialized proof or receipt accepted by the matching verifier backend.
    pub proof: LeafProof,
    /// Prover-side report for metrics and artifact auditing.
    pub report: ProverReport,
}

/// Witness-disclosure facts for a proving path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProverPrivacyProfile {
    /// Whether proving is local to the witness holder.
    pub local_prover: bool,
    /// Whether a remote prover receives private witness material.
    pub remote_witness_disclosure: bool,
    /// Human-readable disclosure statement for remote modes.
    pub witness_disclosure: String,
}

/// Successful prover report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProverReport {
    /// Backend family.
    pub backend_kind: ProofBackendKind,
    /// Concrete proof mode.
    pub proof_mode: ProofMode,
    /// Hash of critical backend manifest fields.
    pub manifest_hash: B256,
    /// Manifest-derived protocol hash.
    pub protocol_hash: ProtocolHash,
    /// Deterministic hash of requested public inputs.
    pub public_input_hash: B256,
    /// Serialized proof size.
    pub proof_size_bytes: usize,
    /// Proving wall-clock duration.
    pub proving_time: Duration,
    /// Privacy profile for this proving path.
    pub privacy_profile: ProverPrivacyProfile,
    /// Non-fatal backend warnings.
    pub warnings: Vec<String>,
}

impl ProverReport {
    /// Build a prover report from a manifest and generated proof.
    pub fn new(
        manifest: &ProofBackendManifest,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
        proving_time: Duration,
        privacy_profile: ProverPrivacyProfile,
    ) -> ProverResult<Self> {
        Ok(Self {
            backend_kind: manifest.backend_kind.clone(),
            proof_mode: manifest.proof_mode.clone(),
            manifest_hash: manifest.manifest_hash(),
            protocol_hash: manifest.protocol_hash()?,
            public_input_hash: manifest.leaf_public_inputs_hash(inputs)?,
            proof_size_bytes: proof.data.len(),
            proving_time,
            privacy_profile,
            warnings: Vec::new(),
        })
    }

    /// Add a backend warning.
    pub fn with_warning(mut self, warning: impl Into<String>) -> Self {
        self.warnings.push(warning.into());
        self
    }
}

/// Trait for leaf proof generation.
#[async_trait]
pub trait LeafProver<Witness>: Send + Sync
where
    Witness: Send + 'static,
{
    /// Configured backend manifest.
    fn manifest(&self) -> &ProofBackendManifest;

    /// Generate one leaf proof.
    async fn prove(&self, request: LeafProvingRequest<Witness>) -> ProverResult<LeafProvingOutput>;
}
