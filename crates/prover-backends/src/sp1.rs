//! SP1 prover host boundary.

use ghostpool_proof_types::{ProofBackendManifest, ProofMode};

use crate::{ProverBackendError, ProverBackendResult};

/// Concrete SP1 SNARK proof kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sp1ProofKind {
    /// SP1 PLONK proof.
    Plonk,
    /// SP1 Groth16 proof.
    Groth16,
}

impl Sp1ProofKind {
    /// Convert to the backend-neutral proof mode.
    pub const fn proof_mode(self) -> ProofMode {
        match self {
            Self::Plonk => ProofMode::Sp1Plonk,
            Self::Groth16 => ProofMode::Sp1Groth16,
        }
    }
}

/// SP1 prover host configuration.
#[derive(Debug, Clone)]
pub struct Sp1ProverConfig {
    /// Target SP1 proof kind.
    pub proof_kind: Sp1ProofKind,
    /// Manifest expected to match the generated proof.
    pub manifest: ProofBackendManifest,
}

impl Sp1ProverConfig {
    /// Create a configuration after checking the manifest proof mode.
    pub fn new(
        proof_kind: Sp1ProofKind,
        manifest: ProofBackendManifest,
    ) -> ProverBackendResult<Self> {
        if manifest.proof_mode != proof_kind.proof_mode() {
            return Err(ProverBackendError::ManifestMismatch(format!(
                "manifest proof mode {:?} does not match selected SP1 proof kind {:?}",
                manifest.proof_mode, proof_kind
            )));
        }
        Ok(Self {
            proof_kind,
            manifest,
        })
    }
}
