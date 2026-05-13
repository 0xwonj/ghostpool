//! SP1 prover host boundary.
//!
//! The real SP1 prover implementation is intentionally deferred to the SP1
//! Milestone 4 slice. This module gives the crate graph and public namespace a
//! stable place to grow without pulling prover SDK dependencies into validator
//! or mempool crates.

use ghostpool_proof_types::{ProofBackendManifest, ProofMode};

use crate::{ProverBackendError, ProverBackendResult};

/// SP1 proof mode selected for Milestone 4 evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sp1EvidenceMode {
    /// SP1 PLONK proof.
    Plonk,
    /// SP1 Groth16 proof.
    Groth16,
}

impl Sp1EvidenceMode {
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
    /// Target evidence proof mode.
    pub evidence_mode: Sp1EvidenceMode,
    /// Manifest expected to match the generated proof.
    pub manifest: ProofBackendManifest,
}

impl Sp1ProverConfig {
    /// Create a configuration after checking the manifest proof mode.
    pub fn new(
        evidence_mode: Sp1EvidenceMode,
        manifest: ProofBackendManifest,
    ) -> ProverBackendResult<Self> {
        if manifest.proof_mode != evidence_mode.proof_mode() {
            return Err(ProverBackendError::ManifestMismatch(format!(
                "manifest proof mode {:?} does not match selected SP1 evidence mode {:?}",
                manifest.proof_mode, evidence_mode
            )));
        }
        Ok(Self {
            evidence_mode,
            manifest,
        })
    }
}
