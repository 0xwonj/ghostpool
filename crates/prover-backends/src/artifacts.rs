//! Prover artifact metadata helpers.
//!
//! This module only defines lightweight metadata for Milestone 4 scaffolding.
//! Concrete artifact writers and loaders will be added with the SP1 prover
//! slice.

use alloy_primitives::B256;
use ghostpool_proof_types::ProofMode;
use serde::{Deserialize, Serialize};

/// Metadata attached to a generated proof artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofArtifactMetadata {
    /// Code revision or external revision label used for the artifact.
    pub code_revision: String,
    /// Whether the artifact was produced from a dirty worktree.
    pub dirty_worktree: bool,
    /// Concrete proof mode.
    pub proof_mode: ProofMode,
    /// Backend manifest hash.
    pub manifest_hash: B256,
    /// Public input hash recorded by the prover.
    pub public_input_hash: B256,
    /// Human-readable generation command.
    pub generation_command: String,
}
