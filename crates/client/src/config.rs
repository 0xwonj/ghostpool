//! Client configuration.

use ghostpool_primitives::{CommitmentSuiteId, DomainBinding, NullifierH2cSuiteId};
use ghostpool_proof_types::ProofBackendManifest;

/// Stable configuration held by a long-lived user-side client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Active GhostPool admission domain.
    pub domain: DomainBinding,
    /// Commitment suite used for envelope commitments.
    pub commitment_suite_id: CommitmentSuiteId,
    /// Nullifier H2C suite used by the statement.
    pub nullifier_h2c_suite_id: NullifierH2cSuiteId,
    /// Proof backend manifest expected by the validator.
    pub proof_manifest: ProofBackendManifest,
}

impl ClientConfig {
    /// Create a client configuration.
    pub fn new(
        domain: DomainBinding,
        commitment_suite_id: CommitmentSuiteId,
        nullifier_h2c_suite_id: NullifierH2cSuiteId,
        proof_manifest: ProofBackendManifest,
    ) -> Self {
        Self {
            domain,
            commitment_suite_id,
            nullifier_h2c_suite_id,
            proof_manifest,
        }
    }
}
