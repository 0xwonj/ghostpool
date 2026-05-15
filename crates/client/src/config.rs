//! Client configuration.

use ghostpool_primitives::{
    CommitmentSuiteId, DomainBinding, EncryptionBindingSuiteId, NullifierH2cSuiteId,
};
use ghostpool_proof_types::ProofBackendManifest;

use crate::{ClientError, ClientResult};

/// Stable configuration held by a long-lived user-side client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientConfig {
    /// Active GhostPool admission domain.
    pub domain: DomainBinding,
    /// Commitment suite used for envelope commitments.
    pub commitment_suite_id: CommitmentSuiteId,
    /// Nullifier H2C suite used by the statement.
    pub nullifier_h2c_suite_id: NullifierH2cSuiteId,
    /// Encryption binding suite used by prepared envelopes.
    pub encryption_binding_suite_id: EncryptionBindingSuiteId,
    /// Proof backend manifest expected by the validator.
    pub proof_manifest: ProofBackendManifest,
}

impl ClientConfig {
    /// Create a client configuration.
    pub fn new(
        domain: DomainBinding,
        commitment_suite_id: CommitmentSuiteId,
        nullifier_h2c_suite_id: NullifierH2cSuiteId,
        encryption_binding_suite_id: EncryptionBindingSuiteId,
        proof_manifest: ProofBackendManifest,
    ) -> Self {
        Self {
            domain,
            commitment_suite_id,
            nullifier_h2c_suite_id,
            encryption_binding_suite_id,
            proof_manifest,
        }
    }

    /// Validate that long-lived client configuration and proof manifest agree.
    pub fn validate(&self) -> ClientResult<()> {
        self.proof_manifest
            .validate_common_invariants()
            .map_err(|_| ClientError::InvalidConfig("proof manifest common invariants failed"))?;

        if self.domain.version != self.proof_manifest.protocol_version {
            return Err(ClientError::InvalidConfig(
                "domain protocol version does not match proof manifest",
            ));
        }
        if self.domain.admission_domain_id != self.proof_manifest.admission_domain_id {
            return Err(ClientError::InvalidConfig(
                "admission domain does not match proof manifest",
            ));
        }
        if self.domain.fork_ruleset_id != self.proof_manifest.fork_ruleset_id {
            return Err(ClientError::InvalidConfig(
                "fork ruleset does not match proof manifest",
            ));
        }
        if self.commitment_suite_id != self.proof_manifest.commitment_suite_id {
            return Err(ClientError::InvalidConfig(
                "commitment suite does not match proof manifest",
            ));
        }
        if self.nullifier_h2c_suite_id != self.proof_manifest.nullifier_h2c_suite_id {
            return Err(ClientError::InvalidConfig(
                "nullifier H2C suite does not match proof manifest",
            ));
        }
        if self.encryption_binding_suite_id != self.proof_manifest.encryption_binding_suite_id {
            return Err(ClientError::InvalidConfig(
                "encryption binding suite does not match proof manifest",
            ));
        }

        Ok(())
    }

    /// Whether this config selects a production-admission-supported encryption binding suite.
    pub fn uses_production_encryption_binding(&self) -> bool {
        self.encryption_binding_suite_id.is_admission_supported()
    }
}

#[cfg(test)]
mod tests {
    use ghostpool_primitives::{
        CommitmentSuiteId, DomainBinding, EncryptionBindingSuiteId, NullifierH2cSuiteId,
    };
    use ghostpool_proof_types::ProofBackendManifest;

    use super::ClientConfig;

    #[test]
    fn client_config_validates_manifest_suite_alignment() {
        let manifest = ProofBackendManifest::insecure_fixture();
        let config = ClientConfig::new(
            DomainBinding::local(),
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            EncryptionBindingSuiteId::default(),
            manifest,
        );

        config.validate().unwrap();
        assert!(!config.uses_production_encryption_binding());
    }

    #[test]
    fn client_config_rejects_encryption_binding_suite_mismatch() {
        let mut manifest = ProofBackendManifest::insecure_fixture();
        manifest.encryption_binding_suite_id =
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1();
        let config = ClientConfig::new(
            DomainBinding::local(),
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            EncryptionBindingSuiteId::default(),
            manifest,
        );

        assert!(config.validate().is_err());
    }
}
