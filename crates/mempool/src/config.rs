//! Pool configuration.

use serde::{Deserialize, Serialize};

use ghostpool_proof_types::ProofBackendManifest;

/// Configuration for the transaction pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolConfig {
    /// Maximum number of transactions in the verified pool.
    pub max_verified_size: usize,

    /// Maximum envelope size in bytes.
    pub max_envelope_size: usize,

    /// Block window for anchor freshness (how many blocks back is acceptable).
    pub block_window: u64,

    /// Minimum price bump percentage for replacement (e.g. 10 = 10%).
    pub min_price_bump: u64,

    /// Reorg horizon, in blocks, for retaining confirmed nullifiers.
    pub reorg_horizon_blocks: u64,

    /// Allow insecure fixture/dev proof backends for tests and local demos.
    #[serde(default)]
    pub allow_insecure_test_backends: bool,

    /// Require production-admissible backends to be zero-knowledge proof systems.
    #[serde(default = "default_require_zero_knowledge")]
    pub require_zero_knowledge: bool,

    /// Allow verifier paths that expose private witness material to validators.
    #[serde(default)]
    pub allow_private_witness_to_validator: bool,
}

impl PoolConfig {
    /// Validate configuration values.
    pub fn validate(&self) -> crate::Result<()> {
        if self.max_verified_size == 0 {
            return Err(crate::Error::InvalidConfig(
                "max_verified_size must be > 0".into(),
            ));
        }
        if self.max_envelope_size == 0 {
            return Err(crate::Error::InvalidConfig(
                "max_envelope_size must be > 0".into(),
            ));
        }
        if self.block_window == 0 {
            return Err(crate::Error::InvalidConfig(
                "block_window must be > 0".into(),
            ));
        }
        if self.reorg_horizon_blocks == 0 {
            return Err(crate::Error::InvalidConfig(
                "reorg_horizon_blocks must be > 0".into(),
            ));
        }
        // A zero bump lets a slot owner replace an entry at an identical fee,
        // degenerating replacement into free churn (each replacement still
        // costs a full leaf-proof verification and resets opening progress).
        if self.min_price_bump == 0 {
            return Err(crate::Error::InvalidConfig(
                "min_price_bump must be > 0".into(),
            ));
        }
        Ok(())
    }

    /// Configuration for tests and local demos that intentionally use fixtures.
    pub fn with_insecure_test_backends(mut self) -> Self {
        self.allow_insecure_test_backends = true;
        self.require_zero_knowledge = false;
        self.allow_private_witness_to_validator = true;
        self
    }

    /// Validate the configured proof backend manifest against runtime policy.
    pub fn validate_proof_backend(&self, manifest: &ProofBackendManifest) -> crate::Result<()> {
        manifest
            .validate_common_invariants()
            .map_err(|err| crate::Error::InvalidConfig(format!("invalid proof manifest: {err}")))?;

        if self.allow_insecure_test_backends {
            return Ok(());
        }

        if manifest.is_known_non_production_backend() {
            return Err(crate::Error::InvalidConfig(format!(
                "proof backend {:?}/{:?} is fixture, reference, or dev-only",
                manifest.backend_kind, manifest.proof_mode
            )));
        }
        if !manifest.security.admission_eligible {
            return Err(crate::Error::InvalidConfig(format!(
                "proof backend {:?}/{:?} is not admission eligible",
                manifest.backend_kind, manifest.proof_mode
            )));
        }
        if self.require_zero_knowledge && !manifest.security.zero_knowledge {
            return Err(crate::Error::InvalidConfig(format!(
                "proof backend {:?}/{:?} is not zero-knowledge",
                manifest.backend_kind, manifest.proof_mode
            )));
        }
        if manifest.security.private_witness_to_validator
            && !self.allow_private_witness_to_validator
        {
            return Err(crate::Error::InvalidConfig(format!(
                "proof backend {:?}/{:?} exposes private witness material to validators",
                manifest.backend_kind, manifest.proof_mode
            )));
        }
        if !manifest.security.dev_or_fake_modes_disabled {
            return Err(crate::Error::InvalidConfig(format!(
                "proof backend {:?}/{:?} has dev or fake modes enabled",
                manifest.backend_kind, manifest.proof_mode
            )));
        }

        Ok(())
    }
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_verified_size: 4096,
            max_envelope_size: 131_072, // 128 KB
            block_window: 64,
            min_price_bump: 10, // 10%
            reorg_horizon_blocks: 64,
            allow_insecure_test_backends: false,
            require_zero_knowledge: true,
            allow_private_witness_to_validator: false,
        }
    }
}

fn default_require_zero_knowledge() -> bool {
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use bytes::Bytes;
    use ghostpool_primitives::{
        DEFAULT_ADMISSION_DOMAIN_ID, DEFAULT_FORK_RULESET_ID, EncryptionBindingSuiteId,
    };
    use ghostpool_proof_types::ProofMode;

    fn synthetic_sp1_admission_manifest() -> ProofBackendManifest {
        // Synthetic artifact hashes exercise config policy only. This is not
        // valid-proof or generated-artifact evidence.
        ghostpool_verifier_backends::sp1_production_admission_manifest_for_domain(
            ProofMode::Sp1Plonk,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            DEFAULT_ADMISSION_DOMAIN_ID,
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        )
        .unwrap()
    }

    #[test]
    fn default_config_is_valid() {
        PoolConfig::default().validate().unwrap();
    }

    #[test]
    fn production_config_rejects_fixture_manifest() {
        let manifest = ProofBackendManifest::insecure_fixture();
        assert!(
            PoolConfig::default()
                .validate_proof_backend(&manifest)
                .is_err()
        );
    }

    #[test]
    fn production_config_accepts_sp1_admission_manifest_shape() {
        PoolConfig::default()
            .validate_proof_backend(&synthetic_sp1_admission_manifest())
            .unwrap();
    }

    #[test]
    fn production_config_rejects_non_admission_sp1_manifest() {
        let mut manifest = synthetic_sp1_admission_manifest();
        manifest.security.admission_eligible = false;

        assert!(
            PoolConfig::default()
                .validate_proof_backend(&manifest)
                .is_err()
        );
    }

    #[test]
    fn production_config_rejects_sp1_manifest_with_remote_witness_disclosure() {
        let mut manifest = synthetic_sp1_admission_manifest();
        manifest.security.private_witness_to_validator = true;

        assert!(
            PoolConfig::default()
                .validate_proof_backend(&manifest)
                .is_err()
        );
    }

    #[test]
    fn production_config_rejects_compressed_manifest_even_if_flagged_admission_eligible() {
        // A compressed preflight manifest is a known non-production backend. Even
        // if its admission_eligible flag is forced true (manifest confusion), the
        // pool must reject it because the proof mode is Sp1Compressed.
        let mut manifest =
            ghostpool_verifier_backends::sp1_production_preflight_manifest_for_domain(
                ProofMode::Sp1Compressed,
                B256::repeat_byte(0x11),
                B256::repeat_byte(0x22),
                Bytes::from_static(DEFAULT_FORK_RULESET_ID),
                DEFAULT_ADMISSION_DOMAIN_ID,
                EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
            )
            .unwrap();
        manifest.security.admission_eligible = true;
        assert!(manifest.is_known_non_production_backend());

        assert!(
            PoolConfig::default()
                .validate_proof_backend(&manifest)
                .is_err()
        );
    }

    #[test]
    fn insecure_test_config_accepts_fixture_manifest() {
        let manifest = ProofBackendManifest::insecure_fixture();
        PoolConfig::default()
            .with_insecure_test_backends()
            .validate_proof_backend(&manifest)
            .unwrap();
    }

    #[test]
    fn zero_pool_size_rejected() {
        let cfg = PoolConfig {
            max_verified_size: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn zero_envelope_size_rejected() {
        let cfg = PoolConfig {
            max_envelope_size: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn zero_window_rejected() {
        let cfg = PoolConfig {
            block_window: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn zero_reorg_horizon_rejected() {
        let cfg = PoolConfig {
            reorg_horizon_blocks: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }
}
