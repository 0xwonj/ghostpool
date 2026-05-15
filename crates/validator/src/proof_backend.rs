//! Proof backend construction for validator startup.

use std::sync::Arc;

#[cfg(any(feature = "verifier-sp1", feature = "verifier-risc0"))]
use ghostpool_proof_types::ProofBackendManifest;
use ghostpool_verifier::LeafVerifier;
#[cfg(any(feature = "verifier-sp1", feature = "verifier-risc0"))]
use ghostpool_verifier::VerifyError;

use crate::config::{ProofBackendKind, ProofConfig};
use crate::error::Error;

/// Build the configured proof verifier, failing closed for unavailable backends.
pub fn build_leaf_verifier(config: &ProofConfig) -> crate::Result<Arc<dyn LeafVerifier>> {
    match config.backend {
        ProofBackendKind::Fixture => build_fixture_verifier(),
        ProofBackendKind::Sp1 => build_sp1_backend(config),
        ProofBackendKind::Risc0 => build_risc0_backend(config),
    }
}

fn build_sp1_backend(config: &ProofConfig) -> crate::Result<Arc<dyn LeafVerifier>> {
    #[cfg(feature = "verifier-sp1")]
    {
        let manifest = load_required_manifest(config, "SP1")?;
        let verifier = ghostpool_verifier_backends::Sp1Verifier::from_manifest(manifest)
            .map_err(verify_error_to_config)?;
        Ok(Arc::new(verifier))
    }

    #[cfg(not(feature = "verifier-sp1"))]
    {
        let _ = config;
        Err(Error::ProofBackendUnavailable {
            backend: "SP1",
            feature: "verifier-sp1",
        })
    }
}

fn build_risc0_backend(config: &ProofConfig) -> crate::Result<Arc<dyn LeafVerifier>> {
    #[cfg(feature = "verifier-risc0")]
    {
        let manifest = load_required_manifest(config, "RISC Zero")?;
        let verifier = ghostpool_verifier_backends::Risc0Verifier::from_manifest(manifest)
            .map_err(verify_error_to_config)?;
        Ok(Arc::new(verifier))
    }

    #[cfg(not(feature = "verifier-risc0"))]
    {
        let _ = config;
        Err(Error::ProofBackendUnavailable {
            backend: "RISC Zero",
            feature: "verifier-risc0",
        })
    }
}

#[cfg(any(feature = "verifier-sp1", feature = "verifier-risc0"))]
fn load_required_manifest(
    config: &ProofConfig,
    backend_name: &'static str,
) -> crate::Result<ProofBackendManifest> {
    let Some(path) = config.manifest_path.as_ref() else {
        return Err(Error::MissingProofManifestPath {
            backend: backend_name,
        });
    };

    let content = std::fs::read_to_string(path).map_err(|source| Error::ProofManifestRead {
        path: path.clone(),
        source,
    })?;
    match path.extension().and_then(|ext| ext.to_str()) {
        Some("json") => {
            serde_json::from_str(&content).map_err(|source| Error::ProofManifestJsonParse {
                path: path.clone(),
                source,
            })
        }
        Some("toml") => toml::from_str(&content).map_err(|source| Error::ProofManifestTomlParse {
            path: path.clone(),
            source,
        }),
        _ => Err(Error::UnsupportedProofManifestExtension { path: path.clone() }),
    }
}

#[cfg(any(feature = "verifier-sp1", feature = "verifier-risc0"))]
fn verify_error_to_config(err: VerifyError) -> Error {
    Error::InvalidProofBackendManifest { source: err }
}

fn build_fixture_verifier() -> crate::Result<Arc<dyn LeafVerifier>> {
    #[cfg(feature = "mock")]
    {
        Ok(Arc::new(
            ghostpool_verifier_backends::InsecureFixtureVerifier::new(),
        ))
    }

    #[cfg(not(feature = "mock"))]
    {
        Err(Error::ProofBackendUnavailable {
            backend: "fixture",
            feature: "mock",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_backend_fails_closed_until_sp1_is_available() {
        let config = ProofConfig::default();
        let Err(err) = build_leaf_verifier(&config) else {
            panic!("default backend unexpectedly built");
        };
        assert!(matches!(
            err,
            Error::ProofBackendUnavailable {
                backend: "SP1",
                feature: "verifier-sp1",
            } | Error::MissingProofManifestPath { backend: "SP1" }
        ));
    }

    #[test]
    #[cfg(not(feature = "mock"))]
    fn fixture_backend_fails_closed_without_mock_feature() {
        let config = ProofConfig {
            backend: ProofBackendKind::Fixture,
            manifest_path: None,
        };
        let Err(err) = build_leaf_verifier(&config) else {
            panic!("fixture backend unexpectedly built without mock feature");
        };
        assert!(matches!(
            err,
            Error::ProofBackendUnavailable {
                backend: "fixture",
                feature: "mock",
            }
        ));
    }

    #[test]
    #[cfg(feature = "mock")]
    fn fixture_backend_builds_with_mock_feature() {
        let config = ProofConfig::local_fixture();
        build_leaf_verifier(&config).unwrap();
    }

    #[test]
    #[cfg(feature = "verifier-sp1")]
    fn sp1_backend_requires_manifest_path() {
        let config = ProofConfig {
            backend: ProofBackendKind::Sp1,
            manifest_path: None,
        };
        let Err(err) = build_leaf_verifier(&config) else {
            panic!("SP1 backend unexpectedly built without manifest");
        };
        assert!(matches!(
            err,
            Error::MissingProofManifestPath { backend: "SP1" }
        ));
    }

    #[test]
    #[cfg(feature = "verifier-sp1")]
    fn sp1_backend_preserves_manifest_read_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("missing.json");

        let config = ProofConfig {
            backend: ProofBackendKind::Sp1,
            manifest_path: Some(path.clone()),
        };
        let Err(err) = build_leaf_verifier(&config) else {
            panic!("SP1 backend unexpectedly built with missing manifest");
        };
        match err {
            Error::ProofManifestRead { path: got, source } => {
                assert_eq!(got, path);
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    #[cfg(feature = "verifier-sp1")]
    fn sp1_backend_rejects_unsupported_manifest_extension() {
        let tmp = tempfile::Builder::new().suffix(".txt").tempfile().unwrap();
        std::fs::write(tmp.path(), "{}").unwrap();

        let config = ProofConfig {
            backend: ProofBackendKind::Sp1,
            manifest_path: Some(tmp.path().to_path_buf()),
        };
        let Err(err) = build_leaf_verifier(&config) else {
            panic!("SP1 backend unexpectedly accepted unsupported manifest extension");
        };
        assert!(matches!(
            err,
            Error::UnsupportedProofManifestExtension { path } if path == tmp.path()
        ));
    }

    #[test]
    #[cfg(feature = "verifier-sp1")]
    fn sp1_backend_preserves_json_manifest_parse_error() {
        let tmp = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
        std::fs::write(tmp.path(), "{").unwrap();

        let config = ProofConfig {
            backend: ProofBackendKind::Sp1,
            manifest_path: Some(tmp.path().to_path_buf()),
        };
        let Err(err) = build_leaf_verifier(&config) else {
            panic!("SP1 backend unexpectedly accepted invalid JSON manifest");
        };
        assert!(matches!(
            err,
            Error::ProofManifestJsonParse { path, .. } if path == tmp.path()
        ));
    }

    #[test]
    #[cfg(feature = "verifier-sp1")]
    fn sp1_backend_preserves_toml_manifest_parse_error() {
        let tmp = tempfile::Builder::new().suffix(".toml").tempfile().unwrap();
        std::fs::write(tmp.path(), "schema_version = [").unwrap();

        let config = ProofConfig {
            backend: ProofBackendKind::Sp1,
            manifest_path: Some(tmp.path().to_path_buf()),
        };
        let Err(err) = build_leaf_verifier(&config) else {
            panic!("SP1 backend unexpectedly accepted invalid TOML manifest");
        };
        assert!(matches!(
            err,
            Error::ProofManifestTomlParse { path, .. } if path == tmp.path()
        ));
    }

    #[test]
    #[cfg(feature = "verifier-sp1")]
    fn sp1_backend_rejects_wrong_manifest_kind() {
        let tmp = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
        std::fs::write(
            tmp.path(),
            serde_json::to_string(&ProofBackendManifest::insecure_fixture()).unwrap(),
        )
        .unwrap();

        let config = ProofConfig {
            backend: ProofBackendKind::Sp1,
            manifest_path: Some(tmp.path().to_path_buf()),
        };
        let Err(err) = build_leaf_verifier(&config) else {
            panic!("SP1 backend unexpectedly accepted a fixture manifest");
        };
        assert!(matches!(
            err,
            Error::InvalidProofBackendManifest {
                source: VerifyError::ManifestMismatch(_),
            }
        ));
    }

    #[test]
    #[cfg(feature = "verifier-sp1")]
    fn sp1_backend_accepts_sp1_admission_manifest_json_shape() {
        use alloy_primitives::B256;
        use bytes::Bytes;
        use ghostpool_primitives::{
            DEFAULT_ADMISSION_DOMAIN_ID, DEFAULT_FORK_RULESET_ID, EncryptionBindingSuiteId,
        };
        use ghostpool_proof_types::ProofMode;

        // Synthetic artifact hashes exercise JSON loading and verifier
        // construction only. This is not valid-proof evidence.
        let manifest = ghostpool_verifier_backends::sp1_production_admission_manifest_for_domain(
            ProofMode::Sp1Plonk,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            DEFAULT_ADMISSION_DOMAIN_ID,
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        )
        .unwrap();
        let tmp = tempfile::Builder::new().suffix(".json").tempfile().unwrap();
        std::fs::write(tmp.path(), serde_json::to_string(&manifest).unwrap()).unwrap();

        let config = ProofConfig {
            backend: ProofBackendKind::Sp1,
            manifest_path: Some(tmp.path().to_path_buf()),
        };
        let verifier = build_leaf_verifier(&config).unwrap();

        assert_eq!(
            verifier.manifest().manifest_hash(),
            manifest.manifest_hash()
        );
        assert!(verifier.manifest().security.admission_eligible);
        assert!(
            verifier
                .manifest()
                .encryption_binding_suite_id
                .is_admission_supported()
        );
    }
}
