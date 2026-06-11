//! Node configuration with TOML loading and CLI overrides.

use std::net::SocketAddr;
use std::path::Path;
use std::path::PathBuf;

use alloy_primitives::B256;
use bytes::Bytes;
use ghostpool_mempool::PoolConfig;
use ghostpool_primitives::{
    AdmissionDomainId, DEFAULT_ADMISSION_DOMAIN_ID, DEFAULT_FORK_RULESET_ID, DomainBinding,
    PROTOCOL_VERSION,
};
use ghostpool_proof_types::ProofBackendManifest;
use serde::{Deserialize, Serialize};

use crate::error::Error;

/// Top-level node configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeConfig {
    /// Domain configuration (chain ID → DomainBinding).
    #[serde(default)]
    pub domain: DomainConfig,

    /// Pool configuration.
    #[serde(default)]
    pub pool: PoolConfig,

    /// RPC server configuration.
    #[serde(default)]
    pub rpc: RpcConfig,

    /// Proof backend configuration.
    #[serde(default)]
    pub proof: ProofConfig,
}

/// Domain-binding configuration (serializable wrapper).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainConfig {
    /// EVM chain ID.
    #[serde(default = "default_chain_id")]
    pub chain_id: u64,

    /// GhostPool protocol version.
    #[serde(default = "default_protocol_version")]
    pub protocol_version: u8,

    /// Admission-domain identifier bound into backend manifests.
    #[serde(default = "default_admission_domain_id")]
    pub admission_domain_id: B256,

    /// Execution fork ruleset identifier bound into backend manifests.
    #[serde(default = "default_fork_ruleset_id")]
    pub fork_ruleset_id: String,
}

fn default_chain_id() -> u64 {
    1
}

fn default_protocol_version() -> u8 {
    PROTOCOL_VERSION
}

fn default_admission_domain_id() -> B256 {
    DEFAULT_ADMISSION_DOMAIN_ID.into_inner()
}

fn default_fork_ruleset_id() -> String {
    String::from_utf8(DEFAULT_FORK_RULESET_ID.to_vec()).expect("fork ruleset id is utf8")
}

impl Default for DomainConfig {
    fn default() -> Self {
        Self {
            chain_id: default_chain_id(),
            protocol_version: default_protocol_version(),
            admission_domain_id: default_admission_domain_id(),
            fork_ruleset_id: default_fork_ruleset_id(),
        }
    }
}

impl DomainConfig {
    /// Convert to the cryptographic DomainBinding.
    pub fn to_binding(&self) -> DomainBinding {
        DomainBinding::with_context(
            self.chain_id,
            self.protocol_version,
            AdmissionDomainId::from_raw(self.admission_domain_id),
            Bytes::copy_from_slice(self.fork_ruleset_id.as_bytes()),
        )
    }
}

/// Proof backend configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProofConfig {
    /// Selected verifier backend.
    #[serde(default)]
    pub backend: ProofBackendKind,

    /// Optional manifest artifact path for non-fixture backends.
    #[serde(default)]
    pub manifest_path: Option<PathBuf>,
}

impl ProofConfig {
    /// Explicit local fixture proof backend.
    pub fn local_fixture() -> Self {
        Self {
            backend: ProofBackendKind::Fixture,
            manifest_path: None,
        }
    }
}

impl Default for ProofConfig {
    fn default() -> Self {
        Self {
            backend: ProofBackendKind::Sp1,
            manifest_path: None,
        }
    }
}

/// Supported proof backend families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ProofBackendKind {
    /// Insecure deterministic local fixture backend.
    Fixture,
    /// Succinct SP1 backend.
    #[default]
    Sp1,
    /// RISC Zero backend.
    Risc0,
}

/// RPC server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcConfig {
    /// Listen address for the RPC server.
    #[serde(default = "default_listen_addr")]
    pub listen_addr: SocketAddr,

    /// Maximum concurrent in-flight RPC requests.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,

    /// Maximum accepted HTTP request body size in bytes.
    ///
    /// Bounds pre-decode work before the envelope size check runs; keep it a
    /// small multiple of the pool's `max_envelope_size`.
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
}

fn default_listen_addr() -> SocketAddr {
    "127.0.0.1:8550".parse().expect("valid default addr")
}

fn default_max_connections() -> usize {
    100
}

fn default_max_body_bytes() -> usize {
    256 * 1024
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            max_connections: default_max_connections(),
            max_body_bytes: default_max_body_bytes(),
        }
    }
}

/// Config search locations (in priority order):
/// 1. Explicit path from CLI
/// 2. `./ghostpool.toml`
/// 3. `~/.config/ghostpool/config.toml`
/// 4. Defaults
const LOCAL_CONFIG: &str = "ghostpool.toml";
const USER_CONFIG: &str = ".config/ghostpool/config.toml";

impl NodeConfig {
    /// Load configuration from file, falling back through search locations.
    ///
    /// Search order: explicit path → `./ghostpool.toml` → `~/.config/ghostpool/config.toml` → defaults.
    pub fn load(path: Option<&Path>) -> crate::Result<Self> {
        // 1. Explicit path
        if let Some(p) = path {
            return Self::load_from_path(p);
        }

        // 2. ./ghostpool.toml
        match Self::load_from_path(Path::new(LOCAL_CONFIG)) {
            Ok(config) => return Ok(config),
            Err(Error::ConfigRead { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        // 3. ~/.config/ghostpool/config.toml
        if let Some(home) = dirs_home(USER_CONFIG) {
            match Self::load_from_path(&home) {
                Ok(config) => return Ok(config),
                Err(Error::ConfigRead { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err),
            }
        }

        // 4. Defaults
        Ok(Self::default())
    }

    fn load_from_path(path: &Path) -> crate::Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|source| Error::ConfigRead {
            path: path.to_path_buf(),
            source,
        })?;
        toml::from_str(&content).map_err(|source| Error::ConfigParse {
            path: path.to_path_buf(),
            source,
        })
    }

    /// Apply CLI overrides to this configuration.
    pub fn merge_cli(&mut self, chain_id: Option<u64>, rpc_addr: Option<SocketAddr>) {
        if let Some(id) = chain_id {
            self.domain.chain_id = id;
        }
        if let Some(addr) = rpc_addr {
            self.rpc.listen_addr = addr;
        }
    }

    /// Save configuration to a TOML file.
    pub fn save(&self, path: &Path) -> crate::Result<()> {
        let content =
            toml::to_string_pretty(self).map_err(|source| Error::ConfigSerialize { source })?;
        std::fs::write(path, content).map_err(|source| Error::ConfigWrite {
            path: path.to_path_buf(),
            source,
        })?;
        Ok(())
    }

    /// Get the DomainBinding for this configuration.
    pub fn domain_binding(&self) -> DomainBinding {
        self.domain.to_binding()
    }

    /// Configuration for local development.
    pub fn local() -> Self {
        Self {
            domain: DomainConfig {
                chain_id: 31337,
                ..Default::default()
            },
            pool: PoolConfig::default().with_insecure_test_backends(),
            rpc: RpcConfig::default(),
            proof: ProofConfig::local_fixture(),
        }
    }

    /// Configuration for Ethereum mainnet.
    pub fn mainnet() -> Self {
        Self {
            domain: DomainConfig::default(),
            pool: PoolConfig::default(),
            rpc: RpcConfig::default(),
            proof: ProofConfig::default(),
        }
    }

    /// Validate all sub-configs.
    pub fn validate(&self) -> crate::Result<()> {
        self.pool.validate().map_err(Error::from)?;
        if self.domain.chain_id == 0 {
            return Err(Error::Config("chain_id must be > 0".into()));
        }
        if self.domain.protocol_version != PROTOCOL_VERSION {
            return Err(Error::Config(format!(
                "unsupported protocol_version: {}",
                self.domain.protocol_version
            )));
        }
        if self.rpc.max_connections == 0 {
            return Err(Error::Config("max_connections must be > 0".into()));
        }
        if self.rpc.max_body_bytes < self.pool.max_envelope_size {
            return Err(Error::Config(
                "max_body_bytes must be at least the pool max_envelope_size".into(),
            ));
        }
        if self.pool.allow_insecure_test_backends && self.domain.chain_id != 31337 {
            return Err(Error::Config(
                "insecure test proof backends are only allowed for local chain_id 31337".into(),
            ));
        }
        Ok(())
    }

    /// Validate that a proof backend manifest matches node-level domain config.
    pub fn validate_proof_manifest(&self, manifest: &ProofBackendManifest) -> crate::Result<()> {
        manifest
            .validate_common_invariants()
            .map_err(|reason| Error::ProofManifestInvariant { reason })?;
        if manifest.protocol_version != self.domain.protocol_version {
            return Err(Error::ProofManifestMismatch {
                field: "protocol_version",
                expected: self.domain.protocol_version.to_string(),
                got: manifest.protocol_version.to_string(),
            });
        }
        if manifest.admission_domain_id.into_inner() != self.domain.admission_domain_id {
            return Err(Error::ProofManifestMismatch {
                field: "admission_domain_id",
                expected: self.domain.admission_domain_id.to_string(),
                got: manifest.admission_domain_id.into_inner().to_string(),
            });
        }
        if manifest.fork_ruleset_id.as_ref() != self.domain.fork_ruleset_id.as_bytes() {
            return Err(Error::ProofManifestMismatch {
                field: "fork_ruleset_id",
                expected: self.domain.fork_ruleset_id.clone(),
                got: String::from_utf8_lossy(&manifest.fork_ruleset_id).into_owned(),
            });
        }
        Ok(())
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self::mainnet()
    }
}

/// Resolve a path relative to the user's home directory.
fn dirs_home(relative: &str) -> Option<std::path::PathBuf> {
    home_dir().map(|h| h.join(relative))
}

/// Get the user's home directory.
fn home_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME").map(std::path::PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::{NamedTempFile, tempdir};

    #[test]
    fn default_config_is_valid() {
        NodeConfig::default().validate().unwrap();
    }

    #[test]
    fn local_config_defaults() {
        let cfg = NodeConfig::local();
        assert_eq!(cfg.domain.chain_id, 31337);
        assert_eq!(cfg.rpc.listen_addr.port(), 8550);
        assert_eq!(cfg.rpc.max_connections, 100);
        assert_eq!(cfg.proof.backend, ProofBackendKind::Fixture);
        assert!(cfg.pool.allow_insecure_test_backends);
    }

    #[test]
    fn mainnet_config() {
        let cfg = NodeConfig::mainnet();
        assert_eq!(cfg.domain.chain_id, 1);
        assert_eq!(cfg.proof.backend, ProofBackendKind::Sp1);
        assert!(!cfg.pool.allow_insecure_test_backends);
    }

    #[test]
    fn toml_roundtrip() {
        let cfg = NodeConfig::local();
        let toml_str = toml::to_string_pretty(&cfg).unwrap();
        let parsed: NodeConfig = toml::from_str(&toml_str).unwrap();

        assert_eq!(parsed.domain.chain_id, cfg.domain.chain_id);
        assert_eq!(parsed.rpc.listen_addr, cfg.rpc.listen_addr);
        assert_eq!(parsed.pool.max_verified_size, cfg.pool.max_verified_size);
    }

    #[test]
    fn load_from_file() {
        let toml_content = r#"
[domain]
chain_id = 42

[pool]
max_verified_size = 2048
max_envelope_size = 65536
block_window = 32
min_price_bump = 15
reorg_horizon_blocks = 96

[rpc]
listen_addr = "0.0.0.0:9000"
max_connections = 50
"#;
        let mut tmp = NamedTempFile::new().unwrap();
        write!(tmp, "{toml_content}").unwrap();

        let cfg = NodeConfig::load(Some(tmp.path())).unwrap();
        assert_eq!(cfg.domain.chain_id, 42);
        assert_eq!(cfg.pool.max_verified_size, 2048);
        assert_eq!(cfg.rpc.listen_addr.port(), 9000);
        assert_eq!(cfg.rpc.max_connections, 50);
    }

    #[test]
    fn load_explicit_missing_file_preserves_io_source() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("missing.toml");

        let err = NodeConfig::load(Some(&path)).unwrap_err();

        match err {
            Error::ConfigRead { path: got, source } => {
                assert_eq!(got, path);
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn load_invalid_toml_preserves_parse_source() {
        let mut tmp = NamedTempFile::new().unwrap();
        write!(tmp, "domain = [").unwrap();

        let err = NodeConfig::load(Some(tmp.path())).unwrap_err();

        match err {
            Error::ConfigParse { path, .. } => assert_eq!(path, tmp.path()),
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn load_defaults_when_no_file() {
        let cfg = NodeConfig::load(None).unwrap();
        assert_eq!(cfg.domain.chain_id, 1);
        assert_eq!(cfg.proof.backend, ProofBackendKind::Sp1);
    }

    #[test]
    fn merge_cli_overrides() {
        let mut cfg = NodeConfig::default();
        let addr: SocketAddr = "0.0.0.0:7777".parse().unwrap();
        cfg.merge_cli(Some(1), Some(addr));

        assert_eq!(cfg.domain.chain_id, 1);
        assert_eq!(cfg.rpc.listen_addr.port(), 7777);
    }

    #[test]
    fn merge_cli_none_preserves() {
        let mut cfg = NodeConfig::local();
        cfg.merge_cli(None, None);
        assert_eq!(cfg.domain.chain_id, 31337);
    }

    #[test]
    fn domain_binding_conversion() {
        let cfg = NodeConfig::mainnet();
        let binding = cfg.domain_binding();
        assert_eq!(binding.chain_id, 1);
        assert_eq!(binding.version, cfg.domain.protocol_version);
        assert_eq!(
            binding.admission_domain_id.into_inner(),
            cfg.domain.admission_domain_id
        );
        assert_eq!(
            binding.fork_ruleset_id.as_ref(),
            cfg.domain.fork_ruleset_id.as_bytes()
        );
    }

    #[test]
    fn zero_max_connections_rejected() {
        let mut cfg = NodeConfig::default();
        cfg.rpc.max_connections = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn insecure_test_backends_rejected_outside_local_chain() {
        let mut cfg = NodeConfig::mainnet();
        cfg.pool = PoolConfig::default().with_insecure_test_backends();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn proof_manifest_domain_mismatch_rejected() {
        let mut cfg = NodeConfig::local();
        cfg.domain.admission_domain_id = B256::repeat_byte(0x99);
        let manifest = ProofBackendManifest::insecure_fixture();
        let err = cfg.validate_proof_manifest(&manifest).unwrap_err();
        assert!(matches!(
            err,
            Error::ProofManifestMismatch {
                field: "admission_domain_id",
                ..
            }
        ));
    }

    #[test]
    fn local_config_accepts_fixture_manifest_domain() {
        let cfg = NodeConfig::local();
        cfg.validate_proof_manifest(&ProofBackendManifest::insecure_fixture())
            .unwrap();
    }

    #[test]
    #[cfg(feature = "verifier-sp1")]
    fn mainnet_config_accepts_domain_matched_sp1_manifest_shape() {
        use bytes::Bytes;
        use ghostpool_primitives::EncryptionBindingSuiteId;
        use ghostpool_proof_types::ProofMode;

        let cfg = NodeConfig::mainnet();
        // Synthetic artifact hashes exercise domain/config policy only. This
        // is not valid-proof or generated-artifact evidence.
        let manifest = ghostpool_verifier_backends::sp1_production_admission_manifest_for_domain(
            ProofMode::Sp1Plonk,
            B256::repeat_byte(0x11),
            B256::repeat_byte(0x22),
            Bytes::copy_from_slice(cfg.domain.fork_ruleset_id.as_bytes()),
            AdmissionDomainId::from_raw(cfg.domain.admission_domain_id),
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        )
        .unwrap();

        cfg.validate_proof_manifest(&manifest).unwrap();
        cfg.pool.validate_proof_backend(&manifest).unwrap();
    }

    #[test]
    fn save_and_reload() {
        let cfg = NodeConfig {
            domain: DomainConfig {
                chain_id: 999,
                ..Default::default()
            },
            pool: PoolConfig::default(),
            rpc: RpcConfig {
                listen_addr: "127.0.0.1:9999".parse().unwrap(),
                max_connections: 42,
                ..RpcConfig::default()
            },
            proof: ProofConfig::default(),
        };

        let tmp = NamedTempFile::new().unwrap();
        cfg.save(tmp.path()).unwrap();

        let loaded = NodeConfig::load(Some(tmp.path())).unwrap();
        assert_eq!(loaded.domain.chain_id, 999);
        assert_eq!(loaded.rpc.listen_addr.port(), 9999);
        assert_eq!(loaded.rpc.max_connections, 42);
    }

    #[test]
    fn save_to_missing_parent_preserves_write_source() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("missing").join("config.toml");

        let err = NodeConfig::default().save(&path).unwrap_err();

        match err {
            Error::ConfigWrite { path: got, source } => {
                assert_eq!(got, path);
                assert_eq!(source.kind(), std::io::ErrorKind::NotFound);
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }
}
