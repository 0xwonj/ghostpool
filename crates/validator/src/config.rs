//! Node configuration with TOML loading and CLI overrides.

use std::net::SocketAddr;
use std::path::Path;

use ghostpool_mempool::PoolConfig;
use ghostpool_primitives::DomainBinding;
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
}

/// Domain-binding configuration (serializable wrapper).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainConfig {
    /// EVM chain ID.
    #[serde(default = "default_chain_id")]
    pub chain_id: u64,
}

fn default_chain_id() -> u64 {
    31337
}

impl Default for DomainConfig {
    fn default() -> Self {
        Self {
            chain_id: default_chain_id(),
        }
    }
}

impl DomainConfig {
    /// Convert to the cryptographic DomainBinding.
    pub fn to_binding(&self) -> DomainBinding {
        DomainBinding::new(self.chain_id)
    }
}

/// RPC server configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcConfig {
    /// Listen address for the RPC server.
    #[serde(default = "default_listen_addr")]
    pub listen_addr: SocketAddr,

    /// Maximum concurrent connections.
    #[serde(default = "default_max_connections")]
    pub max_connections: usize,
}

fn default_listen_addr() -> SocketAddr {
    "127.0.0.1:8550".parse().expect("valid default addr")
}

fn default_max_connections() -> usize {
    100
}

impl Default for RpcConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            max_connections: default_max_connections(),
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
    pub fn load(path: Option<&Path>) -> eyre::Result<Self> {
        // 1. Explicit path
        if let Some(p) = path {
            let content = std::fs::read_to_string(p)
                .map_err(|e| eyre::eyre!("failed to read config at {}: {e}", p.display()))?;
            let config: Self = toml::from_str(&content)
                .map_err(|e| eyre::eyre!("failed to parse config at {}: {e}", p.display()))?;
            return Ok(config);
        }

        // 2. ./ghostpool.toml
        if let Ok(content) = std::fs::read_to_string(LOCAL_CONFIG)
            && let Ok(config) = toml::from_str(&content)
        {
            return Ok(config);
        }

        // 3. ~/.config/ghostpool/config.toml
        if let Some(home) = dirs_home(USER_CONFIG)
            && let Ok(content) = std::fs::read_to_string(&home)
            && let Ok(config) = toml::from_str(&content)
        {
            return Ok(config);
        }

        // 4. Defaults
        Ok(Self::default())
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
    pub fn save(&self, path: &Path) -> eyre::Result<()> {
        let content = toml::to_string_pretty(self)
            .map_err(|e| eyre::eyre!("failed to serialize config: {e}"))?;
        std::fs::write(path, content)
            .map_err(|e| eyre::eyre!("failed to write config to {}: {e}", path.display()))?;
        Ok(())
    }

    /// Get the DomainBinding for this configuration.
    pub fn domain_binding(&self) -> DomainBinding {
        self.domain.to_binding()
    }

    /// Configuration for local development.
    pub fn local() -> Self {
        Self {
            domain: DomainConfig { chain_id: 31337 },
            pool: PoolConfig::default(),
            rpc: RpcConfig::default(),
        }
    }

    /// Configuration for Ethereum mainnet.
    pub fn mainnet() -> Self {
        Self {
            domain: DomainConfig { chain_id: 1 },
            pool: PoolConfig::default(),
            rpc: RpcConfig::default(),
        }
    }

    /// Validate all sub-configs.
    pub fn validate(&self) -> crate::Result<()> {
        self.pool.validate().map_err(Error::from)?;
        if self.rpc.max_connections == 0 {
            return Err(Error::Config("max_connections must be > 0".into()));
        }
        Ok(())
    }
}

impl Default for NodeConfig {
    fn default() -> Self {
        Self::local()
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
    use tempfile::NamedTempFile;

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
    }

    #[test]
    fn mainnet_config() {
        let cfg = NodeConfig::mainnet();
        assert_eq!(cfg.domain.chain_id, 1);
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
max_confirmed_size = 50000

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
    fn load_defaults_when_no_file() {
        let cfg = NodeConfig::load(None).unwrap();
        assert_eq!(cfg.domain.chain_id, 31337);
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
    }

    #[test]
    fn zero_max_connections_rejected() {
        let mut cfg = NodeConfig::default();
        cfg.rpc.max_connections = 0;
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn save_and_reload() {
        let cfg = NodeConfig {
            domain: DomainConfig { chain_id: 999 },
            pool: PoolConfig::default(),
            rpc: RpcConfig {
                listen_addr: "127.0.0.1:9999".parse().unwrap(),
                max_connections: 42,
            },
        };

        let tmp = NamedTempFile::new().unwrap();
        cfg.save(tmp.path()).unwrap();

        let loaded = NodeConfig::load(Some(tmp.path())).unwrap();
        assert_eq!(loaded.domain.chain_id, 999);
        assert_eq!(loaded.rpc.listen_addr.port(), 9999);
        assert_eq!(loaded.rpc.max_connections, 42);
    }
}
