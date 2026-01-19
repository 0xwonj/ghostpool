//! Configuration for GhostPool.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

/// Main configuration for GhostPool node.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GhostPoolConfig {
    /// Pool configuration
    pub pool: PoolConfig,

    /// State bridge configuration
    pub state: StateConfig,

    /// Network configuration
    pub network: NetworkConfig,

    /// Aggregator configuration
    pub aggregator: AggregatorConfig,

    /// Metrics configuration
    pub metrics: MetricsConfig,
}

/// Pool-specific configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolConfig {
    /// Maximum number of transactions in the verified pool
    pub max_verified_pool_size: usize,

    /// Maximum number of transactions in the orphan pool
    pub max_orphan_pool_size: usize,

    /// Maximum time a transaction can stay in the orphan pool
    #[serde(with = "humantime_serde")]
    pub orphan_timeout: Duration,

    /// Maximum dependency chain depth allowed
    pub max_dependency_depth: usize,

    /// Minimum occupancy fee percentage (75% = 0.75)
    pub min_occupancy_fee_percent: f64,

    /// Enable strict nullifier checking
    pub strict_nullifier_check: bool,
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_verified_pool_size: 10_000,
            max_orphan_pool_size: 5_000,
            orphan_timeout: Duration::from_secs(300), // 5 minutes
            max_dependency_depth: 16,
            min_occupancy_fee_percent: 0.75,
            strict_nullifier_check: true,
        }
    }
}

/// State bridge configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateConfig {
    /// Path to the reth MDBX database
    pub db_path: PathBuf,

    /// Whether to run in read-only mode
    pub read_only: bool,

    /// State cache size in MB
    pub cache_size_mb: usize,

    /// Block lag tolerance for state freshness
    pub max_block_lag: u64,
}

impl Default for StateConfig {
    fn default() -> Self {
        Self {
            db_path: PathBuf::from("/var/lib/reth/mainnet/db"),
            read_only: true,
            cache_size_mb: 512,
            max_block_lag: 3,
        }
    }
}

/// Network configuration for GhostProtocol.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// Listen address for P2P
    pub listen_addr: String,

    /// Listen port for P2P
    pub listen_port: u16,

    /// Bootstrap nodes
    pub bootnodes: Vec<String>,

    /// Maximum number of peers
    pub max_peers: usize,

    /// Enable discovery
    pub enable_discovery: bool,

    /// GhostProtocol version
    pub protocol_version: u8,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0".to_string(),
            listen_port: 30304,
            bootnodes: vec![],
            max_peers: 50,
            enable_discovery: true,
            protocol_version: 1,
        }
    }
}

/// Aggregator worker configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatorConfig {
    /// Interval between aggregation ticks
    #[serde(with = "humantime_serde")]
    pub tick_interval: Duration,

    /// Minimum transactions required to trigger aggregation
    pub min_batch_size: usize,

    /// Maximum transactions per aggregation batch
    pub max_batch_size: usize,

    /// Number of worker threads for proof verification
    pub verification_workers: usize,

    /// Enable staggered tick mode
    pub staggered_ticks: bool,

    /// Stagger offset in milliseconds
    pub stagger_offset_ms: u64,
}

impl Default for AggregatorConfig {
    fn default() -> Self {
        Self {
            tick_interval: Duration::from_secs(12), // ~1 Ethereum slot
            min_batch_size: 10,
            max_batch_size: 1000,
            verification_workers: 4,
            staggered_ticks: true,
            stagger_offset_ms: 500,
        }
    }
}

/// Metrics and observability configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    /// Enable Prometheus metrics
    pub enabled: bool,

    /// Prometheus metrics listen address
    pub listen_addr: String,

    /// Prometheus metrics listen port
    pub listen_port: u16,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen_addr: "127.0.0.1".to_string(),
            listen_port: 9090,
        }
    }
}

/// Duration serialization helper using humantime format.
mod humantime_serde {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::Duration;

    pub fn serialize<S>(duration: &Duration, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let s = humantime::format_duration(*duration).to_string();
        serializer.serialize_str(&s)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Duration, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        humantime::parse_duration(&s).map_err(serde::de::Error::custom)
    }
}
