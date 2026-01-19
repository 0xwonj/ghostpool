//! GhostPool - A standalone, DoS-resistant, private mempool.
//!
//! This binary provides a complete implementation of an encrypted mempool
//! using Reth crates for Ethereum infrastructure and custom ZKP verification.

use ghostpool::{
    Result,
    aggregator::{AggregatorHandle, AggregatorWorker},
    config::GhostPoolConfig,
    network::NetworkManager,
    pool::GhostPool,
    state::StateBridge,
};

use clap::Parser;
use eyre::WrapErr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::signal;
use tracing::{error, info};
use tracing_subscriber::{EnvFilter, fmt, prelude::*};

/// GhostPool - Private Encrypted Mempool
#[derive(Parser, Debug)]
#[command(name = "ghostpool")]
#[command(author, version, about, long_about = None)]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Path to Reth database
    #[arg(long, value_name = "PATH")]
    db_path: Option<PathBuf>,

    /// Listen address for P2P
    #[arg(long, default_value = "0.0.0.0")]
    listen_addr: String,

    /// Listen port for P2P
    #[arg(long, default_value = "30304")]
    listen_port: u16,

    /// Enable metrics server
    #[arg(long)]
    metrics: bool,

    /// Metrics listen port
    #[arg(long, default_value = "9090")]
    metrics_port: u16,

    /// Log level (trace, debug, info, warn, error)
    #[arg(long, default_value = "info")]
    log_level: String,

    /// Run in development mode with mock state
    #[arg(long)]
    dev: bool,
}

/// Application state holding all components.
struct GhostPoolApp {
    config: GhostPoolConfig,
    pool: Arc<GhostPool>,
    network: Arc<NetworkManager>,
    aggregator_handle: AggregatorHandle,
    state_bridge: Option<Arc<StateBridge>>,
}

impl GhostPoolApp {
    /// Create a new GhostPool application.
    async fn new(config: GhostPoolConfig, dev_mode: bool) -> Result<Self> {
        info!("Initializing GhostPool...");

        // Initialize the pool
        let pool = Arc::new(GhostPool::new(config.pool.clone()));
        info!(
            "Pool initialized with capacity: {}",
            config.pool.max_verified_pool_size
        );

        // Initialize state bridge (optional in dev mode)
        let state_bridge = if !dev_mode {
            match StateBridge::new(config.state.clone()) {
                Ok(bridge) => {
                    info!(
                        "State bridge connected to: {}",
                        config.state.db_path.display()
                    );
                    Some(Arc::new(bridge))
                }
                Err(e) => {
                    error!("Failed to initialize state bridge: {}", e);
                    None
                }
            }
        } else {
            info!("Running in dev mode - state bridge disabled");
            None
        };

        // Initialize network
        let (network, _protocol_events) = NetworkManager::new(config.network.clone());
        let network = Arc::new(network);
        info!(
            "Network initialized on {}:{}",
            config.network.listen_addr, config.network.listen_port
        );

        // Initialize aggregator
        let (worker, handle) =
            AggregatorWorker::new(config.aggregator.clone(), pool.clone(), network.clone());

        // Spawn aggregator worker
        tokio::spawn(worker.run());
        info!("Aggregator worker started");

        Ok(Self {
            config,
            pool,
            network,
            aggregator_handle: handle,
            state_bridge,
        })
    }

    /// Run the application.
    async fn run(&self) -> Result<()> {
        info!("GhostPool is running");

        // Subscribe to pool events
        let mut pool_events = self.pool.take_event_receiver();

        // Subscribe to aggregator events
        let mut agg_events = self.aggregator_handle.subscribe();

        // Subscribe to network events
        let mut net_events = self.network.subscribe();

        loop {
            tokio::select! {
                // Handle pool events
                Some(event) = async {
                    if let Some(ref mut rx) = pool_events {
                        rx.recv().await
                    } else {
                        std::future::pending::<Option<ghostpool::pool::PoolEvent>>().await
                    }
                } => {
                    match event {
                        ghostpool::pool::PoolEvent::TransactionVerified(tx_id) => {
                            info!(tx_id = %tx_id, "Transaction verified");
                        }
                        ghostpool::pool::PoolEvent::OrphanPromoted(tx_id) => {
                            info!(tx_id = %tx_id, "Orphan promoted");
                        }
                        ghostpool::pool::PoolEvent::CapacityWarning { current, max } => {
                            tracing::warn!(current, max, "Pool capacity warning");
                        }
                        _ => {}
                    }
                }

                // Handle aggregator events
                Ok(event) = agg_events.recv() => {
                    match event {
                        ghostpool::aggregator::AggregatorEvent::TickCompleted { tx_count, duration_ms, .. } => {
                            info!(tx_count, duration_ms, "Aggregation tick completed");
                        }
                        ghostpool::aggregator::AggregatorEvent::TickFailed { error, .. } => {
                            error!(error, "Aggregation tick failed");
                        }
                        _ => {}
                    }
                }

                // Handle network events
                Ok(event) = net_events.recv() => {
                    match event {
                        ghostpool::network::NetworkEvent::PeerConnected(peer) => {
                            info!(peer = %peer, "Peer connected");
                        }
                        ghostpool::network::NetworkEvent::PeerDisconnected(peer) => {
                            info!(peer = %peer, "Peer disconnected");
                        }
                        ghostpool::network::NetworkEvent::TransactionReceived { peer, tx } => {
                            info!(peer = %peer, tx_id = %tx.id, "Transaction received");
                        }
                        _ => {}
                    }
                }

                // Handle shutdown signal
                _ = signal::ctrl_c() => {
                    info!("Shutdown signal received");
                    break;
                }
            }
        }

        self.shutdown().await
    }

    /// Gracefully shutdown the application.
    async fn shutdown(&self) -> Result<()> {
        info!("Shutting down GhostPool...");

        // Stop aggregator
        if let Err(e) = self.aggregator_handle.shutdown() {
            error!("Failed to shutdown aggregator: {}", e);
        }

        // Print final stats
        let pool_stats = self.pool.stats();
        let agg_stats = self.aggregator_handle.stats();

        info!(
            verified_txs = pool_stats.verified_count,
            orphan_txs = pool_stats.orphan_count,
            nullifiers = pool_stats.nullifier_count,
            "Final pool stats"
        );

        info!(
            ticks_completed = agg_stats.ticks_completed,
            total_aggregated = agg_stats.total_tx_aggregated,
            proofs_generated = agg_stats.total_proofs_generated,
            "Final aggregator stats"
        );

        info!("GhostPool shutdown complete");
        Ok(())
    }
}

fn setup_logging(log_level: &str) -> eyre::Result<()> {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(log_level))
        .wrap_err("Failed to parse log level")?;

    tracing_subscriber::registry()
        .with(fmt::layer().with_target(true).with_thread_ids(true))
        .with(filter)
        .init();

    Ok(())
}

fn load_config(cli: &Cli) -> eyre::Result<GhostPoolConfig> {
    let mut config = if let Some(ref path) = cli.config {
        let content = std::fs::read_to_string(path)
            .wrap_err_with(|| format!("Failed to read config file: {}", path.display()))?;
        toml::from_str(&content).wrap_err("Failed to parse config file")?
    } else {
        GhostPoolConfig::default()
    };

    // Override with CLI arguments
    if let Some(ref db_path) = cli.db_path {
        config.state.db_path = db_path.clone();
    }

    config.network.listen_addr = cli.listen_addr.clone();
    config.network.listen_port = cli.listen_port;
    config.metrics.enabled = cli.metrics;
    config.metrics.listen_port = cli.metrics_port;

    Ok(config)
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    // Install color-eyre for better error reporting
    color_eyre::install()?;

    // Parse CLI arguments
    let cli = Cli::parse();

    // Setup logging
    setup_logging(&cli.log_level)?;

    // Print banner
    println!(
        r#"
   _____ _               _   _____            _
  / ____| |             | | |  __ \          | |
 | |  __| |__   ___  ___| |_| |__) |__   ___ | |
 | | |_ | '_ \ / _ \/ __| __|  ___/ _ \ / _ \| |
 | |__| | | | | (_) \__ \ |_| |  | (_) | (_) | |
  \_____|_| |_|\___/|___/\__|_|   \___/ \___/|_|

  Private Encrypted Mempool - v{}
"#,
        env!("CARGO_PKG_VERSION")
    );

    // Load configuration
    let config = load_config(&cli)?;

    info!(
        dev_mode = cli.dev,
        config_file = ?cli.config,
        "Starting GhostPool"
    );

    // Create and run application
    let app = GhostPoolApp::new(config, cli.dev).await?;
    app.run().await?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parsing() {
        let cli = Cli::parse_from(["ghostpool", "--dev", "--listen-port", "30305"]);
        assert!(cli.dev);
        assert_eq!(cli.listen_port, 30305);
    }

    #[test]
    fn test_default_config() {
        let config = GhostPoolConfig::default();
        assert_eq!(config.pool.max_verified_pool_size, 10_000);
        assert_eq!(config.network.listen_port, 30304);
    }
}
