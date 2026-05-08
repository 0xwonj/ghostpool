//! ghostpool — validator node binary.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;
use ghostpool_chain::MockChainProvider;
use ghostpool_proof::StubBackend;
use ghostpool_validator::{Node, NodeConfig};
use tokio_util::sync::CancellationToken;
use tracing::info;

#[derive(Parser)]
#[command(name = "ghostpool", about = "GhostPool validator node")]
struct Cli {
    /// Path to configuration file.
    #[arg(long, short)]
    config: Option<PathBuf>,

    /// Chain ID for domain binding (overrides config file).
    #[arg(long)]
    chain_id: Option<u64>,

    /// RPC listen address (overrides config file).
    #[arg(long)]
    rpc_addr: Option<SocketAddr>,

    /// Initial chain height (mock provider).
    #[arg(long, default_value = "100")]
    initial_height: u64,
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    color_eyre::install()?;
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();

    let mut config = NodeConfig::load(cli.config.as_deref())?;
    config.merge_cli(cli.chain_id, cli.rpc_addr);
    config.validate()?;

    info!(
        chain_id = config.domain.chain_id,
        rpc_addr = %config.rpc.listen_addr,
        "loaded configuration"
    );

    let chain = MockChainProvider::new(cli.initial_height);
    let backend = Arc::new(StubBackend::new());

    let shutdown = CancellationToken::new();

    // Handle Ctrl+C
    let shutdown_signal = shutdown.clone();
    tokio::spawn(async move {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to listen for ctrl+c");
        info!("received ctrl+c, initiating shutdown");
        shutdown_signal.cancel();
    });

    let mut node = Node::new(config, chain, backend);
    node.run(shutdown).await?;

    info!("ghostpool node stopped");
    Ok(())
}
