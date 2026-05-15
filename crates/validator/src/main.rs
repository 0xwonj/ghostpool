//! ghostpool — validator node binary.

use std::net::SocketAddr;
use std::path::PathBuf;
#[cfg(feature = "mock")]
use std::sync::Arc;

use clap::Parser;
#[cfg(feature = "mock")]
use ghostpool_chain::MockChainProvider;
#[cfg(feature = "mock")]
use ghostpool_chain::{ChainEventSource, ChainProvider};
#[cfg(feature = "mock")]
use ghostpool_validator::Node;
use ghostpool_validator::NodeConfig;
#[cfg(feature = "mock")]
use ghostpool_validator::build_leaf_verifier;
#[cfg(feature = "mock")]
use ghostpool_verifier::LeafVerifier;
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

    /// Read-only path to a reth MDBX database.
    #[cfg(feature = "reth")]
    #[arg(long)]
    reth_db: Option<PathBuf>,

    /// Initial chain height (mock provider).
    #[cfg(feature = "mock")]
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

    #[cfg(feature = "reth")]
    if let Some(path) = cli.reth_db.as_ref() {
        return Err(eyre::eyre!(
            "--reth-db is currently anchor-only and cannot drive validator lifecycle events safely. \
             Missing pieces: ordered GhostPool nullifier artifact extraction and reorg rollback metadata for {}",
            path.display()
        ));
    }

    #[cfg(feature = "mock")]
    {
        let backend = build_leaf_verifier(&config.proof)?;
        let chain = MockChainProvider::new(cli.initial_height);
        let event_source = Box::new(chain.chain_event_source());
        run_node(config, chain, event_source, backend, shutdown).await?;
        info!("ghostpool node stopped");
        return Ok(());
    }

    #[allow(unreachable_code)]
    Err(eyre::eyre!(
        "no runnable chain provider configured; use --features mock for local fixtures. \
         The --reth-db path is anchor-only until GhostPool nullifier artifact extraction is implemented"
    ))
}

#[cfg(feature = "mock")]
async fn run_node<C>(
    config: NodeConfig,
    chain: Arc<C>,
    event_source: Box<dyn ChainEventSource>,
    backend: Arc<dyn LeafVerifier>,
    shutdown: CancellationToken,
) -> eyre::Result<()>
where
    C: ChainProvider,
{
    let mut node = Node::new(config, chain, event_source, backend)?;
    node.run(shutdown).await?;
    Ok(())
}
