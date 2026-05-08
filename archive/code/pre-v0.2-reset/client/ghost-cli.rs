//! ghost-cli — CLI for GhostPool wallet and transaction creation.

use alloy_primitives::B256;
use clap::{Parser, Subcommand};
use ghostpool_client::rpc::RpcClient;
use ghostpool_client::{TxBuilder, Wallet};
use ghostpool_primitives::DomainBinding;
use ghostpool_proof::StubBackend;

#[derive(Parser)]
#[command(name = "ghost-cli", about = "GhostPool CLI")]
struct Cli {
    /// Chain ID for domain binding.
    #[arg(long, default_value = "31337")]
    chain_id: u64,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Create a new wallet and print its nullifier.
    NewWallet,

    /// Create a transaction envelope (for testing).
    CreateTx {
        /// Gas price in wei.
        #[arg(long, default_value = "1000000000")]
        price: u64,

        /// Gas limit.
        #[arg(long, default_value = "21000")]
        gas_limit: u64,

        /// Anchor block hash (hex, defaults to 0xFF..FF).
        #[arg(long)]
        anchor: Option<String>,
    },

    /// Submit a transaction to a GhostPool validator via RPC.
    Submit {
        /// Gas price in wei.
        #[arg(long, default_value = "1000000000")]
        price: u64,

        /// Gas limit.
        #[arg(long, default_value = "21000")]
        gas_limit: u64,

        /// Anchor block hash (hex, defaults to 0xFF..FF).
        #[arg(long)]
        anchor: Option<String>,

        /// Validator RPC URL.
        #[arg(long, default_value = "http://127.0.0.1:8550")]
        rpc_url: String,
    },

    /// Query pool statistics from a validator.
    Stats {
        /// Validator RPC URL.
        #[arg(long, default_value = "http://127.0.0.1:8550")]
        rpc_url: String,
    },

    /// Health check a validator.
    Health {
        /// Validator RPC URL.
        #[arg(long, default_value = "http://127.0.0.1:8550")]
        rpc_url: String,
    },
}

fn parse_anchor(anchor: &Option<String>) -> eyre::Result<B256> {
    match anchor {
        Some(hex_str) => {
            let bytes = hex::decode(hex_str.strip_prefix("0x").unwrap_or(hex_str))?;
            if bytes.len() != 32 {
                eyre::bail!("anchor hash must be exactly 32 bytes, got {}", bytes.len());
            }
            Ok(B256::from_slice(&bytes))
        }
        None => Ok(B256::repeat_byte(0xFF)),
    }
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    color_eyre::install()?;
    tracing_subscriber::fmt::init();

    let cli = Cli::parse();
    let domain = DomainBinding::new(cli.chain_id);

    match cli.command {
        Commands::NewWallet => {
            let wallet = Wallet::random(domain);
            let (nullifier, _witness) = wallet.current_nullifier();
            println!("Wallet created (chain_id={})", cli.chain_id);
            println!("  Nullifier (nonce=0): {nullifier}");
        }
        Commands::CreateTx {
            price,
            gas_limit,
            anchor,
        } => {
            let mut wallet = Wallet::random(domain);
            let backend = StubBackend::new();
            let anchor_hash = parse_anchor(&anchor)?;

            let envelope = TxBuilder::new()
                .ciphertext(b"test-payload".to_vec())
                .price(alloy_primitives::U256::from(price))
                .gas_limit(gas_limit)
                .anchor(anchor_hash)
                .build(&mut wallet, &backend)
                .await?;

            println!("Transaction created:");
            println!("  Nullifier: {}", envelope.nullifier());
            println!("  Price: {}", envelope.price());
            println!("  Gas limit: {}", envelope.gas_limit());
            println!("  Anchor: {:?}", envelope.anchor_hash());
            println!("  Size: {} bytes", envelope.size());
            println!("  Is root: {}", envelope.is_root());
        }
        Commands::Submit {
            price,
            gas_limit,
            anchor,
            rpc_url,
        } => {
            let mut wallet = Wallet::random(domain);
            let backend = StubBackend::new();
            let anchor_hash = parse_anchor(&anchor)?;

            let envelope = TxBuilder::new()
                .ciphertext(b"test-payload".to_vec())
                .price(alloy_primitives::U256::from(price))
                .gas_limit(gas_limit)
                .anchor(anchor_hash)
                .build(&mut wallet, &backend)
                .await?;

            println!("Submitting transaction...");
            println!("  Nullifier: {}", envelope.nullifier());

            let client = RpcClient::new(rpc_url);
            let resp = client.submit_tx(&envelope).await?;

            println!("Response:");
            println!("  Accepted: {}", resp.accepted);
            println!("  Result: {}", resp.result);
        }
        Commands::Stats { rpc_url } => {
            let client = RpcClient::new(rpc_url);
            let stats = client.pool_stats().await?;

            println!("Pool Statistics:");
            println!("  Verified count: {}", stats.verified_count);
            println!("  Verified size: {} bytes", stats.verified_size_bytes);
            println!("  Current height: {}", stats.current_height);
        }
        Commands::Health { rpc_url } => {
            let client = RpcClient::new(rpc_url);
            let health = client.health().await?;

            println!("Health: {} (version: {})", health.status, health.version);
        }
    }

    Ok(())
}
