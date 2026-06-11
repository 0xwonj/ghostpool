//! End-to-end tests through the RPC server.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{B256, U256};
use ghostpool_chain::{BlockInfo, ChainEvent, MockChainProvider, NewBlockEvent};
use ghostpool_mempool::{PoolStats, TransactionOrigin, TransactionPool};
use ghostpool_primitives::{
    CommitmentSuiteId, ConfirmedNullifierArtifact, DomainBinding, NullifierH2cSuiteId,
    NullifierIndex,
};
use ghostpool_validator::{Node, NodeConfig, RpcConfig};
use ghostpool_verifier_backends::InsecureFixtureVerifier;
use tokio_util::sync::CancellationToken;

mod common;

const ANCHOR: B256 = B256::repeat_byte(0xFF);

async fn free_port() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

fn mock_chain() -> Arc<MockChainProvider> {
    let chain = MockChainProvider::new(100);
    chain.add_block(BlockInfo::new(
        100,
        ANCHOR,
        B256::ZERO,
        B256::ZERO,
        1_000,
        U256::from(10),
    ));
    chain
}

fn build_envelope(
    domain: &DomainBinding,
    nullifier_byte: u8,
    fee_cap: u64,
) -> ghostpool_primitives::TxEnvelope {
    common::build_fixture_envelope(
        domain,
        b"encrypted-rpc-test".to_vec(),
        NullifierIndex::from_raw(B256::repeat_byte(nullifier_byte)),
        ANCHOR,
        21_000,
        U256::from(fee_cap),
        U256::from(2u64),
    )
}

fn confirmed_artifact(nullifier: NullifierIndex) -> ConfirmedNullifierArtifact {
    ConfirmedNullifierArtifact::encrypted_envelope(
        &DomainBinding::local(),
        CommitmentSuiteId::default(),
        NullifierH2cSuiteId::default(),
        nullifier,
        None,
        None,
    )
}

fn build_node(config: NodeConfig, chain: Arc<MockChainProvider>) -> Node<MockChainProvider> {
    let event_source = Box::new(chain.chain_event_source());
    Node::new(
        config,
        chain,
        event_source,
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap()
}

#[tokio::test]
async fn rpc_health_check() {
    let port = free_port().await;
    let mut config = NodeConfig::local();
    config.rpc = RpcConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], port)),
        max_connections: 10,
        ..RpcConfig::default()
    };

    let mut node = build_node(config, mock_chain());
    let shutdown = CancellationToken::new();
    let cancel = shutdown.clone();

    tokio::spawn(async move {
        node.run(shutdown).await.unwrap();
    });

    tokio::time::sleep(Duration::from_millis(100)).await;

    let client = reqwest::Client::new();
    let resp = client
        .get(format!("http://127.0.0.1:{port}/api/v1/health"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(body["status"], "ok");

    cancel.cancel();
}

#[tokio::test]
async fn rpc_submit_and_stats() {
    let port = free_port().await;
    let domain = DomainBinding::local();
    let mut config = NodeConfig::local();
    config.rpc = RpcConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], port)),
        max_connections: 10,
        ..RpcConfig::default()
    };

    let mut node = build_node(config, mock_chain());

    let shutdown = CancellationToken::new();
    let cancel = shutdown.clone();

    tokio::spawn(async move {
        node.run(shutdown).await.unwrap();
    });

    tokio::time::sleep(Duration::from_millis(100)).await;

    let envelope = build_envelope(&domain, 0x01, 1_000_000);

    let client = reqwest::Client::new();
    let resp = client
        .post(format!("http://127.0.0.1:{port}/api/v1/tx/submit"))
        .json(&envelope)
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = resp.json().await.unwrap();
    assert!(body["accepted"].as_bool().unwrap());
    assert_eq!(body["result"], "verified");

    let resp = client
        .get(format!("http://127.0.0.1:{port}/api/v1/pool/stats"))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), 200);
    let stats: PoolStats = resp.json().await.unwrap();
    assert_eq!(stats.verified_count, 1);

    cancel.cancel();
}

#[tokio::test]
async fn rpc_block_event_confirms_and_removes() {
    let port = free_port().await;
    let domain = DomainBinding::local();
    let mut config = NodeConfig::local();
    config.rpc = RpcConfig {
        listen_addr: SocketAddr::from(([127, 0, 0, 1], port)),
        max_connections: 10,
        ..RpcConfig::default()
    };

    let chain = mock_chain();
    let mut node = build_node(config, chain.clone());
    let pool = Arc::clone(node.pool());

    let envelope = build_envelope(&domain, 0x01, 500);
    let nullifier = envelope.nullifier();
    let nullifier_bytes = *nullifier.as_bytes();

    pool.add_transaction(TransactionOrigin::Local, envelope)
        .await
        .unwrap();
    assert!(pool.pool_contains(&nullifier));

    let shutdown = CancellationToken::new();
    let cancel = shutdown.clone();

    let chain_ref = chain.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;

        chain_ref.emit_event(ChainEvent::NewBlock(NewBlockEvent {
            block: BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1_000,
                U256::from(10),
            ),
            confirmed_nullifier_artifacts: vec![confirmed_artifact(NullifierIndex::from_raw(
                nullifier_bytes,
            ))],
        }));

        tokio::time::sleep(Duration::from_millis(100)).await;
        cancel.cancel();
    });

    node.run(shutdown).await.unwrap();

    assert!(!pool.pool_contains(&nullifier));
    assert!(ghostpool_mempool::NullifierChecker::is_confirmed(
        pool.as_ref(),
        &nullifier
    ));
    assert_eq!(pool.stats().current_height, 101);
}
