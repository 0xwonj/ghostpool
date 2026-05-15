//! End-to-end integration tests for the base admission flow.

use std::sync::Arc;

use alloy_primitives::{B256, U256};
use ghostpool_chain::{BlockInfo, ChainEvent, MockChainProvider, NewBlockEvent};
use ghostpool_mempool::{GhostPool, PoolConfig, SubmitResult, TransactionOrigin, TransactionPool};
use ghostpool_primitives::{
    ChainAnchor, CiphertextCommitment, CommitmentSuiteId, ConfirmedNullifierArtifact,
    DomainBinding, LeafProof, NullifierH2cSuiteId, NullifierIndex, TxEnvelope,
};
use ghostpool_verifier_backends::InsecureFixtureVerifier;

mod common;

const ANCHOR: B256 = B256::repeat_byte(0xFF);

fn test_domain() -> DomainBinding {
    DomainBinding::local()
}

fn mock_chain(anchor: B256) -> Arc<MockChainProvider> {
    let chain = MockChainProvider::new(100);
    chain.add_block(BlockInfo::new(
        100,
        anchor,
        B256::ZERO,
        B256::ZERO,
        1_000,
        U256::from(10),
    ));
    chain
}

fn setup_pool(domain: &DomainBinding) -> Arc<GhostPool> {
    Arc::new(
        GhostPool::new(
            PoolConfig::default().with_insecure_test_backends(),
            domain.clone(),
            mock_chain(ANCHOR),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap(),
    )
}

fn build_envelope(domain: &DomainBinding, nullifier_byte: u8, fee_cap: u64) -> TxEnvelope {
    common::build_fixture_envelope(
        domain,
        b"encrypted-payload".to_vec(),
        NullifierIndex::from_raw(B256::repeat_byte(nullifier_byte)),
        ANCHOR,
        21_000,
        U256::from(fee_cap),
        U256::from(fee_cap / 10),
    )
}

fn confirmed_artifact(
    domain: &DomainBinding,
    nullifier: NullifierIndex,
) -> ConfirmedNullifierArtifact {
    ConfirmedNullifierArtifact::encrypted_envelope(
        domain,
        CommitmentSuiteId::default(),
        NullifierH2cSuiteId::default(),
        nullifier,
        None,
        None,
    )
}

fn envelope_with_proof(domain: &DomainBinding, proof: LeafProof) -> TxEnvelope {
    let mut envelope = build_envelope(domain, 0xAA, 100);
    envelope.set_leaf_proof(proof);
    envelope
}

#[tokio::test]
async fn full_admission_flow() {
    let domain = test_domain();
    let pool = setup_pool(&domain);

    let envelope = build_envelope(&domain, 0x01, 1_000_000_000);
    let nullifier = envelope.nullifier();

    let result = pool
        .add_transaction(TransactionOrigin::Local, envelope)
        .await
        .unwrap();
    assert_eq!(result, SubmitResult::Verified);

    assert!(pool.contains(&nullifier));
    let found = pool.raw_envelope(&nullifier).unwrap();
    assert_eq!(found.replacement_fee_cap(), U256::from(1_000_000_000u64));

    let stats = pool.stats();
    assert_eq!(stats.verified_count, 1);
    assert!(stats.verified_size_bytes > 0);
}

#[tokio::test]
async fn multiple_transactions_with_unique_nullifiers() {
    let domain = test_domain();
    let pool = setup_pool(&domain);

    let mut nullifiers = Vec::new();
    for i in 0..5 {
        let envelope = build_envelope(&domain, i + 1, 100 + u64::from(i));
        nullifiers.push(envelope.nullifier());
        pool.add_transaction(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
    }

    assert_eq!(pool.pool_size(), 5);
    for n in &nullifiers {
        assert!(pool.contains(n));
    }
}

#[tokio::test]
async fn invalid_leaf_proof_rejected() {
    let domain = test_domain();
    let pool = setup_pool(&domain);
    let envelope = envelope_with_proof(&domain, LeafProof::new(vec![0xDE; 32]));

    let result = pool
        .add_transaction(TransactionOrigin::External, envelope)
        .await;

    assert!(result.is_err());
    assert!(result.unwrap_err().should_drop());
}

#[tokio::test]
async fn wrong_version_rejected() {
    let domain = test_domain();
    let pool = setup_pool(&domain);

    let mut envelope = build_envelope(&domain, 0x01, 100);
    envelope.set_protocol_version(99);

    let result = pool
        .add_transaction(TransactionOrigin::External, envelope)
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn canonical_freshness_rejects_unknown_anchor() {
    let domain = test_domain();
    let pool = setup_pool(&domain);

    let mut envelope = build_envelope(&domain, 0x01, 100);
    envelope.set_anchor(ChainAnchor::new(B256::ZERO, 0, B256::ZERO, U256::ZERO));

    let result = pool
        .add_transaction(TransactionOrigin::External, envelope)
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn invalid_ciphertext_commitment_rejected() {
    let domain = test_domain();
    let pool = setup_pool(&domain);

    let mut envelope = build_envelope(&domain, 0x01, 100);
    envelope.set_ciphertext_commitment(CiphertextCommitment::from_raw(B256::ZERO));

    let result = pool
        .add_transaction(TransactionOrigin::External, envelope)
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn invalid_tx_commitment_rejected() {
    let domain = test_domain();
    let pool = setup_pool(&domain);

    let mut envelope = build_envelope(&domain, 0x01, 100);
    envelope.set_tx_commit(ghostpool_primitives::TxCommit::from_raw(B256::ZERO));

    let result = pool
        .add_transaction(TransactionOrigin::External, envelope)
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn pool_full_rejected() {
    let domain = test_domain();
    let config = PoolConfig {
        max_verified_size: 2,
        ..Default::default()
    }
    .with_insecure_test_backends();
    let pool = Arc::new(
        GhostPool::new(
            config,
            domain.clone(),
            mock_chain(ANCHOR),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap(),
    );

    pool.add_transaction(TransactionOrigin::Local, build_envelope(&domain, 0x01, 100))
        .await
        .unwrap();
    pool.add_transaction(TransactionOrigin::Local, build_envelope(&domain, 0x02, 100))
        .await
        .unwrap();

    let result = pool
        .add_transaction(TransactionOrigin::Local, build_envelope(&domain, 0x03, 100))
        .await;

    assert!(result.is_err());
    assert!(result.unwrap_err().is_retriable());
}

#[tokio::test]
async fn replacement_by_same_nullifier_with_sufficient_fee_cap_bump() {
    let domain = test_domain();
    let pool = setup_pool(&domain);

    let e1 = build_envelope(&domain, 0x01, 100);
    let nullifier = e1.nullifier();
    pool.add_transaction(TransactionOrigin::Local, e1)
        .await
        .unwrap();

    let e2 = build_envelope(&domain, 0x01, 120);
    assert_eq!(e2.nullifier(), nullifier);

    let result = pool
        .add_transaction(TransactionOrigin::Local, e2)
        .await
        .unwrap();
    assert!(matches!(result, SubmitResult::Replaced { .. }));

    let found = pool.raw_envelope(&nullifier).unwrap();
    assert_eq!(found.replacement_fee_cap(), U256::from(120));
}

#[tokio::test]
async fn confirmed_nullifier_readmission_rejected() {
    let domain = test_domain();
    let pool = setup_pool(&domain);

    let e1 = build_envelope(&domain, 0x01, 100);
    let nullifier = e1.nullifier();
    pool.add_transaction(TransactionOrigin::Local, e1)
        .await
        .unwrap();

    pool.apply_chain_event(&ChainEvent::NewBlock(NewBlockEvent::new(
        BlockInfo::new(
            101,
            B256::repeat_byte(0x01),
            B256::ZERO,
            B256::ZERO,
            1_001,
            U256::from(10),
        ),
        vec![confirmed_artifact(&domain, nullifier)],
    )))
    .unwrap();
    assert!(!pool.contains(&nullifier));

    let e2 = build_envelope(&domain, 0x01, 200);
    let result = pool.add_transaction(TransactionOrigin::Local, e2).await;

    assert!(result.is_err());
}

#[tokio::test]
async fn node_with_pool_submission() {
    let domain = test_domain();
    let chain = mock_chain(ANCHOR);
    let config = ghostpool_validator::NodeConfig::local();

    let event_source = Box::new(chain.chain_event_source());
    let node = ghostpool_validator::Node::new(
        config,
        chain,
        event_source,
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();

    let pool = Arc::clone(node.pool());
    assert_eq!(pool.stats().current_height, 100);

    let envelope = build_envelope(&domain, 0x01, 500);
    pool.add_transaction(TransactionOrigin::Local, envelope)
        .await
        .unwrap();

    assert_eq!(pool.pool_size(), 1);
}
