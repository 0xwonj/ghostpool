//! End-to-end integration tests with Plonky3 proof backend.
//!
//! Tests the full pipeline using the real Plonky3Backend instead of StubBackend.
//! Verifies proof generation, serialization, and verification through the pool.

use std::sync::Arc;

use alloy_primitives::{B256, U256};
use ghostpool_chain::MockChainProvider;
use ghostpool_client::{TxBuilder, Wallet};
use ghostpool_mempool::{GhostPool, PoolConfig, SubmitResult, TransactionOrigin, TransactionPool};
use ghostpool_primitives::{DomainBinding, LeafProof};
use ghostpool_proof::plonky3::backend::Plonky3Backend;

fn test_domain() -> DomainBinding {
    DomainBinding::local()
}

fn setup_pool_plonky3(domain: &DomainBinding) -> Arc<GhostPool> {
    let config = PoolConfig::default();
    let backend = Arc::new(Plonky3Backend::new());
    Arc::new(GhostPool::new(config, domain.clone(), backend))
}

async fn build_envelope_plonky3(
    wallet: &mut Wallet,
    price: u64,
) -> ghostpool_primitives::TxEnvelope {
    let backend = Plonky3Backend::new();
    let backend: &dyn ghostpool_proof::ProofGenerator = &backend;
    TxBuilder::new()
        .ciphertext(b"plonky3-test-payload".to_vec())
        .price(U256::from(price))
        .gas_limit(21_000)
        .anchor(B256::repeat_byte(0xFF))
        .build(wallet, backend)
        .await
        .unwrap()
}

#[tokio::test]
async fn plonky3_proof_roundtrip() {
    let domain = test_domain();
    let pool = setup_pool_plonky3(&domain);

    let mut wallet = Wallet::new(b"plonky3_test".to_vec(), domain);
    let envelope = build_envelope_plonky3(&mut wallet, 1_000_000).await;
    let nullifier = envelope.nullifier();

    // Proof should be non-empty GP03 format (header 7 + 58 PVs × 4 + proof_len 4 = 243 bytes min)
    assert!(envelope.leaf_proof().data.len() >= 243);
    assert_eq!(&envelope.leaf_proof().data[0..4], b"GP03");

    // Submit to pool with Plonky3 verifier
    let result = pool
        .add_transaction(TransactionOrigin::Local, envelope)
        .await
        .unwrap();
    assert_eq!(result, SubmitResult::Verified);

    // Transaction is in the pool
    assert!(pool.contains(&nullifier));
    assert_eq!(pool.stats().verified_count, 1);
}

#[tokio::test]
async fn plonky3_multiple_transactions() {
    let domain = test_domain();
    let pool = setup_pool_plonky3(&domain);

    let mut wallet = Wallet::new(b"plonky3_multi".to_vec(), domain);

    // Submit 3 transactions with different nonces
    let mut nullifiers = Vec::new();
    for i in 0..3 {
        let envelope = build_envelope_plonky3(&mut wallet, 100 + i).await;
        nullifiers.push(envelope.nullifier());
        pool.add_transaction(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
    }

    assert_eq!(pool.pool_size(), 3);
    for n in &nullifiers {
        assert!(pool.contains(n));
    }
}

#[tokio::test]
async fn plonky3_tampered_proof_rejected() {
    let domain = test_domain();
    let pool = setup_pool_plonky3(&domain);

    let mut wallet = Wallet::new(b"mismatch_test".to_vec(), domain.clone());
    let mut envelope = build_envelope_plonky3(&mut wallet, 500).await;

    // Replace the proof with a GP03 proof that has wrong public values (all zeros).
    // GP03 header: magic(4) + type(1) + pv_count(2) = 7
    // Then 58 public values × 4 bytes each = 232 bytes of zeros + stark_proof_len(4)
    let mut bad_data = Vec::with_capacity(243);
    bad_data.extend_from_slice(b"GP03");
    bad_data.push(0x01); // leaf type
    bad_data.extend_from_slice(&58u16.to_be_bytes()); // 58 PVs
    bad_data.extend_from_slice(&[0u8; 232]); // all-zero public values
    bad_data.extend_from_slice(&0u32.to_be_bytes()); // no STARK proof
    envelope.set_leaf_proof(LeafProof::new(bad_data));

    let result = pool
        .add_transaction(TransactionOrigin::External, envelope)
        .await;

    // Should fail because proof public inputs don't match envelope
    assert!(result.is_err());
}

#[tokio::test]
async fn plonky3_node_integration() {
    let domain = test_domain();
    let chain = MockChainProvider::new(100);
    let backend = Arc::new(Plonky3Backend::new());
    let config = ghostpool_validator::NodeConfig::local();

    let node = ghostpool_validator::Node::new(
        config,
        chain,
        backend as Arc<dyn ghostpool_proof::LeafVerifier>,
    );

    let pool = Arc::clone(node.pool());
    assert_eq!(pool.stats().current_height, 100);

    // Submit through the pool using Plonky3 proofs
    let mut wallet = Wallet::new(b"node_plonky3".to_vec(), domain);
    let plonky3_gen = Plonky3Backend::new();
    let envelope = TxBuilder::new()
        .ciphertext(b"node-plonky3-payload".to_vec())
        .price(U256::from(1_000u64))
        .gas_limit(21_000)
        .anchor(B256::repeat_byte(0xFF))
        .build(
            &mut wallet,
            &plonky3_gen as &dyn ghostpool_proof::ProofGenerator,
        )
        .await
        .unwrap();

    pool.add_transaction(TransactionOrigin::Local, envelope)
        .await
        .unwrap();

    assert_eq!(pool.pool_size(), 1);
}
