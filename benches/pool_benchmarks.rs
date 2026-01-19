//! Benchmarks for GhostPool operations.

use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};
use ghostpool::{
    config::PoolConfig,
    pool::GhostPool,
    types::{GhostTransaction, GhostTxMeta, LeafStarkProof},
};

use alloy_primitives::{B256, Bytes, U256};
use tokio::runtime::Runtime;

fn create_test_tx() -> GhostTransaction {
    let meta = GhostTxMeta {
        sender_commitment: B256::random(),
        max_gas_price: U256::from(100_000_000_000u64),
        gas_limit: 21000,
        occupancy_fee: U256::from(1_575_000_000_000_000u64),
        nonce_commitment: B256::random(),
    };

    GhostTransaction::new(
        Bytes::from(vec![1, 2, 3, 4, 5]),
        B256::random(),
        meta,
        LeafStarkProof::stub(),
    )
}

fn bench_submit_transaction(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();

    let mut group = c.benchmark_group("pool_submit");
    group.throughput(Throughput::Elements(1));

    group.bench_function("single_tx", |b| {
        b.iter(|| {
            rt.block_on(async {
                let pool = GhostPool::new(PoolConfig::default());
                let tx = create_test_tx();
                pool.submit(black_box(tx)).await.unwrap();
            });
        });
    });

    group.finish();
}

fn bench_submit_batch(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();

    let mut group = c.benchmark_group("pool_batch_submit");

    for size in [10, 100, 1000].iter() {
        group.throughput(Throughput::Elements(*size as u64));
        group.bench_with_input(BenchmarkId::from_parameter(size), size, |b, &size| {
            b.iter(|| {
                rt.block_on(async {
                    let pool = GhostPool::new(PoolConfig::default());
                    for _ in 0..size {
                        let tx = create_test_tx();
                        pool.submit(tx).await.unwrap();
                    }
                });
            });
        });
    }

    group.finish();
}

fn bench_lookup(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();

    let mut group = c.benchmark_group("pool_lookup");

    // Pre-populate pool
    let pool = rt.block_on(async {
        let pool = GhostPool::new(PoolConfig::default());
        let mut tx_ids = Vec::new();

        for _ in 0..1000 {
            let tx = create_test_tx();
            tx_ids.push(tx.id);
            pool.submit(tx).await.unwrap();
        }

        (pool, tx_ids)
    });

    group.bench_function("contains_existing", |b| {
        let tx_id = pool.1[500];
        b.iter(|| {
            black_box(pool.0.contains(&tx_id));
        });
    });

    group.bench_function("contains_missing", |b| {
        let tx_id = B256::random();
        b.iter(|| {
            black_box(pool.0.contains(&tx_id));
        });
    });

    group.bench_function("get_existing", |b| {
        let tx_id = pool.1[500];
        b.iter(|| {
            black_box(pool.0.get(&tx_id));
        });
    });

    group.finish();
}

fn bench_priority_ordering(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();

    let mut group = c.benchmark_group("pool_priority");

    // Pre-populate pool with varying gas prices
    let pool = rt.block_on(async {
        let pool = GhostPool::new(PoolConfig::default());

        for i in 0..1000 {
            let meta = GhostTxMeta {
                sender_commitment: B256::random(),
                max_gas_price: U256::from((i + 1) * 1_000_000_000u64), // Varying gas prices
                gas_limit: 21000,
                occupancy_fee: U256::from((i + 1) * 1_000_000_000u64 * 21000 * 75 / 100),
                nonce_commitment: B256::random(),
            };

            let tx = GhostTransaction::new(
                Bytes::from(vec![1, 2, 3, 4, 5]),
                B256::random(),
                meta,
                LeafStarkProof::stub(),
            );

            pool.submit(tx).await.unwrap();
        }

        pool
    });

    for count in [10, 50, 100].iter() {
        group.bench_with_input(BenchmarkId::new("get_top", count), count, |b, &count| {
            b.iter(|| {
                black_box(pool.get_pending_for_aggregation(count));
            });
        });
    }

    group.finish();
}

criterion_group!(
    benches,
    bench_submit_transaction,
    bench_submit_batch,
    bench_lookup,
    bench_priority_ordering
);

criterion_main!(benches);
