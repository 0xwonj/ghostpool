//! Aggregator Worker - Background service for periodic proof aggregation.

use super::{
    AggregateProver, AggregationBatch, AggregatorCommand, AggregatorEvent, AggregatorStats,
    ProverConfig,
};
use crate::config::AggregatorConfig;
use crate::error::Result;
use crate::network::NetworkManager;
use crate::pool::GhostPool;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc};
use tokio::time::{MissedTickBehavior, interval, interval_at};
use tracing::{debug, error, info, instrument};

/// Handle for controlling the aggregator worker.
#[derive(Clone)]
pub struct AggregatorHandle {
    command_tx: mpsc::UnboundedSender<AggregatorCommand>,
    event_rx: broadcast::Sender<AggregatorEvent>,
    stats: Arc<WorkerStats>,
}

impl AggregatorHandle {
    /// Send a command to the worker.
    pub fn send_command(&self, cmd: AggregatorCommand) -> Result<()> {
        self.command_tx
            .send(cmd)
            .map_err(|_| crate::error::GhostPoolError::Internal("Worker channel closed".into()))
    }

    /// Force an immediate aggregation tick.
    pub fn force_tick(&self) -> Result<()> {
        self.send_command(AggregatorCommand::ForceTick)
    }

    /// Pause the worker.
    pub fn pause(&self) -> Result<()> {
        self.send_command(AggregatorCommand::Pause)
    }

    /// Resume the worker.
    pub fn resume(&self) -> Result<()> {
        self.send_command(AggregatorCommand::Resume)
    }

    /// Shutdown the worker.
    pub fn shutdown(&self) -> Result<()> {
        self.send_command(AggregatorCommand::Shutdown)
    }

    /// Subscribe to worker events.
    pub fn subscribe(&self) -> broadcast::Receiver<AggregatorEvent> {
        self.event_rx.subscribe()
    }

    /// Get current statistics.
    pub fn stats(&self) -> AggregatorStats {
        self.stats.snapshot()
    }
}

/// Internal statistics tracking.
struct WorkerStats {
    ticks_completed: AtomicU64,
    ticks_failed: AtomicU64,
    total_tx_aggregated: AtomicU64,
    total_proofs_generated: AtomicU64,
    total_duration_ms: AtomicU64,
    last_tick_timestamp: AtomicU64,
    is_paused: AtomicBool,
}

impl WorkerStats {
    fn new() -> Self {
        Self {
            ticks_completed: AtomicU64::new(0),
            ticks_failed: AtomicU64::new(0),
            total_tx_aggregated: AtomicU64::new(0),
            total_proofs_generated: AtomicU64::new(0),
            total_duration_ms: AtomicU64::new(0),
            last_tick_timestamp: AtomicU64::new(0),
            is_paused: AtomicBool::new(false),
        }
    }

    fn snapshot(&self) -> AggregatorStats {
        let completed = self.ticks_completed.load(Ordering::Relaxed);
        let total_duration = self.total_duration_ms.load(Ordering::Relaxed);

        AggregatorStats {
            ticks_completed: completed,
            ticks_failed: self.ticks_failed.load(Ordering::Relaxed),
            total_tx_aggregated: self.total_tx_aggregated.load(Ordering::Relaxed),
            total_proofs_generated: self.total_proofs_generated.load(Ordering::Relaxed),
            avg_tick_duration_ms: if completed > 0 {
                total_duration / completed
            } else {
                0
            },
            last_tick_timestamp: self.last_tick_timestamp.load(Ordering::Relaxed),
            is_paused: self.is_paused.load(Ordering::Relaxed),
        }
    }

    fn record_tick_completed(&self, tx_count: u64, duration_ms: u64) {
        self.ticks_completed.fetch_add(1, Ordering::Relaxed);
        self.total_tx_aggregated
            .fetch_add(tx_count, Ordering::Relaxed);
        self.total_proofs_generated.fetch_add(1, Ordering::Relaxed);
        self.total_duration_ms
            .fetch_add(duration_ms, Ordering::Relaxed);
        self.last_tick_timestamp.store(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            Ordering::Relaxed,
        );
    }

    fn record_tick_failed(&self) {
        self.ticks_failed.fetch_add(1, Ordering::Relaxed);
    }

    fn set_paused(&self, paused: bool) {
        self.is_paused.store(paused, Ordering::Relaxed);
    }
}

/// Background worker that performs periodic proof aggregation.
pub struct AggregatorWorker {
    /// Configuration
    config: AggregatorConfig,

    /// Reference to the pool
    pool: Arc<GhostPool>,

    /// Reference to the network
    network: Arc<NetworkManager>,

    /// Prover instance
    prover: AggregateProver,

    /// Command receiver
    command_rx: mpsc::UnboundedReceiver<AggregatorCommand>,

    /// Event sender
    event_tx: broadcast::Sender<AggregatorEvent>,

    /// Statistics
    stats: Arc<WorkerStats>,

    /// Current tick number
    tick_number: u64,

    /// Is worker paused
    is_paused: bool,

    /// Shutdown flag
    shutdown: bool,
}

impl AggregatorWorker {
    /// Create a new aggregator worker.
    pub fn new(
        config: AggregatorConfig,
        pool: Arc<GhostPool>,
        network: Arc<NetworkManager>,
    ) -> (Self, AggregatorHandle) {
        let (command_tx, command_rx) = mpsc::unbounded_channel();
        let (event_tx, _) = broadcast::channel(100);
        let stats = Arc::new(WorkerStats::new());

        let prover = AggregateProver::new(ProverConfig {
            verification_threads: config.verification_workers,
            enable_caching: true,
            max_batch_size: config.max_batch_size,
        });

        let worker = Self {
            config,
            pool,
            network,
            prover,
            command_rx,
            event_tx: event_tx.clone(),
            stats: stats.clone(),
            tick_number: 0,
            is_paused: false,
            shutdown: false,
        };

        let handle = AggregatorHandle {
            command_tx,
            event_rx: event_tx,
            stats,
        };

        (worker, handle)
    }

    /// Run the worker event loop.
    #[instrument(skip(self))]
    pub async fn run(mut self) {
        info!(
            tick_interval_ms = self.config.tick_interval.as_millis(),
            min_batch = self.config.min_batch_size,
            max_batch = self.config.max_batch_size,
            "Starting aggregator worker"
        );

        // Create tick interval with staggering if enabled
        let start = if self.config.staggered_ticks {
            tokio::time::Instant::now() + Duration::from_millis(self.config.stagger_offset_ms)
        } else {
            tokio::time::Instant::now()
        };

        let mut tick_interval = interval_at(start, self.config.tick_interval);
        tick_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                // Handle tick
                _ = tick_interval.tick() => {
                    if !self.is_paused && !self.shutdown {
                        self.process_tick().await;
                    }
                }

                // Handle commands
                Some(cmd) = self.command_rx.recv() => {
                    match cmd {
                        AggregatorCommand::ForceTick => {
                            if !self.is_paused {
                                self.process_tick().await;
                            }
                        }
                        AggregatorCommand::Pause => {
                            self.is_paused = true;
                            self.stats.set_paused(true);
                            let _ = self.event_tx.send(AggregatorEvent::Paused);
                            info!("Aggregator paused");
                        }
                        AggregatorCommand::Resume => {
                            self.is_paused = false;
                            self.stats.set_paused(false);
                            let _ = self.event_tx.send(AggregatorEvent::Resumed);
                            info!("Aggregator resumed");
                        }
                        AggregatorCommand::Shutdown => {
                            info!("Aggregator shutting down");
                            break;
                        }
                        AggregatorCommand::UpdateConfig(new_config) => {
                            self.config = new_config;
                            // Recreate interval with new timing
                            tick_interval = interval(self.config.tick_interval);
                            tick_interval.set_missed_tick_behavior(MissedTickBehavior::Skip);
                            info!("Aggregator config updated");
                        }
                    }
                }
            }
        }

        info!("Aggregator worker stopped");
    }

    /// Process a single aggregation tick.
    async fn process_tick(&mut self) {
        self.tick_number += 1;
        let tick = self.tick_number;

        // Get transactions from verified pool
        let transactions = self
            .pool
            .get_pending_for_aggregation(self.config.max_batch_size);
        let tx_count = transactions.len();

        // Check minimum batch size
        if tx_count < self.config.min_batch_size {
            debug!(
                tick = tick,
                tx_count = tx_count,
                min = self.config.min_batch_size,
                "Not enough transactions for aggregation"
            );
            return;
        }

        info!(
            tick = tick,
            tx_count = tx_count,
            "Starting aggregation tick"
        );

        let _ = self.event_tx.send(AggregatorEvent::TickStarted {
            tick_number: tick,
            tx_count,
        });

        let start = Instant::now();
        let batch = AggregationBatch::new(transactions);
        let _tx_ids = batch.tx_ids();

        // Generate aggregate proof
        match self.prover.generate_aggregate_proof(&batch).await {
            Ok(proof) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                let proof_size = proof.proof_data.len();

                // Broadcast proof to network
                if let Err(e) = self.network.broadcast_aggregate_proof(&proof) {
                    error!(tick = tick, error = %e, "Failed to broadcast aggregate proof");
                }

                // Update stats
                self.stats
                    .record_tick_completed(tx_count as u64, duration_ms);

                let _ = self.event_tx.send(AggregatorEvent::TickCompleted {
                    tick_number: tick,
                    tx_count,
                    proof_size,
                    duration_ms,
                });

                info!(
                    tick = tick,
                    tx_count = tx_count,
                    proof_size = proof_size,
                    duration_ms = duration_ms,
                    "Aggregation tick completed"
                );
            }
            Err(e) => {
                self.stats.record_tick_failed();

                let _ = self.event_tx.send(AggregatorEvent::TickFailed {
                    tick_number: tick,
                    error: e.to_string(),
                });

                error!(tick = tick, error = %e, "Aggregation tick failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{NetworkConfig, PoolConfig};
    use crate::types::{GhostTransaction, GhostTxMeta, LeafStarkProof};
    use alloy_primitives::{B256, Bytes, U256};

    fn create_test_tx() -> GhostTransaction {
        use rand::Rng;

        let meta = GhostTxMeta {
            sender_commitment: B256::random(),
            max_gas_price: U256::from(100_000_000_000u64),
            gas_limit: 21000,
            occupancy_fee: U256::from(1_575_000_000_000_000u64),
            nonce_commitment: B256::random(),
        };

        // Generate random blob to ensure unique tx IDs
        let mut rng = rand::rng();
        let blob: Vec<u8> = (0..32).map(|_| rng.random()).collect();

        GhostTransaction::new(
            Bytes::from(blob),
            B256::random(),
            meta,
            LeafStarkProof::stub(),
        )
    }

    #[tokio::test]
    async fn test_worker_lifecycle() {
        let pool = Arc::new(GhostPool::new(PoolConfig::default()));
        let (network, _rx) = NetworkManager::new(NetworkConfig::default());
        let network = Arc::new(network);

        let config = AggregatorConfig {
            tick_interval: Duration::from_millis(100),
            min_batch_size: 1,
            max_batch_size: 100,
            verification_workers: 2,
            staggered_ticks: false,
            stagger_offset_ms: 0,
        };

        let (worker, handle) = AggregatorWorker::new(config, pool.clone(), network);

        // Add some transactions
        for _ in 0..5 {
            pool.submit(create_test_tx()).await.unwrap();
        }

        // Run worker in background
        let worker_handle = tokio::spawn(worker.run());

        // Wait for a tick
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Check stats
        let stats = handle.stats();
        assert!(stats.ticks_completed > 0 || stats.ticks_failed > 0);

        // Shutdown
        handle.shutdown().unwrap();
        worker_handle.await.unwrap();
    }

    #[tokio::test]
    async fn test_pause_resume() {
        let pool = Arc::new(GhostPool::new(PoolConfig::default()));
        let (network, _rx) = NetworkManager::new(NetworkConfig::default());
        let network = Arc::new(network);

        let config = AggregatorConfig {
            tick_interval: Duration::from_millis(50),
            min_batch_size: 1,
            max_batch_size: 100,
            verification_workers: 2,
            staggered_ticks: false,
            stagger_offset_ms: 0,
        };

        let (worker, handle) = AggregatorWorker::new(config, pool, network);

        let worker_handle = tokio::spawn(worker.run());

        // Pause
        handle.pause().unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let stats = handle.stats();
        assert!(stats.is_paused);

        // Resume
        handle.resume().unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;

        let stats = handle.stats();
        assert!(!stats.is_paused);

        handle.shutdown().unwrap();
        worker_handle.await.unwrap();
    }
}
