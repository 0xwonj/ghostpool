//! Aggregator Worker - Background service for recursive proof aggregation.
//!
//! Implements "Staggered Ticks" for periodic proof aggregation:
//! 1. Fetch verified transactions from the pool
//! 2. Verify leaf proofs (batch verification)
//! 3. Generate recursive aggregate proof
//! 4. Broadcast to network

mod prover;
mod worker;

pub use prover::{AggregateProver, ProverConfig};
pub use worker::{AggregatorHandle, AggregatorWorker};

use crate::config::AggregatorConfig;
use crate::types::{AggregateStarkProof, GhostTransaction, GhostTxId, LeafStarkProof};

/// Commands that can be sent to the aggregator worker.
#[derive(Debug)]
pub enum AggregatorCommand {
    /// Trigger immediate aggregation tick
    ForceTick,

    /// Pause aggregation
    Pause,

    /// Resume aggregation
    Resume,

    /// Shutdown the worker
    Shutdown,

    /// Update configuration
    UpdateConfig(AggregatorConfig),
}

/// Events emitted by the aggregator.
#[derive(Debug, Clone)]
pub enum AggregatorEvent {
    /// Aggregation tick started
    TickStarted { tick_number: u64, tx_count: usize },

    /// Aggregation tick completed
    TickCompleted {
        tick_number: u64,
        tx_count: usize,
        proof_size: usize,
        duration_ms: u64,
    },

    /// Aggregation tick failed
    TickFailed { tick_number: u64, error: String },

    /// Worker paused
    Paused,

    /// Worker resumed
    Resumed,
}

/// Result of a single aggregation tick.
#[derive(Debug)]
pub struct AggregationResult {
    /// Number of transactions aggregated
    pub tx_count: usize,

    /// IDs of aggregated transactions
    pub tx_ids: Vec<GhostTxId>,

    /// The generated aggregate proof
    pub proof: AggregateStarkProof,

    /// Time taken in milliseconds
    pub duration_ms: u64,
}

/// Batch of transactions ready for aggregation.
#[derive(Debug)]
pub struct AggregationBatch {
    /// Transactions in this batch
    pub transactions: Vec<GhostTransaction>,

    /// Total size of the batch in bytes
    pub total_size: usize,
}

impl AggregationBatch {
    /// Create a new batch from transactions.
    pub fn new(transactions: Vec<GhostTransaction>) -> Self {
        let total_size = transactions.iter().map(|tx| tx.size).sum();
        Self {
            transactions,
            total_size,
        }
    }

    /// Get the number of transactions in the batch.
    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    /// Check if the batch is empty.
    pub fn is_empty(&self) -> bool {
        self.transactions.is_empty()
    }

    /// Get transaction IDs.
    pub fn tx_ids(&self) -> Vec<GhostTxId> {
        self.transactions.iter().map(|tx| tx.id).collect()
    }

    /// Get leaf proofs from all transactions.
    pub fn leaf_proofs(&self) -> Vec<&LeafStarkProof> {
        self.transactions.iter().map(|tx| &tx.leaf_proof).collect()
    }
}

/// Statistics about the aggregator.
#[derive(Debug, Clone, Default)]
pub struct AggregatorStats {
    /// Total number of ticks completed
    pub ticks_completed: u64,

    /// Total number of ticks failed
    pub ticks_failed: u64,

    /// Total transactions aggregated
    pub total_tx_aggregated: u64,

    /// Total proofs generated
    pub total_proofs_generated: u64,

    /// Average tick duration in milliseconds
    pub avg_tick_duration_ms: u64,

    /// Last tick timestamp
    pub last_tick_timestamp: u64,

    /// Is worker currently paused
    pub is_paused: bool,
}
