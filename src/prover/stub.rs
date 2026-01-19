//! Stub implementation of the Backend trait for testing.
//!
//! This provides a working implementation that simulates proof generation
//! and verification without real cryptographic operations.

use super::air::{BusAccumulator, BusId, ChipSet, FieldElement, ProvingKey, VerificationKey};
use super::backend::{
    AggregateProof, AggregatePublicInputs, Backend, BackendConfig, LeafProof, LeafPublicInputs,
    LeafWitness, compute_tx_merkle_root,
};
use crate::error::{GhostPoolError, Result};
use crate::types::GhostTransaction;

use alloy_primitives::{B256, Bytes};
use async_trait::async_trait;
use sha3::{Digest, Keccak256};
use std::collections::HashMap;
use std::time::Duration;
use tokio::task;
use tracing::{debug, info};

/// Stub backend identifier.
pub const STUB_BACKEND_ID: &str = "stub";

/// Stub backend version.
pub const STUB_VERSION: u8 = 1;

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Stub Field
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Simple 64-bit field for stub backend.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StubField(pub u64);

impl FieldElement for StubField {
    fn zero() -> Self {
        Self(0)
    }

    fn one() -> Self {
        Self(1)
    }

    fn add(&self, other: &Self) -> Self {
        Self(self.0.wrapping_add(other.0))
    }

    fn sub(&self, other: &Self) -> Self {
        Self(self.0.wrapping_sub(other.0))
    }

    fn mul(&self, other: &Self) -> Self {
        Self(self.0.wrapping_mul(other.0))
    }

    fn inv(&self) -> Option<Self> {
        if self.0 == 0 {
            None
        } else {
            Some(Self(1)) // Stub: not a real inverse
        }
    }

    fn from_u64(value: u64) -> Self {
        Self(value)
    }

    fn from_u32(value: u32) -> Self {
        Self(value as u64)
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        let mut arr = [0u8; 8];
        let len = bytes.len().min(8);
        arr[..len].copy_from_slice(&bytes[..len]);
        Self(u64::from_le_bytes(arr))
    }

    fn modulus_bits() -> usize {
        64
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Stub Config
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Configuration for stub backend.
#[derive(Debug, Clone)]
pub struct StubConfig {
    /// Simulated proving time per leaf proof.
    pub prove_time: Duration,
    /// Simulated aggregation time per transaction.
    pub aggregate_time_per_tx: Duration,
    /// Simulated verification time.
    pub verify_time: Duration,
    /// Maximum batch size for aggregation.
    pub max_batch_size: usize,
    /// Whether to reject all proofs (for testing).
    pub reject_all: bool,
}

impl Default for StubConfig {
    fn default() -> Self {
        Self {
            prove_time: Duration::from_millis(10),
            aggregate_time_per_tx: Duration::from_millis(2),
            verify_time: Duration::from_micros(100),
            max_batch_size: 1000,
            reject_all: false,
        }
    }
}

impl StubConfig {
    /// Create a fast config for testing (no delays).
    pub fn fast() -> Self {
        Self {
            prove_time: Duration::ZERO,
            aggregate_time_per_tx: Duration::ZERO,
            verify_time: Duration::ZERO,
            max_batch_size: 10000,
            reject_all: false,
        }
    }

    /// Create a config that rejects all proofs (for testing).
    pub fn rejecting() -> Self {
        Self {
            reject_all: true,
            ..Self::fast()
        }
    }
}

impl BackendConfig for StubConfig {
    fn security_bits(&self) -> usize {
        0 // Stub has no security
    }

    fn num_fri_queries(&self) -> usize {
        0
    }

    fn log_blowup_factor(&self) -> usize {
        0
    }

    fn compress_proofs(&self) -> bool {
        false
    }

    fn max_trace_log_length(&self) -> usize {
        0
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Stub Proving/Verification Keys
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Stub proving key (empty placeholder).
#[derive(Debug, Clone, Default)]
pub struct StubProvingKey;

impl ProvingKey for StubProvingKey {
    fn size(&self) -> usize {
        0
    }

    fn to_bytes(&self) -> Vec<u8> {
        Vec::new()
    }

    fn from_bytes(_bytes: &[u8]) -> Option<Self> {
        Some(Self)
    }
}

/// Stub verification key (empty placeholder).
#[derive(Debug, Clone, Default)]
pub struct StubVerificationKey;

impl VerificationKey for StubVerificationKey {
    fn size(&self) -> usize {
        0
    }

    fn to_bytes(&self) -> Vec<u8> {
        Vec::new()
    }

    fn from_bytes(_bytes: &[u8]) -> Option<Self> {
        Some(Self)
    }

    fn hash(&self) -> B256 {
        B256::ZERO
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Stub Bus Accumulator
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Stub bus accumulator (simple counting).
#[derive(Debug, Clone, Default)]
pub struct StubBusAccumulator {
    sends: HashMap<BusId, usize>,
    receives: HashMap<BusId, usize>,
}

impl BusAccumulator<StubField> for StubBusAccumulator {
    fn send(&mut self, bus: BusId, _data: &[StubField], _alpha: &StubField) {
        *self.sends.entry(bus).or_insert(0) += 1;
    }

    fn receive(&mut self, bus: BusId, _data: &[StubField], _alpha: &StubField) {
        *self.receives.entry(bus).or_insert(0) += 1;
    }

    fn get(&self, bus: BusId) -> StubField {
        let sends = *self.sends.get(&bus).unwrap_or(&0);
        let receives = *self.receives.get(&bus).unwrap_or(&0);
        StubField((sends as i64 - receives as i64).unsigned_abs())
    }

    fn is_balanced(&self) -> bool {
        let all_buses: std::collections::HashSet<_> =
            self.sends.keys().chain(self.receives.keys()).collect();

        for bus in all_buses {
            let sends = *self.sends.get(bus).unwrap_or(&0);
            let receives = *self.receives.get(bus).unwrap_or(&0);
            if sends != receives {
                return false;
            }
        }
        true
    }

    fn finalize(&self) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(b"STUB_BUS_FINAL");
        B256::from_slice(&hasher.finalize())
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Stub Backend
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Stub backend for testing.
///
/// Simulates proof generation and verification without real cryptography.
#[derive(Debug)]
pub struct StubBackend {
    config: StubConfig,
}

impl Default for StubBackend {
    fn default() -> Self {
        Self::new(StubConfig::default())
    }
}

impl StubBackend {
    /// Create a new stub backend.
    pub fn new(config: StubConfig) -> Self {
        Self { config }
    }

    /// Create a fast stub backend for testing.
    pub fn fast() -> Self {
        Self::new(StubConfig::fast())
    }

    /// Create a rejecting stub backend for testing.
    pub fn rejecting() -> Self {
        Self::new(StubConfig::rejecting())
    }

    /// Compute LogUp accumulator for dependency verification.
    fn compute_logup_accumulator(&self, transactions: &[GhostTransaction]) -> B256 {
        let mut hasher = Keccak256::new();

        for tx in transactions {
            for provision in &tx.provisions {
                hasher.update(b"P");
                hasher.update(provision.hash.as_slice());
            }
            for requirement in &tx.dependencies {
                hasher.update(b"R");
                hasher.update(requirement.hash.as_slice());
            }
        }

        B256::from_slice(&hasher.finalize())
    }
}

#[async_trait]
impl Backend for StubBackend {
    type Field = StubField;
    type Config = StubConfig;
    type ProvingKey = StubProvingKey;
    type VerificationKey = StubVerificationKey;
    type BusAccumulator = StubBusAccumulator;

    fn backend_id(&self) -> &'static str {
        STUB_BACKEND_ID
    }

    fn version(&self) -> u8 {
        STUB_VERSION
    }

    fn config(&self) -> &Self::Config {
        &self.config
    }

    async fn setup<C: ChipSet<Self::Field>>(
        &self,
        _chip_set: &C,
    ) -> Result<(Self::ProvingKey, Self::VerificationKey)> {
        Ok((StubProvingKey, StubVerificationKey))
    }

    async fn prove_leaf(&self, witness: &LeafWitness) -> Result<LeafProof> {
        let tx = &witness.transaction;

        debug!(tx_id = %tx.id, "Generating stub leaf proof");

        // Simulate proving time
        if !self.config.prove_time.is_zero() {
            let prove_time = self.config.prove_time;
            task::spawn_blocking(move || {
                std::thread::sleep(prove_time);
            })
            .await
            .map_err(|e| GhostPoolError::Internal(e.to_string()))?;
        }

        // Generate deterministic "proof" from transaction data
        let mut hasher = Keccak256::new();
        hasher.update(b"STUB_LEAF_PROOF_V1");
        hasher.update(tx.id.as_slice());
        hasher.update(tx.nullifier.as_slice());
        hasher.update(&tx.encrypted_blob);

        let seed = B256::from_slice(&hasher.finalize());

        // Create proof data (256 bytes for stub)
        let mut proof_data = Vec::with_capacity(256);
        for i in 0..256 {
            proof_data.push(seed[i % 32]);
        }

        // Compute public inputs commitment
        let mut hasher = Keccak256::new();
        hasher.update(tx.id.as_slice());
        hasher.update(tx.meta.sender_commitment.as_slice());
        hasher.update(tx.nullifier.as_slice());
        let public_inputs_commitment = B256::from_slice(&hasher.finalize());

        Ok(LeafProof::new(
            Bytes::from(proof_data),
            public_inputs_commitment,
            STUB_BACKEND_ID,
            STUB_VERSION,
        ))
    }

    async fn verify_leaf(
        &self,
        proof: &LeafProof,
        _public_inputs: &LeafPublicInputs,
    ) -> Result<bool> {
        // Simulate verification time
        if !self.config.verify_time.is_zero() {
            let verify_time = self.config.verify_time;
            task::spawn_blocking(move || {
                std::thread::sleep(verify_time);
            })
            .await
            .map_err(|e| GhostPoolError::Internal(e.to_string()))?;
        }

        if self.config.reject_all {
            return Ok(false);
        }

        // Basic validity checks
        if proof.data.is_empty() {
            return Ok(false);
        }

        if proof.backend != STUB_BACKEND_ID {
            return Ok(false);
        }

        Ok(true)
    }

    async fn batch_verify_leaves(
        &self,
        proofs: &[LeafProof],
        public_inputs: &[LeafPublicInputs],
    ) -> Result<bool> {
        if proofs.is_empty() {
            return Ok(true);
        }

        // Batch verification is faster: simulate as sqrt(n) time
        if !self.config.verify_time.is_zero() {
            let n = proofs.len();
            let batch_time = self.config.verify_time * ((n as f64).sqrt() as u32).max(1);

            task::spawn_blocking(move || {
                std::thread::sleep(batch_time);
            })
            .await
            .map_err(|e| GhostPoolError::Internal(e.to_string()))?;
        }

        if self.config.reject_all {
            return Ok(false);
        }

        // Check all proofs are valid format
        for (proof, _) in proofs.iter().zip(public_inputs.iter()) {
            if proof.data.is_empty() || proof.backend != STUB_BACKEND_ID {
                return Ok(false);
            }
        }

        Ok(true)
    }

    async fn aggregate(
        &self,
        transactions: &[GhostTransaction],
        leaf_proofs: &[LeafProof],
    ) -> Result<AggregateProof> {
        let tx_count = transactions.len();

        if tx_count == 0 {
            return Err(GhostPoolError::InsufficientTransactionsForAggregation {
                count: 0,
                min: 1,
            });
        }

        if tx_count != leaf_proofs.len() {
            return Err(GhostPoolError::AggregationFailed(format!(
                "Transaction count {} != proof count {}",
                tx_count,
                leaf_proofs.len()
            )));
        }

        if tx_count > self.config.max_batch_size {
            return Err(GhostPoolError::AggregationFailed(format!(
                "Batch size {} exceeds maximum {}",
                tx_count, self.config.max_batch_size
            )));
        }

        info!(tx_count, "Generating stub aggregate proof");

        // Simulate aggregation time
        if !self.config.aggregate_time_per_tx.is_zero() {
            let total_time = self.config.aggregate_time_per_tx * tx_count as u32;
            task::spawn_blocking(move || {
                std::thread::sleep(total_time);
            })
            .await
            .map_err(|e| GhostPoolError::Internal(e.to_string()))?;
        }

        // Compute transaction Merkle root
        let tx_ids: Vec<_> = transactions.iter().map(|tx| tx.id).collect();
        let tx_merkle_root = compute_tx_merkle_root(&tx_ids);

        // Compute LogUp accumulator
        let logup_accumulator = self.compute_logup_accumulator(transactions);

        // Generate deterministic "proof"
        let mut hasher = Keccak256::new();
        hasher.update(b"STUB_AGGREGATE_PROOF_V1");
        hasher.update((tx_count as u64).to_le_bytes());
        hasher.update(tx_merkle_root.as_slice());

        for proof in leaf_proofs {
            hasher.update(&proof.data);
        }

        let seed = B256::from_slice(&hasher.finalize());

        // Create variable-size proof (512 + 32 per tx)
        let proof_size = 512 + tx_count * 32;
        let mut proof_data = Vec::with_capacity(proof_size);
        for i in 0..proof_size {
            proof_data.push(seed[i % 32]);
        }

        Ok(AggregateProof::new(
            Bytes::from(proof_data),
            tx_merkle_root,
            tx_count as u32,
            logup_accumulator,
            STUB_BACKEND_ID,
            STUB_VERSION,
        ))
    }

    async fn verify_aggregate(
        &self,
        proof: &AggregateProof,
        _public_inputs: &AggregatePublicInputs,
    ) -> Result<bool> {
        // Simulate verification time
        if !self.config.verify_time.is_zero() {
            let verify_time = self.config.verify_time;
            task::spawn_blocking(move || {
                std::thread::sleep(verify_time);
            })
            .await
            .map_err(|e| GhostPoolError::Internal(e.to_string()))?;
        }

        if self.config.reject_all {
            return Ok(false);
        }

        // Basic validity checks
        if proof.data.is_empty() {
            return Ok(false);
        }

        if proof.tx_count == 0 {
            return Ok(false);
        }

        if proof.backend != STUB_BACKEND_ID {
            return Ok(false);
        }

        Ok(true)
    }

    fn create_bus_accumulator(&self) -> Self::BusAccumulator {
        StubBusAccumulator::default()
    }

    fn max_aggregation_size(&self) -> usize {
        self.config.max_batch_size
    }

    fn supports_recursion(&self) -> bool {
        false
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Tests
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prover::backend::extract_leaf_public_inputs;
    use crate::types::{GhostTxMeta, LeafStarkProof};
    use alloy_primitives::U256;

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

    fn create_test_witness() -> LeafWitness {
        LeafWitness {
            transaction: create_test_tx(),
            signature_data: Bytes::from(vec![0u8; 65]),
            account_balance: B256::from(U256::from(1_000_000_000_000_000_000u128)),
            account_nonce: 42,
            account_proof: vec![],
        }
    }

    #[tokio::test]
    async fn test_prove_leaf() {
        let backend = StubBackend::fast();
        let witness = create_test_witness();

        let proof = backend.prove_leaf(&witness).await.unwrap();

        assert!(!proof.data.is_empty());
        assert_eq!(proof.backend, STUB_BACKEND_ID);
        assert_eq!(proof.version, STUB_VERSION);
    }

    #[tokio::test]
    async fn test_verify_leaf() {
        let backend = StubBackend::fast();
        let witness = create_test_witness();

        let proof = backend.prove_leaf(&witness).await.unwrap();
        let public_inputs = extract_leaf_public_inputs(&witness.transaction, B256::ZERO);

        let valid = backend.verify_leaf(&proof, &public_inputs).await.unwrap();
        assert!(valid);
    }

    #[tokio::test]
    async fn test_aggregate() {
        let backend = StubBackend::fast();

        let txs: Vec<_> = (0..5).map(|_| create_test_tx()).collect();
        let mut leaf_proofs = Vec::new();

        for tx in &txs {
            let witness = LeafWitness {
                transaction: tx.clone(),
                signature_data: Bytes::new(),
                account_balance: B256::ZERO,
                account_nonce: 0,
                account_proof: vec![],
            };
            leaf_proofs.push(backend.prove_leaf(&witness).await.unwrap());
        }

        let agg_proof = backend.aggregate(&txs, &leaf_proofs).await.unwrap();

        assert_eq!(agg_proof.tx_count, 5);
        assert!(!agg_proof.data.is_empty());
        assert_ne!(agg_proof.tx_merkle_root, B256::ZERO);
    }

    #[tokio::test]
    async fn test_rejecting_backend() {
        let backend = StubBackend::rejecting();
        let witness = create_test_witness();

        let proof = backend.prove_leaf(&witness).await.unwrap();
        let public_inputs = extract_leaf_public_inputs(&witness.transaction, B256::ZERO);

        let valid = backend.verify_leaf(&proof, &public_inputs).await.unwrap();
        assert!(!valid);
    }

    #[tokio::test]
    async fn test_batch_verify() {
        let backend = StubBackend::fast();

        let mut proofs = Vec::new();
        let mut inputs = Vec::new();

        for _ in 0..10 {
            let witness = create_test_witness();
            let proof = backend.prove_leaf(&witness).await.unwrap();
            let public_inputs = extract_leaf_public_inputs(&witness.transaction, B256::ZERO);
            proofs.push(proof);
            inputs.push(public_inputs);
        }

        let valid = backend.batch_verify_leaves(&proofs, &inputs).await.unwrap();
        assert!(valid);
    }

    #[test]
    fn test_backend_id() {
        let backend = StubBackend::default();
        assert_eq!(backend.backend_id(), STUB_BACKEND_ID);
        assert_eq!(backend.version(), STUB_VERSION);
    }
}
