//! Backend abstraction for ZKP proving systems.
//!
//! This module provides the unified interface for all ZKP operations in GhostPool.
//! Different backends (Plonky3, Mock/Stub) implement the `Backend` trait.
//!
//! ## Architecture
//!
//! ```text
//! ┌──────────────────────────────────────────────────────────┐
//! │                     Backend Trait                        │
//! │                                                          │
//! │  prove_leaf(witness) → LeafProof                         │
//! │  verify_leaf(proof, inputs) → bool                       │
//! │  aggregate(proofs) → AggregateProof                      │
//! │  verify_aggregate(proof, inputs) → bool                  │
//! └──────────────────────────────────────────────────────────┘
//!                              │
//!          ┌───────────────────┴───────────────────┐
//!          ▼                                       ▼
//!    ┌──────────┐                            ┌──────────┐
//!    │ Plonky3  │                            │   Stub   │
//!    │ Backend  │                            │ Backend  │
//!    └──────────┘                            └──────────┘
//! ```

use super::air::{BusAccumulator, ChipSet, FieldElement, ProvingKey, VerificationKey};
use crate::error::Result;
use crate::types::{GhostTransaction, GhostTxId};

use alloy_primitives::{B256, Bytes};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};
use std::fmt::Debug;

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Proof Types (Backend-Agnostic)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// A leaf proof for a single transaction.
///
/// This is a backend-agnostic container that holds proof data from any backend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafProof {
    /// Serialized proof data (format depends on backend).
    pub data: Bytes,

    /// Commitment to public inputs.
    pub public_inputs_commitment: B256,

    /// Backend identifier (e.g., "stub", "plonky3").
    pub backend: String,

    /// Proof format version.
    pub version: u8,
}

impl LeafProof {
    /// Create a new leaf proof.
    pub fn new(data: Bytes, public_inputs_commitment: B256, backend: &str, version: u8) -> Self {
        Self {
            data,
            public_inputs_commitment,
            backend: backend.to_string(),
            version,
        }
    }

    /// Size of the proof in bytes.
    pub fn size(&self) -> usize {
        self.data.len()
    }
}

/// An aggregate proof combining multiple leaf proofs.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateProof {
    /// Serialized recursive proof data.
    pub data: Bytes,

    /// Merkle root of included transaction IDs.
    pub tx_merkle_root: B256,

    /// Number of transactions included.
    pub tx_count: u32,

    /// LogUp accumulator for dependency verification.
    pub logup_accumulator: B256,

    /// Backend identifier.
    pub backend: String,

    /// Proof format version.
    pub version: u8,
}

impl AggregateProof {
    /// Create a new aggregate proof.
    pub fn new(
        data: Bytes,
        tx_merkle_root: B256,
        tx_count: u32,
        logup_accumulator: B256,
        backend: &str,
        version: u8,
    ) -> Self {
        Self {
            data,
            tx_merkle_root,
            tx_count,
            logup_accumulator,
            backend: backend.to_string(),
            version,
        }
    }

    /// Size of the proof in bytes.
    pub fn size(&self) -> usize {
        self.data.len()
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Public Inputs
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Public inputs for a leaf proof.
///
/// These are the values that the proof attests to without revealing private data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafPublicInputs {
    /// Transaction ID (hash of encrypted blob).
    pub tx_id: GhostTxId,

    /// Sender commitment (blinded address).
    pub sender_commitment: B256,

    /// Nullifier for double-spend prevention.
    pub nullifier: B256,

    /// Maximum gas price (public for ordering).
    pub max_gas_price: B256,

    /// Occupancy fee paid.
    pub occupancy_fee: B256,

    /// State root at proof generation time.
    pub state_root: B256,
}

impl LeafPublicInputs {
    /// Compute commitment hash of public inputs.
    pub fn commitment(&self) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(self.tx_id.as_slice());
        hasher.update(self.sender_commitment.as_slice());
        hasher.update(self.nullifier.as_slice());
        hasher.update(self.max_gas_price.as_slice());
        hasher.update(self.occupancy_fee.as_slice());
        hasher.update(self.state_root.as_slice());
        B256::from_slice(&hasher.finalize())
    }
}

/// Public inputs for an aggregate proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregatePublicInputs {
    /// Merkle root of all transaction IDs.
    pub tx_merkle_root: B256,

    /// Number of transactions.
    pub tx_count: u32,

    /// LogUp accumulator value (must be zero for valid batch).
    pub logup_accumulator: B256,

    /// State root used for validation.
    pub state_root: B256,
}

impl AggregatePublicInputs {
    /// Compute commitment hash of public inputs.
    pub fn commitment(&self) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(self.tx_merkle_root.as_slice());
        hasher.update(self.tx_count.to_le_bytes());
        hasher.update(self.logup_accumulator.as_slice());
        hasher.update(self.state_root.as_slice());
        B256::from_slice(&hasher.finalize())
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Witness Types
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Private witness for leaf proof generation.
///
/// Contains all the private data needed to generate a proof.
#[derive(Debug, Clone)]
pub struct LeafWitness {
    /// The transaction being proven.
    pub transaction: GhostTransaction,

    /// Sender's private key or signature data.
    pub signature_data: Bytes,

    /// Account balance at state root.
    pub account_balance: B256,

    /// Account nonce at state root.
    pub account_nonce: u64,

    /// Merkle proof for account state.
    pub account_proof: Vec<B256>,
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Backend Configuration
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Configuration for a ZKP backend.
pub trait BackendConfig: Debug + Clone + Send + Sync + Default {
    /// Security level in bits.
    fn security_bits(&self) -> usize;

    /// Number of FRI queries (for STARK-based systems).
    fn num_fri_queries(&self) -> usize;

    /// Log of the blowup factor.
    fn log_blowup_factor(&self) -> usize;

    /// Whether to enable proof compression.
    fn compress_proofs(&self) -> bool;

    /// Maximum trace length (log2).
    fn max_trace_log_length(&self) -> usize;
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Backend Trait (Unified Interface)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// A ZKP backend that can generate and verify proofs.
///
/// This is the unified interface for all ZKP operations in GhostPool.
/// Different backends (Plonky3, Stub) implement this trait.
#[async_trait]
pub trait Backend: Debug + Send + Sync {
    /// The field type used by this backend.
    type Field: FieldElement;

    /// The configuration type for this backend.
    type Config: BackendConfig;

    /// The proving key type.
    type ProvingKey: ProvingKey;

    /// The verification key type.
    type VerificationKey: VerificationKey;

    /// The bus accumulator type.
    type BusAccumulator: BusAccumulator<Self::Field>;

    // ─────────────────────────────────────────────────────────────────────────
    // Identity
    // ─────────────────────────────────────────────────────────────────────────

    /// Backend identifier (e.g., "plonky3", "stub").
    fn backend_id(&self) -> &'static str;

    /// Backend version.
    fn version(&self) -> u8;

    /// Get the current configuration.
    fn config(&self) -> &Self::Config;

    // ─────────────────────────────────────────────────────────────────────────
    // Setup
    // ─────────────────────────────────────────────────────────────────────────

    /// Perform trusted setup for a chip set.
    ///
    /// For STARK-based systems, this is typically just parameter generation.
    async fn setup<C: ChipSet<Self::Field>>(
        &self,
        chip_set: &C,
    ) -> Result<(Self::ProvingKey, Self::VerificationKey)>;

    // ─────────────────────────────────────────────────────────────────────────
    // Leaf Proof Operations
    // ─────────────────────────────────────────────────────────────────────────

    /// Generate a leaf proof for a single transaction.
    ///
    /// The proof attests to:
    /// - Valid ECDSA signature (without revealing signer)
    /// - Sufficient balance for occupancy fee (75%)
    /// - Valid nonce
    /// - Fresh nullifier
    async fn prove_leaf(&self, witness: &LeafWitness) -> Result<LeafProof>;

    /// Verify a leaf proof.
    async fn verify_leaf(
        &self,
        proof: &LeafProof,
        public_inputs: &LeafPublicInputs,
    ) -> Result<bool>;

    /// Batch verify multiple leaf proofs (more efficient for some backends).
    async fn batch_verify_leaves(
        &self,
        proofs: &[LeafProof],
        public_inputs: &[LeafPublicInputs],
    ) -> Result<bool> {
        // Default: verify one by one
        for (proof, inputs) in proofs.iter().zip(public_inputs.iter()) {
            if !self.verify_leaf(proof, inputs).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Aggregate Proof Operations
    // ─────────────────────────────────────────────────────────────────────────

    /// Aggregate multiple leaf proofs into a single proof.
    ///
    /// The aggregate proof attests to:
    /// - All leaf proofs are valid
    /// - LogUp accumulator is balanced (dependencies satisfied)
    /// - No duplicate nullifiers in batch
    async fn aggregate(
        &self,
        transactions: &[GhostTransaction],
        leaf_proofs: &[LeafProof],
    ) -> Result<AggregateProof>;

    /// Verify an aggregate proof.
    async fn verify_aggregate(
        &self,
        proof: &AggregateProof,
        public_inputs: &AggregatePublicInputs,
    ) -> Result<bool>;

    // ─────────────────────────────────────────────────────────────────────────
    // Utilities
    // ─────────────────────────────────────────────────────────────────────────

    /// Create a new bus accumulator.
    fn create_bus_accumulator(&self) -> Self::BusAccumulator;

    /// Maximum number of proofs that can be aggregated at once.
    fn max_aggregation_size(&self) -> usize;

    /// Whether this backend supports recursive aggregation natively.
    fn supports_recursion(&self) -> bool;
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Backend Registry
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Available backend types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BackendType {
    /// Stub backend for testing.
    Stub,
    /// Plonky3 backend (production).
    Plonky3,
}

impl BackendType {
    /// Get the string identifier for this backend type.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stub => "stub",
            Self::Plonky3 => "plonky3",
        }
    }
}

impl std::str::FromStr for BackendType {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "stub" | "mock" | "test" => Ok(Self::Stub),
            "plonky3" | "p3" => Ok(Self::Plonky3),
            _ => Err(format!("unknown backend type: {}", s)),
        }
    }
}

impl std::fmt::Display for BackendType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Helper Functions
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Extract public inputs from a transaction.
pub fn extract_leaf_public_inputs(tx: &GhostTransaction, state_root: B256) -> LeafPublicInputs {
    LeafPublicInputs {
        tx_id: tx.id,
        sender_commitment: tx.meta.sender_commitment,
        nullifier: tx.nullifier,
        max_gas_price: B256::from(tx.meta.max_gas_price),
        occupancy_fee: B256::from(tx.meta.occupancy_fee),
        state_root,
    }
}

/// Compute Merkle root of transaction IDs.
pub fn compute_tx_merkle_root(tx_ids: &[GhostTxId]) -> B256 {
    if tx_ids.is_empty() {
        return B256::ZERO;
    }

    if tx_ids.len() == 1 {
        return tx_ids[0];
    }

    let mut current_level: Vec<B256> = tx_ids.to_vec();

    while current_level.len() > 1 {
        let mut next_level = Vec::with_capacity(current_level.len().div_ceil(2));

        for chunk in current_level.chunks(2) {
            let left = chunk[0];
            let right = chunk.get(1).copied().unwrap_or(left);

            let mut hasher = Keccak256::new();
            hasher.update(left.as_slice());
            hasher.update(right.as_slice());
            next_level.push(B256::from_slice(&hasher.finalize()));
        }

        current_level = next_level;
    }

    current_level[0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backend_type_conversion() {
        assert_eq!(BackendType::Stub.as_str(), "stub");
        assert_eq!(BackendType::Plonky3.as_str(), "plonky3");

        assert_eq!("plonky3".parse::<BackendType>(), Ok(BackendType::Plonky3));
        assert_eq!("p3".parse::<BackendType>(), Ok(BackendType::Plonky3));
        assert_eq!("stub".parse::<BackendType>(), Ok(BackendType::Stub));
        assert!("invalid".parse::<BackendType>().is_err());
    }

    #[test]
    fn test_leaf_proof() {
        let proof = LeafProof::new(Bytes::from(vec![1, 2, 3, 4]), B256::ZERO, "stub", 1);
        assert_eq!(proof.size(), 4);
        assert_eq!(proof.backend, "stub");
    }

    #[test]
    fn test_merkle_root_empty() {
        assert_eq!(compute_tx_merkle_root(&[]), B256::ZERO);
    }

    #[test]
    fn test_merkle_root_single() {
        let id = B256::random();
        assert_eq!(compute_tx_merkle_root(&[id]), id);
    }

    #[test]
    fn test_merkle_root_multiple() {
        let ids: Vec<_> = (0..4).map(|_| B256::random()).collect();
        let root = compute_tx_merkle_root(&ids);
        assert_ne!(root, B256::ZERO);
    }

    #[test]
    fn test_leaf_public_inputs_commitment() {
        let inputs = LeafPublicInputs {
            tx_id: B256::random(),
            sender_commitment: B256::random(),
            nullifier: B256::random(),
            max_gas_price: B256::ZERO,
            occupancy_fee: B256::ZERO,
            state_root: B256::ZERO,
        };
        let commitment = inputs.commitment();
        assert_ne!(commitment, B256::ZERO);
    }
}
