//! Core types for GhostPool transactions and proofs.

use alloy_primitives::{B256, Bytes, U256};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Transaction Identifiers
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Unique identifier for a ghost transaction (hash of encrypted blob).
pub type GhostTxId = B256;

/// Nullifier to prevent double-spending (ZK-derived).
pub type Nullifier = B256;

/// Dependency link hash for LogUp protocol.
pub type DependencyHash = B256;

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// ZKP Types (Stubs for integration with actual STARK libraries)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// A leaf STARK proof for a single transaction.
///
/// This proof attests to:
/// - Valid signature (without revealing signer)
/// - Sufficient balance for 75% occupancy fee
/// - Valid nonce transition
/// - Nullifier freshness
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeafStarkProof {
    /// Serialized proof data
    pub proof_data: Bytes,

    /// Public inputs commitment
    pub public_inputs_hash: B256,

    /// Proof generation timestamp
    pub created_at: u64,

    /// Proof system version
    pub version: u8,
}

impl LeafStarkProof {
    /// Create a stub proof for testing.
    pub fn stub() -> Self {
        Self {
            proof_data: Bytes::from(vec![0u8; 256]),
            public_inputs_hash: B256::ZERO,
            created_at: 0,
            version: 1,
        }
    }

    /// Estimate the size of the proof in bytes.
    pub fn size(&self) -> usize {
        self.proof_data.len() + 32 + 8 + 1
    }
}

/// A recursive aggregate STARK proof combining multiple leaf proofs.
///
/// This proof attests to:
/// - All included transactions have valid leaf proofs
/// - LogUp summation for dependency resolution
/// - Aggregate nullifier set is valid
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AggregateStarkProof {
    /// Serialized recursive proof data
    pub proof_data: Bytes,

    /// Merkle root of included transaction IDs
    pub tx_merkle_root: B256,

    /// Number of transactions included
    pub tx_count: u32,

    /// LogUp accumulator value
    pub logup_accumulator: B256,

    /// Proof generation timestamp
    pub created_at: u64,

    /// Proof system version
    pub version: u8,
}

impl AggregateStarkProof {
    /// Create a stub aggregate proof for testing.
    pub fn stub(tx_count: u32) -> Self {
        Self {
            proof_data: Bytes::from(vec![0u8; 512]),
            tx_merkle_root: B256::ZERO,
            tx_count,
            logup_accumulator: B256::ZERO,
            created_at: 0,
            version: 1,
        }
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Dependency Types for LogUp Hidden Dependencies
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Represents a hidden dependency relationship.
///
/// In the LogUp scheme, dependencies are expressed as:
/// - Positive contribution (+1) for "provides" (parent tx)
/// - Negative contribution (-1) for "requires" (child tx)
///
/// The sum must be zero for valid ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DependencyRole {
    /// This transaction provides a resource (parent)
    Provider,
    /// This transaction requires a resource (child)
    Consumer,
}

/// A single dependency link in the LogUp protocol.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DependencyLink {
    /// Hash identifying this dependency relationship
    pub hash: DependencyHash,

    /// Role of this transaction in the dependency
    pub role: DependencyRole,

    /// Depth in the dependency chain (0 = no dependencies)
    pub depth: u8,
}

impl DependencyLink {
    /// Create a new provider (parent) dependency.
    pub fn provider(hash: DependencyHash) -> Self {
        Self {
            hash,
            role: DependencyRole::Provider,
            depth: 0,
        }
    }

    /// Create a new consumer (child) dependency.
    pub fn consumer(hash: DependencyHash, depth: u8) -> Self {
        Self {
            hash,
            role: DependencyRole::Consumer,
            depth,
        }
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Ghost Transaction
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Encrypted transaction metadata visible to the pool.
///
/// This contains only the information needed for pool management
/// without revealing transaction contents.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhostTxMeta {
    /// Sender address commitment (blinded)
    pub sender_commitment: B256,

    /// Maximum gas willing to pay (public for ordering)
    pub max_gas_price: U256,

    /// Gas limit for the transaction
    pub gas_limit: u64,

    /// Occupancy fee paid (must be >= 75% of max possible)
    pub occupancy_fee: U256,

    /// Expected nonce (for dependency ordering)
    pub nonce_commitment: B256,
}

/// Wire format for ghost transactions (serializable).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GhostTransactionWire {
    /// Unique transaction identifier
    pub id: GhostTxId,

    /// Encrypted transaction blob
    pub encrypted_blob: Bytes,

    /// Nullifier for double-spend prevention
    pub nullifier: Nullifier,

    /// Public metadata for pool ordering
    pub meta: GhostTxMeta,

    /// Leaf STARK proof validating this transaction
    pub leaf_proof: LeafStarkProof,

    /// Dependencies this transaction has (LogUp links)
    pub dependencies: Vec<DependencyLink>,

    /// Resources this transaction provides (LogUp links)
    pub provisions: Vec<DependencyLink>,

    /// Size of the transaction in bytes
    pub size: usize,
}

/// A complete ghost transaction as stored in the pool.
#[derive(Debug, Clone)]
pub struct GhostTransaction {
    /// Unique transaction identifier
    pub id: GhostTxId,

    /// Encrypted transaction blob
    pub encrypted_blob: Bytes,

    /// Nullifier for double-spend prevention
    pub nullifier: Nullifier,

    /// Public metadata for pool ordering
    pub meta: GhostTxMeta,

    /// Leaf STARK proof validating this transaction
    pub leaf_proof: LeafStarkProof,

    /// Dependencies this transaction has (LogUp links)
    pub dependencies: Vec<DependencyLink>,

    /// Resources this transaction provides (LogUp links)
    pub provisions: Vec<DependencyLink>,

    /// When this transaction was received (local, not serialized)
    #[allow(dead_code)]
    received_at: Instant,

    /// Size of the transaction in bytes
    pub size: usize,
}

impl Serialize for GhostTransaction {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        GhostTransactionWire {
            id: self.id,
            encrypted_blob: self.encrypted_blob.clone(),
            nullifier: self.nullifier,
            meta: self.meta.clone(),
            leaf_proof: self.leaf_proof.clone(),
            dependencies: self.dependencies.clone(),
            provisions: self.provisions.clone(),
            size: self.size,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for GhostTransaction {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let wire = GhostTransactionWire::deserialize(deserializer)?;
        Ok(Self {
            id: wire.id,
            encrypted_blob: wire.encrypted_blob,
            nullifier: wire.nullifier,
            meta: wire.meta,
            leaf_proof: wire.leaf_proof,
            dependencies: wire.dependencies,
            provisions: wire.provisions,
            received_at: Instant::now(),
            size: wire.size,
        })
    }
}

impl GhostTransaction {
    /// Create a new ghost transaction.
    pub fn new(
        encrypted_blob: Bytes,
        nullifier: Nullifier,
        meta: GhostTxMeta,
        leaf_proof: LeafStarkProof,
    ) -> Self {
        use sha3::{Digest, Keccak256};

        let size = encrypted_blob.len() + leaf_proof.size() + 256; // approximate

        // Compute transaction ID from encrypted blob
        let id = B256::from_slice(&Keccak256::digest(&encrypted_blob));

        Self {
            id,
            encrypted_blob,
            nullifier,
            meta,
            leaf_proof,
            dependencies: Vec::new(),
            provisions: Vec::new(),
            received_at: Instant::now(),
            size,
        }
    }

    /// Get the time elapsed since this transaction was received.
    pub fn age(&self) -> Duration {
        self.received_at.elapsed()
    }

    /// Check if this transaction has unresolved dependencies.
    pub fn has_unresolved_dependencies(&self) -> bool {
        !self.dependencies.is_empty()
    }

    /// Get the maximum depth of dependencies.
    pub fn max_dependency_depth(&self) -> u8 {
        self.dependencies.iter().map(|d| d.depth).max().unwrap_or(0)
    }

    /// Calculate the priority score for ordering.
    ///
    /// Higher is better. Based on gas price and age.
    pub fn priority_score(&self) -> U256 {
        let age_bonus = self.age().as_secs() as u128;
        self.meta
            .max_gas_price
            .saturating_add(U256::from(age_bonus))
    }

    /// Check if the transaction has been waiting too long.
    pub fn is_expired(&self, timeout: Duration) -> bool {
        self.age() > timeout
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Pool Statistics
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Statistics about the current pool state.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PoolStats {
    /// Number of transactions in verified pool
    pub verified_count: usize,

    /// Number of transactions in orphan pool
    pub orphan_count: usize,

    /// Total bytes in verified pool
    pub verified_size_bytes: usize,

    /// Total bytes in orphan pool
    pub orphan_size_bytes: usize,

    /// Number of unique nullifiers tracked
    pub nullifier_count: usize,

    /// Number of pending dependencies
    pub pending_dependencies: usize,

    /// Transactions processed in the last aggregation tick
    pub last_tick_processed: usize,

    /// Time of last aggregation tick
    pub last_tick_timestamp: u64,
}
