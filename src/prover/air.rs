//! AIR (Algebraic Intermediate Representation) abstractions for ZKP chips.
//!
//! This module provides the foundational traits for building modular ZK circuits
//! that can work with different backends (Plonky3, etc.).
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────────┐
//! │                           Backend                                           │
//! │  ┌───────────────────────────────────────────────────────────────────────┐  │
//! │  │                         ChipSet                                       │  │
//! │  │  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────┐                   │  │
//! │  │  │   MPT   │  │  ECDSA  │  │  Dep    │  │  Agg    │                   │  │
//! │  │  │  Chip   │  │  Chip   │  │  Chip   │  │  Chip   │                   │  │
//! │  │  └────┬────┘  └────┬────┘  └────┬────┘  └────┬────┘                   │  │
//! │  │       │            │            │            │                        │  │
//! │  │       └────────────┴─────┬──────┴────────────┘                        │  │
//! │  │                          │                                            │  │
//! │  │                    ┌─────▼─────┐                                      │  │
//! │  │                    │  LogUp    │                                      │  │
//! │  │                    │   Bus     │                                      │  │
//! │  │                    └───────────┘                                      │  │
//! │  └───────────────────────────────────────────────────────────────────────┘  │
//! └─────────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! ## Design Principles
//!
//! 1. **Backend Agnostic**: Core traits don't depend on specific ZKP libraries
//! 2. **Modular Chips**: Each cryptographic primitive is a separate chip
//! 3. **LogUp Bus**: Chips communicate via LogUp-based data bus
//! 4. **Field Flexible**: Abstracts over different finite fields

use alloy_primitives::B256;
use std::fmt::Debug;

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Field Abstraction
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// A finite field element that can be used in ZK circuits.
///
/// This trait abstracts over different field implementations:
/// - Goldilocks (64-bit): p = 2^64 - 2^32 + 1
/// - BabyBear (31-bit): p = 2^31 - 2^27 + 1
/// - M31 (31-bit): p = 2^31 - 1
pub trait FieldElement: Clone + Debug + Send + Sync + Default + 'static {
    /// The zero element.
    fn zero() -> Self;

    /// The one element.
    fn one() -> Self;

    /// Add two field elements.
    fn add(&self, other: &Self) -> Self;

    /// Subtract two field elements.
    fn sub(&self, other: &Self) -> Self;

    /// Multiply two field elements.
    fn mul(&self, other: &Self) -> Self;

    /// Compute the multiplicative inverse.
    fn inv(&self) -> Option<Self>;

    /// Convert from a u64 (may overflow for small fields).
    fn from_u64(value: u64) -> Self;

    /// Convert from a u32 (safe for all common fields).
    fn from_u32(value: u32) -> Self;

    /// Convert from bytes (for hashes, etc.).
    fn from_bytes(bytes: &[u8]) -> Self;

    /// Number of bits in the field modulus.
    fn modulus_bits() -> usize;
}

/// Extension field for recursive proofs.
pub trait ExtensionField: FieldElement {
    /// The base field type.
    type BaseField: FieldElement;

    /// Extension degree.
    const DEGREE: usize;

    /// Convert from base field.
    fn from_base(base: Self::BaseField) -> Self;
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// LogUp Bus
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Identifier for a LogUp bus channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BusId(pub u32);

impl BusId {
    /// Bus for MPT state data (address → balance, nonce).
    pub const MPT_STATE: Self = Self(1);

    /// Bus for ECDSA verification results.
    pub const ECDSA_RESULT: Self = Self(2);

    /// Bus for dependency provisions (+1 contributions).
    pub const DEP_PROVISION: Self = Self(3);

    /// Bus for dependency requirements (-1 contributions).
    pub const DEP_REQUIREMENT: Self = Self(4);

    /// Bus for nullifier uniqueness.
    pub const NULLIFIER: Self = Self(5);
}

/// A message that can be sent/received on the LogUp bus.
///
/// The LogUp protocol ensures that for each bus, the sum of all
/// 1/(α - message) terms equals zero, where sends contribute +1
/// and receives contribute -1.
#[derive(Debug, Clone)]
pub struct BusMessage<F: FieldElement> {
    /// The bus this message is for.
    pub bus: BusId,

    /// The message data as field elements.
    pub data: Vec<F>,

    /// Whether this is a send (+1) or receive (-1).
    pub is_send: bool,
}

/// Accumulates LogUp contributions from multiple chips.
///
/// At the end of proving, all bus accumulators must sum to zero
/// for the proof to be valid (balanced sends and receives).
pub trait BusAccumulator<F: FieldElement>: Debug + Send + Sync {
    /// Add a send contribution to the bus.
    fn send(&mut self, bus: BusId, data: &[F], alpha: &F);

    /// Add a receive contribution to the bus.
    fn receive(&mut self, bus: BusId, data: &[F], alpha: &F);

    /// Get the current accumulator value for a bus.
    fn get(&self, bus: BusId) -> F;

    /// Check if all buses are balanced (sum to zero).
    fn is_balanced(&self) -> bool;

    /// Finalize and return the commitment to all bus states.
    fn finalize(&self) -> B256;
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Chip Abstraction
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// A row of trace data for a chip.
pub trait TraceRow<F: FieldElement>: Clone + Debug + Send + Sync {
    /// Number of columns in this row.
    fn width(&self) -> usize;

    /// Get a specific column value.
    fn get(&self, col: usize) -> &F;

    /// Set a specific column value.
    fn set(&mut self, col: usize, value: F);
}

/// Witness data for generating a chip's trace.
pub trait ChipWitness: Debug + Send + Sync {
    /// Unique identifier for this witness type.
    fn witness_type(&self) -> &'static str;
}

/// A chip represents a single AIR (Algebraic Intermediate Representation).
///
/// Each chip handles a specific cryptographic or logical operation:
/// - MPT verification
/// - ECDSA signature verification
/// - Dependency tracking (LogUp accumulation)
/// - Nullifier uniqueness checking
pub trait Chip<F: FieldElement>: Debug + Send + Sync {
    /// The witness type this chip accepts.
    type Witness: ChipWitness;

    /// The trace row type for this chip.
    type Row: TraceRow<F>;

    /// Unique identifier for this chip.
    fn chip_id(&self) -> &'static str;

    /// Number of columns in the main trace.
    fn trace_width(&self) -> usize;

    /// Generate the trace rows from witness data.
    fn generate_trace(&self, witness: &Self::Witness) -> Vec<Self::Row>;

    /// Get the buses this chip sends to.
    fn sends_to(&self) -> &[BusId];

    /// Get the buses this chip receives from.
    fn receives_from(&self) -> &[BusId];

    /// Maximum constraint degree for this chip.
    fn max_constraint_degree(&self) -> usize;
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Specific Chip Types for GhostPool
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Witness for MPT (Merkle Patricia Trie) verification.
#[derive(Debug, Clone)]
pub struct MptWitness {
    /// State root being verified against.
    pub state_root: B256,

    /// Address being looked up.
    pub address: B256,

    /// Expected balance (result of lookup).
    pub balance: B256,

    /// Expected nonce (result of lookup).
    pub nonce: u64,

    /// Merkle proof nodes.
    pub proof_nodes: Vec<B256>,
}

impl ChipWitness for MptWitness {
    fn witness_type(&self) -> &'static str {
        "mpt"
    }
}

/// Witness for ECDSA signature verification.
#[derive(Debug, Clone)]
pub struct EcdsaWitness {
    /// Message hash that was signed.
    pub message_hash: B256,

    /// Signature r component.
    pub sig_r: B256,

    /// Signature s component.
    pub sig_s: B256,

    /// Recovery id (v).
    pub recovery_id: u8,

    /// Expected public key (to verify against).
    pub expected_pubkey: B256,
}

impl ChipWitness for EcdsaWitness {
    fn witness_type(&self) -> &'static str {
        "ecdsa"
    }
}

/// Witness for dependency chip (LogUp accumulation).
#[derive(Debug, Clone)]
pub struct DependencyWitness {
    /// Transaction ID.
    pub tx_id: B256,

    /// Provisions this transaction makes (+1 each).
    pub provisions: Vec<B256>,

    /// Requirements this transaction has (-1 each).
    pub requirements: Vec<B256>,

    /// Nullifier for this transaction.
    pub nullifier: B256,

    /// Sender commitment (blinded address).
    pub sender_commitment: B256,
}

impl ChipWitness for DependencyWitness {
    fn witness_type(&self) -> &'static str {
        "dependency"
    }
}

/// Combined witness for a complete leaf proof.
#[derive(Debug, Clone)]
pub struct LeafChipWitness {
    /// MPT verification witness.
    pub mpt: MptWitness,

    /// ECDSA signature witness.
    pub ecdsa: EcdsaWitness,

    /// Dependency tracking witness.
    pub dependency: DependencyWitness,
}

impl ChipWitness for LeafChipWitness {
    fn witness_type(&self) -> &'static str {
        "leaf"
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Chip Set (Combined Chips)
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// A collection of chips that together form a complete proving system.
///
/// The ChipSet manages:
/// - Individual chip traces
/// - LogUp bus connections between chips
/// - Combined trace generation
pub trait ChipSet<F: FieldElement>: Debug + Send + Sync {
    /// Get the list of chip IDs in this set.
    fn chip_ids(&self) -> Vec<&'static str>;

    /// Total trace width across all chips.
    fn total_trace_width(&self) -> usize;

    /// Get all bus IDs used by this chip set.
    fn bus_ids(&self) -> Vec<BusId>;

    /// Verify that all bus connections are balanced.
    fn verify_bus_balance(&self) -> bool;
}

/// Standard chip set for GhostPool leaf proofs.
#[derive(Debug)]
pub struct LeafChipSet {
    /// Chip IDs in this set.
    chip_ids: Vec<&'static str>,
    /// Total trace width.
    total_width: usize,
}

impl Default for LeafChipSet {
    fn default() -> Self {
        Self {
            chip_ids: vec!["keccak", "ecdsa", "dependency"],
            total_width: 200 + 128 + 32, // Keccak + ECDSA + Dependency
        }
    }
}

impl LeafChipSet {
    /// Get the list of chip IDs in this set.
    pub fn chip_ids(&self) -> &[&'static str] {
        &self.chip_ids
    }

    /// Total trace width across all chips.
    pub fn total_trace_width(&self) -> usize {
        self.total_width
    }
}

impl<F: FieldElement> ChipSet<F> for LeafChipSet {
    fn chip_ids(&self) -> Vec<&'static str> {
        self.chip_ids.clone()
    }

    fn total_trace_width(&self) -> usize {
        self.total_width
    }

    fn bus_ids(&self) -> Vec<BusId> {
        vec![
            BusId::MPT_STATE,
            BusId::ECDSA_RESULT,
            BusId::DEP_PROVISION,
            BusId::DEP_REQUIREMENT,
            BusId::NULLIFIER,
        ]
    }

    fn verify_bus_balance(&self) -> bool {
        // Placeholder: actual verification happens during proof generation
        true
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Proving Key & Verification Key
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Proving key for a chip set.
///
/// Contains precomputed data needed for efficient proving.
pub trait ProvingKey: Debug + Send + Sync {
    /// Size of the proving key in bytes.
    fn size(&self) -> usize;

    /// Serialize the proving key.
    fn to_bytes(&self) -> Vec<u8>;

    /// Deserialize a proving key.
    fn from_bytes(bytes: &[u8]) -> Option<Self>
    where
        Self: Sized;
}

/// Verification key for a chip set.
///
/// Contains the minimal data needed to verify proofs.
pub trait VerificationKey: Debug + Send + Sync + Clone {
    /// Size of the verification key in bytes.
    fn size(&self) -> usize;

    /// Serialize the verification key.
    fn to_bytes(&self) -> Vec<u8>;

    /// Deserialize a verification key.
    fn from_bytes(bytes: &[u8]) -> Option<Self>
    where
        Self: Sized;

    /// Hash of the verification key (for commitment).
    fn hash(&self) -> B256;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bus_id_constants() {
        assert_ne!(BusId::MPT_STATE, BusId::ECDSA_RESULT);
        assert_ne!(BusId::DEP_PROVISION, BusId::DEP_REQUIREMENT);
    }

    #[test]
    fn test_mpt_witness() {
        let witness = MptWitness {
            state_root: B256::ZERO,
            address: B256::ZERO,
            balance: B256::ZERO,
            nonce: 0,
            proof_nodes: vec![],
        };
        assert_eq!(witness.witness_type(), "mpt");
    }

    #[test]
    fn test_leaf_chip_set() {
        let chip_set = LeafChipSet::default();
        assert_eq!(chip_set.chip_ids().len(), 3);
        assert!(chip_set.total_trace_width() > 0);
    }
}
