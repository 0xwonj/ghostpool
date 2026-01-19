//! Prover Module - ZKP abstraction for GhostPool.
//!
//! This module provides a modular, backend-agnostic interface for zero-knowledge proofs.
//! Different backends (Plonky3, Stub) implement the unified `Backend` trait.
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────────┐
//! │                           Prover Module                                     │
//! ├─────────────────────────────────────────────────────────────────────────────┤
//! │                                                                             │
//! │  ┌─────────────────┐   ┌─────────────────┐                                  │
//! │  │   backend.rs    │   │     air.rs      │                                  │
//! │  │                 │   │                 │                                  │
//! │  │  • Backend      │   │  • FieldElement │                                  │
//! │  │  • LeafProof    │   │  • Chip         │                                  │
//! │  │  • AggProof     │   │  • BusAccum     │                                  │
//! │  │  • Witness      │   │  • ChipSet      │                                  │
//! │  └─────────────────┘   └─────────────────┘                                  │
//! │           │                    │                                            │
//! │           └────────────────────┴──────────────────┐                         │
//! │                                │                  │                         │
//! │           ┌────────────────────┼──────────────────┘                         │
//! │           ▼                    ▼                                            │
//! │  ┌─────────────────┐   ┌─────────────────┐                                  │
//! │  │    stub.rs      │   │   plonky3/      │                                  │
//! │  │   (testing)     │   │  (production)   │                                  │
//! │  └─────────────────┘   └─────────────────┘                                  │
//! │                              │                                              │
//! │                    ┌─────────┴─────────┐                                    │
//! │                    ▼                   ▼                                    │
//! │           ┌─────────────────┐   ┌─────────────────┐                         │
//! │           │    chips/       │   │    bus.rs       │                         │
//! │           │                 │   │                 │                         │
//! │           │  • KeccakChip   │   │  • LogUp Bus    │                         │
//! │           │  • EcdsaChip    │   │  • Accumulator  │                         │
//! │           │  • DepChip      │   │                 │                         │
//! │           └─────────────────┘   └─────────────────┘                         │
//! └─────────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! ## Usage
//!
//! ```ignore
//! use ghostpool::prover::{Backend, StubBackend, Plonky3Backend};
//!
//! // For testing
//! let backend = StubBackend::fast();
//!
//! // For production (when plonky3 is integrated)
//! let backend = Plonky3Backend::default();
//!
//! // Generate a proof
//! let proof = backend.prove_leaf(&witness).await?;
//!
//! // Verify the proof
//! let valid = backend.verify_leaf(&proof, &inputs).await?;
//! ```

// Core abstractions
pub mod air;
pub mod backend;

// Implementations
pub mod plonky3;
mod stub;

// Re-exports from backend (primary public API)
pub use backend::{
    AggregateProof, AggregatePublicInputs, Backend, BackendConfig, BackendType, LeafProof,
    LeafPublicInputs, LeafWitness, compute_tx_merkle_root, extract_leaf_public_inputs,
};

// Re-exports from stub (testing)
pub use stub::{StubBackend, StubBusAccumulator, StubConfig, StubField};

// Re-exports from plonky3 (production)
pub use plonky3::{GoldilocksField, Plonky3Backend, Plonky3BusAccumulator, Plonky3Config};

// Re-exports from air (for custom chip development)
pub use air::{
    BusAccumulator, BusId, BusMessage, Chip, ChipSet, ChipWitness, DependencyWitness, EcdsaWitness,
    ExtensionField, FieldElement, LeafChipSet, LeafChipWitness, MptWitness, ProvingKey, TraceRow,
    VerificationKey,
};
