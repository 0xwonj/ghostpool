//! Plonky3 backend implementation.
//!
//! This module provides integration with the Plonky3 proving system.
//! Plonky3 is chosen for GhostPool due to its excellent Keccak performance.
//!
//! ## Architecture
//!
//! ```text
//! ┌─────────────────────────────────────────────────────────────────────────────┐
//! │                         Plonky3 Backend                                     │
//! │                                                                             │
//! │  ┌─────────────────────────────────────────────────────────────────────┐    │
//! │  │                         ChipSet                                     │    │
//! │  │  ┌───────────┐  ┌───────────┐  ┌───────────┐  ┌───────────┐        │    │
//! │  │  │ Keccak    │  │  ECDSA    │  │    Dep    │  │    Agg    │        │    │
//! │  │  │  Chip     │  │  Chip     │  │   Chip    │  │   Chip    │        │    │
//! │  │  │ (SP1)     │  │ (secp256k1)│  │ (LogUp)  │  │(recursive)│        │    │
//! │  │  └─────┬─────┘  └─────┬─────┘  └─────┬─────┘  └─────┬─────┘        │    │
//! │  │        │              │              │              │              │    │
//! │  │        └──────────────┴──────┬───────┴──────────────┘              │    │
//! │  │                              │                                     │    │
//! │  │                        ┌─────▼─────┐                                │    │
//! │  │                        │  LogUp    │                                │    │
//! │  │                        │   Bus     │                                │    │
//! │  │                        └───────────┘                                │    │
//! │  └─────────────────────────────────────────────────────────────────────┘    │
//! │                                                                             │
//! │  Field: Goldilocks (p = 2^64 - 2^32 + 1)                                   │
//! │  Hash: Poseidon2 (internal), Keccak (Ethereum compatibility)               │
//! │  Commitment: FRI-based polynomial commitment                               │
//! └─────────────────────────────────────────────────────────────────────────────┘
//! ```
//!
//! ## Implementation Status
//!
//! - [ ] Add plonky3 dependency
//! - [ ] Implement Goldilocks field wrapper
//! - [ ] Implement Keccak chip (from SP1)
//! - [ ] Implement ECDSA chip
//! - [ ] Implement Dependency chip
//! - [ ] Implement recursive aggregation
//!
//! ## Dependencies
//!
//! When implementing, add to Cargo.toml:
//! ```toml
//! # plonky3 = { git = "https://github.com/Plonky3/Plonky3", features = ["parallel"] }
//! ```

mod backend;
mod bus;
mod chips;
mod config;
mod field;

pub use backend::Plonky3Backend;
pub use bus::Plonky3BusAccumulator;
pub use config::Plonky3Config;
pub use field::GoldilocksField;
