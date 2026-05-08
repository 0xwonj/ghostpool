//! Plonky3 AIR chip implementations.
//!
//! Each chip constrains a specific cryptographic operation:
//! - Keccak256 hashing (Phase 6)
//! - Non-native field arithmetic (Phase 7)
//! - ECDSA signature verification (Phase 8)
//! - MPT inclusion proofs (Phase 9)
//! - Poseidon2 native hash (Phase H)

pub mod ecdsa;
pub mod keccak;
pub mod mpt;
pub mod nonnative;
pub mod poseidon2;
pub mod range_check;
pub mod secp256k1;
