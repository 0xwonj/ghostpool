//! Composed proof circuits.
//!
//! Circuits combine multiple chips into complete proof systems:
//! - Leaf circuit: ECDSA + Keccak + MPT for transaction validity
//! - Dep circuit: Poseidon2 Merkle membership for dependency proofs

pub mod dep;
pub mod leaf;
