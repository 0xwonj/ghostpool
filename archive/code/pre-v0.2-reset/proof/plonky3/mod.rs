//! Plonky3 STARK proof backend for GhostPool.
//!
//! Uses BabyBear (31-bit prime field) for AIR constraints with
//! Poseidon2 for in-circuit hashing and Keccak256 for Ethereum compatibility.

pub mod air;
pub mod backend;
pub mod chips;
pub mod circuits;
pub mod config;
pub mod field;
pub mod proof_format;
pub mod prover;
pub mod types;
pub mod witness;
