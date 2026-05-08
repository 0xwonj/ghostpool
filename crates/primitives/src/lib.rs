//! # ghostpool-primitives
//!
//! Core data types and domain-separated commitment helpers for the base
//! GhostPool admission protocol.
//!
//! The active protocol deliberately keeps only the head-of-line encrypted
//! mempool path:
//!
//! `encrypted envelope -> fresh canonical anchor -> leaf proof -> nullifier key`

mod binding;
mod envelope;
mod hash;
mod meta;
mod nullifier;
pub mod poseidon2;
mod proof;

pub use binding::*;
pub use envelope::*;
pub use hash::*;
pub use meta::*;
pub use nullifier::*;
pub use proof::*;
