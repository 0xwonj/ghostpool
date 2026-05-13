//! # ghostpool-primitives
//!
//! Core data types and canonical encoding for the base GhostPool admission
//! protocol.
//!
//! The active protocol deliberately keeps only the head-of-line encrypted
//! mempool path:
//!
//! `encrypted envelope -> fresh canonical anchor -> leaf proof -> nullifier key`

mod artifact;
mod binding;
mod commitment;
mod encoding;
mod envelope;
mod meta;
mod nullifier;
mod proof;

pub use artifact::*;
pub use binding::*;
pub use commitment::*;
pub use encoding::*;
pub use envelope::*;
pub use meta::*;
pub use nullifier::*;
pub use proof::*;
