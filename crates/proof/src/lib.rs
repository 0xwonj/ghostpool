//! # ghostpool-proof
//!
//! Leaf-proof verification boundary for the base GhostPool protocol.
//!
//! This crate intentionally exposes only the verifier interface used by
//! mempool admission. Production proving and recursive aggregation are archived
//! until the base protocol is stable.

mod statement;
mod stub;
mod traits;

pub use statement::*;
pub use stub::StubBackend;
pub use traits::*;
