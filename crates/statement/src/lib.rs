//! Native reference checker for the GhostPool leaf statement.
//!
//! This crate is synchronous and deterministic. It does not fetch witnesses,
//! query RPC, or depend on validator state.

mod account;
mod config;
mod error;
mod native;
mod report;
#[cfg(test)]
mod tests;
mod tx;
mod witness;

pub use config::{StatementConfig, StatementLimits};
pub use error::StatementError;
pub use native::{NativeChecker, NativeStatementChecker};
pub use report::StatementReport;
pub use witness::{AccountProofWitness, EncryptionBindingWitness, LeafWitness, NullifierWitness};
