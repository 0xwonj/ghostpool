//! Native reference checker for the GhostPool leaf statement.
//!
//! This crate is synchronous and deterministic. It does not fetch witnesses,
//! query RPC, or depend on validator state.

mod account;
mod config;
mod error;
mod header;
mod native;
mod report;
#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;
#[cfg(test)]
mod tests;
mod tx;
mod witness;

pub use account::verify_account_proof_witness;
pub use config::{
    DOMAIN_STATEMENT_LIMITS_HASH, StatementConfig, StatementLimits, encode_statement_limits,
    statement_limits_hash,
};
pub use error::StatementError;
pub use header::verify_anchor_header_witness;
pub use native::{NativeChecker, NativeStatementChecker};
pub use report::StatementReport;
pub use witness::{AccountProofWitness, EncryptionBindingWitness, LeafWitness, NullifierWitness};
