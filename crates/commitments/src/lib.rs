//! GhostPool-owned public commitment suites.
//!
//! Ethereum-required hashes and nullifier hash-to-curve logic deliberately live
//! outside this crate.

mod error;
mod inputs;
mod keccak;
mod resolver;
#[cfg(any(test, feature = "test-utils"))]
mod tests;
mod traits;

pub use error::{CommitmentError, CommitmentResult};
pub use inputs::{CiphertextCommitmentInput, TxCommitInput};
pub use keccak::*;
pub use resolver::{ResolvedCommitmentSuite, resolve_commitment_suite};
#[cfg(any(test, feature = "test-utils"))]
pub use tests::default_protocol_hash;
pub use traits::{CommitmentSuite, build_leaf_public_inputs};
