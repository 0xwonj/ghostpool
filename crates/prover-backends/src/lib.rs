//! Concrete prover host adapters for GhostPool.
//!
//! This crate is user/prover-side only. Validator and mempool crates must not
//! depend on it.

pub mod artifacts;
mod error;

#[cfg(feature = "insecure")]
pub mod insecure;

#[cfg(feature = "sp1")]
pub mod sp1;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

pub use error::{ProverBackendError, ProverBackendResult};
