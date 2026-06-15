//! Transaction pool engine for GhostPool.
//!
//! This crate implements the core mempool logic:
//! - [`AdmissionPipeline`] - Ordered admission checks (Section 9.1)
//! - [`VerifiedPool`] - Concurrent verified transaction storage
//! - [`GhostPool`] - Main pool combining admission + storage
//! - [`PoolMaintainer`](maintain) - Background maintenance task

pub mod admission;
pub mod config;
mod confirmed;
mod entry;
pub mod error;
pub mod maintain;
pub mod pool;
pub mod traits;
pub mod verified;

pub use config::PoolConfig;
pub use entry::{EncryptedInclusionCandidate, OpenedPayloadDiagnostic};
pub use error::{Error, RejectionCode, Result};
pub use pool::{ChainEventOutcome, GhostPool};
pub use traits::{NullifierChecker, PoolStats, SubmitResult, TransactionOrigin, TransactionPool};
pub use verified::InsertOutcome;
