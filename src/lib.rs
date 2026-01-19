//! # GhostPool
//!
//! A standalone, DoS-resistant, and private mempool implementation using Reth crates.
//!
//! GhostPool is designed to prove the feasibility of an encrypted mempool that maintains
//! privacy and prevents spam without requiring full EVM execution. It uses Recursive STARKs
//! and LogUp-based Hidden Dependencies for transaction validation.
//!
//! ## Architecture
//!
//! - **GhostPool Engine**: Custom mempool with VerifiedPool and OrphanPool sub-pools
//! - **State Bridge**: Read-only access to Ethereum state via reth-db
//! - **Networking Layer**: P2P stack using reth-network with custom GhostProtocol
//! - **Aggregator Worker**: Background service for recursive proof aggregation

pub mod aggregator;
pub mod config;
pub mod error;
pub mod network;
pub mod pool;
pub mod prover;
pub mod state;
pub mod types;

pub use config::GhostPoolConfig;
pub use error::{GhostPoolError, Result};
pub use pool::GhostPool;
pub use prover::{Backend, StubBackend};
