//! Validator node for GhostPool.
//!
//! Thin assembly crate wiring mempool + chain into a running node.
//! - [`Node`] - Wires components and owns task lifecycle
//! - [`NodeConfig`] - Assembles sub-configs with TOML loading
//! - [`rpc`] - HTTP RPC server for transaction submission and queries

pub mod config;
pub mod error;
pub mod node;
pub mod proof_backend;
pub mod rpc;

pub use config::{DomainConfig, NodeConfig, ProofBackendKind, ProofConfig, RpcConfig};
pub use error::{Error, Result};
pub use node::Node;
pub use proof_backend::build_leaf_verifier;
