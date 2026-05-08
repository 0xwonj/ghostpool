//! Minimal client helpers for GhostPool tests and demos.
//!
//! The active client crate intentionally does not manage wallets, account
//! nonces, or production proving. It provides an RPC client and a deterministic
//! envelope factory for exercising the base sidecar flow.

pub mod error;
#[cfg(feature = "rpc")]
pub mod rpc;
pub mod tx;

pub use error::{Error, Result};
pub use tx::TxBuilder;
