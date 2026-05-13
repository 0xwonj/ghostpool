//! Chain and state provider traits for GhostPool.
//!
//! This crate defines the interface between GhostPool and the underlying blockchain.
//! It provides traits for:
//!
//! - **Chain data access** ([`ChainProvider`]): Block headers, heights, canonical chain queries
//! - **State access** ([`StateProvider`]): client/prover-side witness support,
//!   not mempool admission
//! - **Chain events** ([`ChainNotifier`]): New block and reorg notifications
//!
//! # Implementations
//!
//! - [`MockChainProvider`] for testing (enable `test-utils` feature)
//! - [`RethChainProvider`] for production (enable `reth` feature)
//! - Ethereum plaintext DLEQ adapters (enable `ethereum-plaintext` feature)

pub mod error;
pub mod traits;
pub mod types;

#[cfg(feature = "ethereum-plaintext")]
pub mod ethereum;

#[cfg(any(feature = "test-utils", test))]
pub mod mock;

#[cfg(feature = "reth")]
pub mod reth;

pub use error::{Error, Result};
pub use traits::{
    BlockEventReceiver, ChainAccess, ChainAnchorProvider, ChainNotifier, ChainProvider,
    ChainProviderExt, ReorgEventReceiver, StateProvider,
};
pub use types::{AccountState, BlockId, BlockInfo, NewBlockEvent, ReorgEvent};

#[cfg(any(feature = "test-utils", test))]
pub use mock::MockChainProvider;

#[cfg(feature = "reth")]
pub use reth::RethChainProvider;
