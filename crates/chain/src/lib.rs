//! Chain and state provider traits for GhostPool.
//!
//! This crate defines the interface between GhostPool and the underlying blockchain.
//! It provides traits for:
//!
//! - **Chain data access** ([`ChainProvider`]): Block headers, heights, canonical chain queries
//! - **State access** ([`StateProvider`]): client/prover-side witness support,
//!   not mempool admission
//! - **Chain events** ([`ChainEventSource`]): ordered canonical events for
//!   event-derived chain views
//! - **Account proofs** ([`AccountProofProvider`]): exact-block Ethereum account proofs
//!
//! # Implementations
//!
//! - [`MockChainProvider`] for testing (enable `test-utils` feature)
//! - [`ethereum::LocalSyntheticChainProvider`] for Ethereum-rule-valid synthetic local state
//!   (enable `local-synthetic` feature)
//! - [`ethereum::JsonRpcChainProvider`] for exact-block JSON-RPC block and account proof access
//!   (enable `json-rpc` feature)
//! - [`ethereum::RethChainProvider`] for production (enable `reth` feature)
//! - [`ethereum::plaintext`] DLEQ adapters (enable `ethereum-plaintext` feature)

pub mod error;
pub mod traits;
pub mod types;
pub mod view;

#[cfg(any(
    feature = "ethereum-plaintext",
    feature = "json-rpc",
    feature = "local-synthetic",
    feature = "reth"
))]
pub mod ethereum;

#[cfg(any(feature = "test-utils", test))]
pub mod mock;

pub use error::{Error, Result};
pub use traits::{
    AccountProofAtRequest, AccountProofProvider, AnchorHeaderAtRequest, ChainAnchorProvider,
    ChainEventSource, ChainProvider, ChainProviderExt, StateProvider,
};
pub use types::{
    AccountState, AnchorPolicy, BlockId, BlockInfo, ChainEvent, NewBlockEvent, ReorgEvent,
};
pub use view::ChainView;

#[cfg(any(feature = "test-utils", test))]
pub use mock::MockChainProvider;
