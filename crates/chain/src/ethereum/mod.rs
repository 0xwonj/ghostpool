//! Ethereum-specific chain adapters.
//!
//! The base `ghostpool-chain` crate stays focused on provider traits and event
//! types. Ethereum transaction decoding and public compatibility adapters live
//! under this namespace so callers opt into those dependencies explicitly.

#[cfg(feature = "json-rpc")]
pub mod json_rpc;

#[cfg(feature = "local-synthetic")]
pub mod local_synthetic;

#[cfg(feature = "ethereum-plaintext")]
pub mod plaintext;

#[cfg(feature = "reth")]
pub mod reth;

#[cfg(feature = "json-rpc")]
pub use json_rpc::JsonRpcChainProvider;

#[cfg(feature = "local-synthetic")]
pub use local_synthetic::{
    LocalSyntheticAccount, LocalSyntheticAccountSnapshot, LocalSyntheticAccountTransition,
    LocalSyntheticBlockProjection, LocalSyntheticBlockSnapshot, LocalSyntheticChainProvider,
    LocalSyntheticChainState, LocalSyntheticEventSource, LocalSyntheticIncludedCandidate,
    LocalSyntheticProjectionMode, LocalSyntheticProjectionReceipt, LocalSyntheticSnapshotBuilder,
};

#[cfg(feature = "ethereum-plaintext")]
pub use plaintext::{
    Error as PlaintextDleqError, PlaintextVerificationContext, Result as PlaintextDleqResult,
    verify_plaintext_dleq_inclusion,
};

#[cfg(feature = "reth")]
pub use reth::RethChainProvider;
