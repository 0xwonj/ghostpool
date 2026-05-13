//! Ethereum-specific chain adapters.
//!
//! The base `ghostpool-chain` crate stays focused on provider traits and event
//! types. Ethereum transaction decoding and public compatibility adapters live
//! under this namespace so callers opt into those dependencies explicitly.

pub mod plaintext;

pub use plaintext::{
    Error as PlaintextDleqError, PlaintextVerificationContext, Result as PlaintextDleqResult,
    verify_plaintext_dleq_inclusion,
};
