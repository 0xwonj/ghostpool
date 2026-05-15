//! Authenticated ciphertext opening boundary for GhostPool.
//!
//! This crate defines the contract between GhostPool and an external encrypted
//! mempool scheme. It does not choose an encryption system. Concrete adapters
//! decrypt bytes; GhostPool centrally rechecks that the decrypted payload opens
//! the admitted payload commitment.

mod adapter;
mod error;
mod types;

#[cfg(any(test, feature = "test-utils"))]
pub use adapter::EchoOpeningAdapter;
pub use adapter::{OpeningAdapter, Secp256k1EciesOpeningAdapter, open_and_authenticate};
pub use error::{OpeningError, OpeningFailureKind};
pub use types::{
    DecryptionTranscript, LifecycleStamp, OpenedPayload, OpeningContext, OpeningState,
};
