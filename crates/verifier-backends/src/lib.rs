//! # ghostpool-verifier-backends
//!
//! Concrete verifier adapters. Production admission consumes these only through
//! `ghostpool-verifier`.

#[cfg(any(feature = "insecure", feature = "test-utils", test))]
mod fixture;
#[cfg(feature = "native-reference")]
mod native;
#[cfg(feature = "risc0")]
mod risc0;
#[cfg(feature = "sp1")]
mod sp1;
#[cfg(any(feature = "native-reference", feature = "risc0", feature = "sp1"))]
mod statement_limits;

#[cfg(any(feature = "insecure", feature = "test-utils", test))]
pub use fixture::{InsecureFixtureVerifier, fixtures};
#[cfg(feature = "native-reference")]
pub use native::*;
#[cfg(feature = "risc0")]
pub use risc0::*;
#[cfg(feature = "sp1")]
pub use sp1::*;
