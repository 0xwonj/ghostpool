//! # ghostpool-verifier
//!
//! Verifier traits, errors, and reports consumed by admission.

mod error;
mod report;
mod traits;

pub use error::*;
pub use report::*;
pub use traits::*;
