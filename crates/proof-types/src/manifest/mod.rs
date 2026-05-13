//! Proof backend manifests and protocol binding.

mod binding;
mod encoding;
#[cfg(test)]
mod tests;
mod types;
mod validation;

pub use types::*;
