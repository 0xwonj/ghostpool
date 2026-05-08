//! Set commitment interface for reference sets.
//!
//! GhostPool's dependency privacy depends on proving membership in a committed set
//! without revealing which element matched. This module defines the abstract interface.

use alloy_primitives::B256;
use thiserror::Error;

use crate::{Nullifier, RefDigest};

/// Errors from set commitment operations.
#[derive(Debug, Error)]
pub enum CommitmentError {
    /// Element not found in set.
    #[error("element not found in set")]
    NotFound,

    /// Invalid proof.
    #[error("invalid membership proof")]
    InvalidProof,

    /// Digest mismatch.
    #[error("digest mismatch: expected {expected:?}, got {actual:?}")]
    DigestMismatch {
        expected: RefDigest,
        actual: RefDigest,
    },
}

/// Trait for set commitment schemes.
///
/// Implementations may use:
/// - Merkle trees
/// - Vector commitments
/// - Cryptographic accumulators (RSA, pairing-based)
///
/// The key requirement is efficient ZK-friendly membership proofs.
pub trait SetCommitment: Send + Sync {
    /// Membership witness type (implementation-specific).
    type Witness: Clone + Send + Sync;

    /// Commit to a set of nullifiers.
    fn commit(&self, elements: &[Nullifier]) -> RefDigest;

    /// Generate a membership witness for an element.
    ///
    /// Returns `None` if the element is not in the set.
    fn witness(&self, elements: &[Nullifier], element: &Nullifier) -> Option<Self::Witness>;

    /// Verify membership given a digest and witness.
    fn verify(
        &self,
        digest: &RefDigest,
        element: &Nullifier,
        witness: &Self::Witness,
    ) -> Result<bool, CommitmentError>;

    /// Update digest with new elements (if supported).
    ///
    /// Default implementation recomputes from scratch.
    fn update(&self, old_elements: &[Nullifier], additions: &[Nullifier]) -> RefDigest {
        let mut all = old_elements.to_vec();
        all.extend_from_slice(additions);
        self.commit(&all)
    }
}

/// Merkle proof as a list of sibling hashes.
#[derive(Debug, Clone)]
pub struct MerkleWitness {
    /// Sibling hashes from leaf to root.
    pub siblings: Vec<B256>,
    /// Index of the leaf.
    pub index: usize,
}
