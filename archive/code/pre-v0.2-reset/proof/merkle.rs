//! Merkle tree-based set commitment for reference sets.
//!
//! Simple implementation for testing and reference. Production may use more
//! efficient schemes (vector commitments, cryptographic accumulators).

use alloy_primitives::B256;
use ghostpool_primitives::{CommitmentError, MerkleWitness, Nullifier, RefDigest, SetCommitment};
use sha3::{Digest, Keccak256};

/// Simple Merkle tree-based set commitment.
#[derive(Debug, Clone, Default)]
pub struct MerkleSetCommitment;

impl MerkleSetCommitment {
    /// Create a new Merkle set commitment.
    pub fn new() -> Self {
        Self
    }

    /// Compute Merkle root from leaves.
    fn merkle_root(leaves: &[B256]) -> B256 {
        if leaves.is_empty() {
            return B256::ZERO;
        }
        if leaves.len() == 1 {
            return leaves[0];
        }

        // Pad to power of 2
        let mut layer: Vec<B256> = leaves.to_vec();
        while layer.len().count_ones() != 1 {
            layer.push(B256::ZERO);
        }

        // Build tree bottom-up
        while layer.len() > 1 {
            let mut next_layer = Vec::with_capacity(layer.len() / 2);
            for chunk in layer.chunks(2) {
                let combined = Self::hash_pair(&chunk[0], &chunk[1]);
                next_layer.push(combined);
            }
            layer = next_layer;
        }

        layer[0]
    }

    /// Hash two nodes together with domain separation.
    fn hash_pair(left: &B256, right: &B256) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(b"MERKLE-NODE");
        hasher.update(left.as_slice());
        hasher.update(right.as_slice());
        B256::from_slice(&hasher.finalize())
    }
}

impl SetCommitment for MerkleSetCommitment {
    type Witness = MerkleWitness;

    fn commit(&self, elements: &[Nullifier]) -> RefDigest {
        let leaves: Vec<B256> = elements.iter().map(|n| *n.as_bytes()).collect();
        RefDigest::from_raw(Self::merkle_root(&leaves))
    }

    fn witness(&self, elements: &[Nullifier], element: &Nullifier) -> Option<Self::Witness> {
        let index = elements.iter().position(|e| e == element)?;

        let mut leaves: Vec<B256> = elements.iter().map(|n| *n.as_bytes()).collect();

        // Pad to power of 2
        while leaves.len().count_ones() != 1 {
            leaves.push(B256::ZERO);
        }

        let mut siblings = Vec::new();
        let mut current_index = index;
        let mut layer = leaves;

        while layer.len() > 1 {
            let sibling_index = if current_index % 2 == 0 {
                current_index + 1
            } else {
                current_index - 1
            };
            siblings.push(layer[sibling_index]);

            let mut next_layer = Vec::with_capacity(layer.len() / 2);
            for chunk in layer.chunks(2) {
                next_layer.push(Self::hash_pair(&chunk[0], &chunk[1]));
            }
            layer = next_layer;
            current_index /= 2;
        }

        Some(MerkleWitness { siblings, index })
    }

    fn verify(
        &self,
        digest: &RefDigest,
        element: &Nullifier,
        witness: &Self::Witness,
    ) -> Result<bool, CommitmentError> {
        let mut current = *element.as_bytes();
        let mut index = witness.index;

        for sibling in &witness.siblings {
            current = if index % 2 == 0 {
                Self::hash_pair(&current, sibling)
            } else {
                Self::hash_pair(sibling, &current)
            };
            index /= 2;
        }

        Ok(RefDigest::from_raw(current) == *digest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_nullifiers(count: usize) -> Vec<Nullifier> {
        (0..count)
            .map(|i| Nullifier::from_raw(B256::repeat_byte(i as u8)))
            .collect()
    }

    #[test]
    fn merkle_commit_deterministic() {
        let commitment = MerkleSetCommitment::new();
        let elements = test_nullifiers(4);

        let digest1 = commitment.commit(&elements);
        let digest2 = commitment.commit(&elements);

        assert_eq!(digest1, digest2);
    }

    #[test]
    fn merkle_witness_verification() {
        let commitment = MerkleSetCommitment::new();
        let elements = test_nullifiers(4);
        let digest = commitment.commit(&elements);

        for element in &elements {
            let witness = commitment.witness(&elements, element).unwrap();
            assert!(commitment.verify(&digest, element, &witness).unwrap());
        }
    }

    #[test]
    fn merkle_non_member_no_witness() {
        let commitment = MerkleSetCommitment::new();
        let elements = test_nullifiers(4);
        let non_member = Nullifier::from_raw(B256::repeat_byte(0xFF));

        assert!(commitment.witness(&elements, &non_member).is_none());
    }

    #[test]
    fn merkle_empty_set() {
        let commitment = MerkleSetCommitment::new();
        let digest = commitment.commit(&[]);
        assert_eq!(digest, RefDigest::from_raw(B256::ZERO));
    }

    #[test]
    fn merkle_single_element() {
        let commitment = MerkleSetCommitment::new();
        let elements = test_nullifiers(1);
        let digest = commitment.commit(&elements);

        let witness = commitment.witness(&elements, &elements[0]).unwrap();
        assert!(commitment.verify(&digest, &elements[0], &witness).unwrap());
    }
}
