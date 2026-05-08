//! Poseidon2 Merkle tree witness for the dependency proof.
//!
//! Provides construction and verification of Merkle membership proofs
//! using Poseidon2 as the hash function, operating natively over BabyBear.

use p3_field::PrimeCharacteristicRing;

use crate::plonky3::chips::poseidon2::trace::poseidon2_compress;
use crate::plonky3::config::Val;

use super::columns::DIGEST_WIDTH;

/// A Poseidon2 Merkle membership witness.
#[derive(Debug, Clone)]
pub struct DepWitness {
    /// Leaf digest (8 BabyBear elements).
    pub leaf: [Val; DIGEST_WIDTH],
    /// Merkle path siblings (one per level, bottom to top).
    pub siblings: Vec<[Val; DIGEST_WIDTH]>,
    /// Direction bits (one per level): 0 = leaf on left, 1 = leaf on right.
    pub directions: Vec<bool>,
    /// Expected Merkle root.
    pub root: [Val; DIGEST_WIDTH],
}

/// Verification result.
#[derive(Debug)]
pub struct DepVerifyResult {
    /// Whether the Merkle path is valid (computed root matches expected root).
    pub membership_valid: bool,
}

/// Verify a Poseidon2 Merkle membership witness.
pub fn verify_dep_witness(witness: &DepWitness) -> DepVerifyResult {
    if witness.siblings.len() != witness.directions.len() {
        return DepVerifyResult {
            membership_valid: false,
        };
    }

    let mut current = witness.leaf;

    for (sibling, &is_right) in witness.siblings.iter().zip(witness.directions.iter()) {
        current = if is_right {
            poseidon2_compress(sibling, &current)
        } else {
            poseidon2_compress(&current, sibling)
        };
    }

    let membership_valid = current == witness.root;
    DepVerifyResult { membership_valid }
}

/// Build a Poseidon2 Merkle tree from leaves and return the root.
///
/// Leaves are 8-element BabyBear digests. The tree is padded to a power of 2.
pub fn build_poseidon2_merkle_tree(leaves: &[[Val; DIGEST_WIDTH]]) -> [Val; DIGEST_WIDTH] {
    if leaves.is_empty() {
        return [Val::ZERO; DIGEST_WIDTH];
    }
    if leaves.len() == 1 {
        return leaves[0];
    }

    // Pad to power of 2
    let mut layer: Vec<[Val; DIGEST_WIDTH]> = leaves.to_vec();
    while layer.len().count_ones() != 1 {
        layer.push([Val::ZERO; DIGEST_WIDTH]);
    }

    // Build tree bottom-up
    while layer.len() > 1 {
        let mut next_layer = Vec::with_capacity(layer.len() / 2);
        for chunk in layer.chunks(2) {
            next_layer.push(poseidon2_compress(&chunk[0], &chunk[1]));
        }
        layer = next_layer;
    }

    layer[0]
}

/// Generate a Merkle membership witness for the given leaf.
///
/// Returns `None` if the leaf is not in the set.
pub fn generate_dep_witness(
    leaves: &[[Val; DIGEST_WIDTH]],
    leaf_index: usize,
) -> Option<DepWitness> {
    if leaf_index >= leaves.len() {
        return None;
    }

    let leaf = leaves[leaf_index];

    // Pad to power of 2
    let mut layer: Vec<[Val; DIGEST_WIDTH]> = leaves.to_vec();
    while layer.len().count_ones() != 1 {
        layer.push([Val::ZERO; DIGEST_WIDTH]);
    }

    let mut siblings = Vec::new();
    let mut directions = Vec::new();
    let mut current_index = leaf_index;

    while layer.len() > 1 {
        let sibling_index = if current_index.is_multiple_of(2) {
            current_index + 1
        } else {
            current_index - 1
        };
        siblings.push(layer[sibling_index]);
        directions.push(!current_index.is_multiple_of(2));

        let mut next_layer = Vec::with_capacity(layer.len() / 2);
        for chunk in layer.chunks(2) {
            next_layer.push(poseidon2_compress(&chunk[0], &chunk[1]));
        }
        layer = next_layer;
        current_index /= 2;
    }

    let root = layer[0];

    Some(DepWitness {
        leaf,
        siblings,
        directions,
        root,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_leaf(seed: u32) -> [Val; DIGEST_WIDTH] {
        let mut leaf = [Val::ZERO; DIGEST_WIDTH];
        leaf[0] = Val::from_u32(seed);
        leaf
    }

    #[test]
    fn single_leaf_tree() {
        let leaves = vec![make_leaf(42)];
        let root = build_poseidon2_merkle_tree(&leaves);
        assert_eq!(root, leaves[0], "single leaf is its own root");
    }

    #[test]
    fn two_leaf_tree_witness() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let root = build_poseidon2_merkle_tree(&leaves);

        let w0 = generate_dep_witness(&leaves, 0).unwrap();
        assert_eq!(w0.root, root);
        assert!(verify_dep_witness(&w0).membership_valid);

        let w1 = generate_dep_witness(&leaves, 1).unwrap();
        assert_eq!(w1.root, root);
        assert!(verify_dep_witness(&w1).membership_valid);
    }

    #[test]
    fn four_leaf_tree_witness() {
        let leaves: Vec<_> = (0..4).map(|i| make_leaf(i + 10)).collect();
        let root = build_poseidon2_merkle_tree(&leaves);

        for i in 0..4 {
            let w = generate_dep_witness(&leaves, i).unwrap();
            assert_eq!(w.root, root);
            assert!(
                verify_dep_witness(&w).membership_valid,
                "leaf {i} should be a valid member"
            );
        }
    }

    #[test]
    fn wrong_root_fails() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let mut w = generate_dep_witness(&leaves, 0).unwrap();
        w.root = [Val::from_u32(999); DIGEST_WIDTH];
        assert!(!verify_dep_witness(&w).membership_valid);
    }

    #[test]
    fn wrong_leaf_fails() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let mut w = generate_dep_witness(&leaves, 0).unwrap();
        w.leaf = make_leaf(999);
        assert!(!verify_dep_witness(&w).membership_valid);
    }

    #[test]
    fn out_of_bounds_returns_none() {
        let leaves = vec![make_leaf(1)];
        assert!(generate_dep_witness(&leaves, 5).is_none());
    }

    #[test]
    fn empty_leaves() {
        let root = build_poseidon2_merkle_tree(&[]);
        assert_eq!(root, [Val::ZERO; DIGEST_WIDTH]);
    }
}
