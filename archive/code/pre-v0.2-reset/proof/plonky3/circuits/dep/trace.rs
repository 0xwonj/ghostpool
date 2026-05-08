//! Trace generation for the DepCircuit.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::util::{min_trace_log_size, pad_trace};
use crate::plonky3::chips::poseidon2::trace::poseidon2_compress;
use crate::plonky3::config::Val;

use super::columns::{DIGEST_WIDTH, NUM_DEP_COLS, col};
use super::witness::DepWitness;

/// Generate the dep circuit trace from a Merkle membership witness.
pub fn generate_dep_trace(witness: &DepWitness, min_log_rows: usize) -> RowMajorMatrix<Val> {
    let depth = witness.siblings.len();
    let log_rows = min_trace_log_size(depth.max(1), min_log_rows);
    let height = 1usize << log_rows;
    let width = NUM_DEP_COLS;

    let mut values = vec![Val::ZERO; height * width];
    let mut current = witness.leaf;

    for level in 0..depth {
        let offset = level * width;
        let sibling = &witness.siblings[level];
        let is_right = witness.directions[level];

        // Parent = compress(left, right) depending on direction
        let parent = if is_right {
            poseidon2_compress(sibling, &current)
        } else {
            poseidon2_compress(&current, sibling)
        };

        values[offset + col::LEVEL] = Val::from_u32(level as u32);
        values[offset + col::DIRECTION_BIT] = if is_right { Val::ONE } else { Val::ZERO };
        for i in 0..DIGEST_WIDTH {
            values[offset + col::CURRENT_START + i] = current[i];
            values[offset + col::SIBLING_START + i] = sibling[i];
            values[offset + col::PARENT_START + i] = parent[i];
        }
        values[offset + col::IS_ACTIVE] = Val::ONE;

        current = parent;
    }

    let trace = RowMajorMatrix::new(values, width);
    pad_trace(trace, log_rows)
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;

    use super::super::witness::generate_dep_witness;
    use super::*;

    fn make_leaf(seed: u32) -> [Val; DIGEST_WIDTH] {
        let mut leaf = [Val::ZERO; DIGEST_WIDTH];
        leaf[0] = Val::from_u32(seed);
        leaf
    }

    #[test]
    fn trace_two_leaf_tree() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let witness = generate_dep_witness(&leaves, 0).unwrap();
        let trace = generate_dep_trace(&witness, 3);

        assert_eq!(trace.width(), NUM_DEP_COLS);
        assert!(trace.height().is_power_of_two());

        // Row 0 should be active with level 0
        let row = &trace.values[0..NUM_DEP_COLS];
        assert_eq!(row[col::IS_ACTIVE].as_canonical_u32(), 1);
        assert_eq!(row[col::LEVEL].as_canonical_u32(), 0);
    }

    #[test]
    fn trace_padding_is_inactive() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let witness = generate_dep_witness(&leaves, 0).unwrap();
        let trace = generate_dep_trace(&witness, 3);

        // Row 1 (depth=1, only 1 sibling) should be padding
        assert_eq!(
            trace.values[NUM_DEP_COLS + col::IS_ACTIVE].as_canonical_u32(),
            0
        );
    }

    #[test]
    fn trace_chain_is_consistent() {
        let leaves: Vec<_> = (0..4).map(|i| make_leaf(i + 10)).collect();
        let witness = generate_dep_witness(&leaves, 0).unwrap();
        let trace = generate_dep_trace(&witness, 3);

        // Row 0's parent should equal row 1's current
        let row0 = &trace.values[0..NUM_DEP_COLS];
        let row1 = &trace.values[NUM_DEP_COLS..2 * NUM_DEP_COLS];

        for i in 0..DIGEST_WIDTH {
            assert_eq!(
                row0[col::PARENT_START + i].as_canonical_u32(),
                row1[col::CURRENT_START + i].as_canonical_u32(),
                "parent[{i}] should chain to next current[{i}]"
            );
        }
    }
}
