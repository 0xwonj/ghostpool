//! Trace generation for the MptChip.

use alloy_primitives::B256;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::util::{min_trace_log_size, pad_trace};
use crate::plonky3::config::Val;

use super::super::nonnative::witness::{BigUint256, NUM_LIMBS};
use super::columns::{NUM_MPT_COLS, col};

/// A single MPT proof walk request for the trace.
///
/// Contains the flattened node-level data for each trie level.
#[derive(Debug, Clone)]
pub struct MptTraceNode {
    /// Depth in the trie (0 = root).
    pub depth: u32,
    /// Node type (branch=0, extension=1, leaf=2).
    pub node_type: u32,
    /// Expected hash of this node.
    pub expected_hash: B256,
    /// Computed hash of this node (Keccak256 of RLP encoding).
    pub computed_hash: B256,
    /// Key nibble consumed at this level.
    pub key_nibble: u8,
    /// Current key offset.
    pub key_offset: u32,
    /// Whether this is a terminal node.
    pub is_terminal: bool,
}

/// Generate the MPT trace from a set of trie node walk entries.
pub fn generate_mpt_trace(nodes: &[MptTraceNode], min_log_rows: usize) -> RowMajorMatrix<Val> {
    let log_rows = min_trace_log_size(nodes.len().max(1), min_log_rows);
    let height = 1usize << log_rows;
    let width = NUM_MPT_COLS;

    let mut values = vec![Val::ZERO; height * width];

    for (row, node) in nodes.iter().enumerate() {
        let offset = row * width;

        values[offset + col::DEPTH] = Val::from_u32(node.depth);
        values[offset + col::NODE_TYPE] = Val::from_u32(node.node_type);

        let expected_limbs = BigUint256::from_b256(&node.expected_hash);
        let computed_limbs = BigUint256::from_b256(&node.computed_hash);
        for i in 0..NUM_LIMBS {
            values[offset + col::EXPECTED_HASH_START + i] = Val::from_u32(expected_limbs.limbs[i]);
            values[offset + col::COMPUTED_HASH_START + i] = Val::from_u32(computed_limbs.limbs[i]);
        }

        values[offset + col::KEY_NIBBLE] = Val::from_u32(node.key_nibble as u32);
        values[offset + col::KEY_OFFSET] = Val::from_u32(node.key_offset);
        values[offset + col::IS_TERMINAL] = Val::from_u32(u32::from(node.is_terminal));
        values[offset + col::IS_ACTIVE] = Val::ONE;
    }

    let trace = RowMajorMatrix::new(values, width);
    pad_trace(trace, log_rows)
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;

    use super::super::columns::node_type;
    use super::*;

    #[test]
    fn trace_single_node() {
        let nodes = vec![MptTraceNode {
            depth: 0,
            node_type: node_type::LEAF,
            expected_hash: B256::repeat_byte(0xAB),
            computed_hash: B256::repeat_byte(0xAB),
            key_nibble: 5,
            key_offset: 0,
            is_terminal: true,
        }];

        let trace = generate_mpt_trace(&nodes, 3);

        assert_eq!(trace.width(), NUM_MPT_COLS);
        assert!(trace.height().is_power_of_two());

        let row = &trace.values[0..NUM_MPT_COLS];
        assert_eq!(row[col::IS_ACTIVE].as_canonical_u32(), 1);
        assert_eq!(row[col::DEPTH].as_canonical_u32(), 0);
        assert_eq!(row[col::NODE_TYPE].as_canonical_u32(), node_type::LEAF);
        assert_eq!(row[col::IS_TERMINAL].as_canonical_u32(), 1);
    }

    #[test]
    fn trace_padding_is_inactive() {
        let nodes = vec![MptTraceNode {
            depth: 0,
            node_type: node_type::LEAF,
            expected_hash: B256::ZERO,
            computed_hash: B256::ZERO,
            key_nibble: 0,
            key_offset: 0,
            is_terminal: true,
        }];

        let trace = generate_mpt_trace(&nodes, 3);
        assert_eq!(trace.height(), 8);
        assert_eq!(
            trace.values[NUM_MPT_COLS + col::IS_ACTIVE].as_canonical_u32(),
            0
        );
    }
}
