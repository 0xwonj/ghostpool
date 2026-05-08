//! MptChip: proves Merkle Patricia Trie account inclusion proofs.
//!
//! Constrains the hash chain from state root to leaf node.
//! Hash verification delegated to KECCAK bus.
//! RLP decoding handled in witness; AIR proves hash correctness.

pub mod air;
pub mod columns;
pub mod trace;
pub mod witness;

// Re-export commonly used witness items for backward compatibility.
pub use witness::{Account, MptVerifyResult, MptWitness, verify_mpt_proof};

use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::chip::{GhostChip, TraceGenerator};
use crate::plonky3::config::Val;

use self::columns::NUM_MPT_COLS;
use self::trace::{MptTraceNode, generate_mpt_trace};

/// The MPT chip.
pub struct MptChip;

impl GhostChip for MptChip {
    fn name(&self) -> &'static str {
        "mpt"
    }

    fn trace_width(&self) -> usize {
        NUM_MPT_COLS
    }
}

impl TraceGenerator<Vec<MptTraceNode>> for MptChip {
    fn generate_trace(
        &self,
        witness: &Vec<MptTraceNode>,
        min_log_rows: usize,
    ) -> RowMajorMatrix<Val> {
        generate_mpt_trace(witness, min_log_rows)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_primitives::B256;
    use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Engine;
    use openvm_stark_sdk::engine::StarkFriEngine;
    use p3_matrix::Matrix;

    use super::air::MptAir;
    use super::columns::node_type;
    use super::*;

    #[test]
    fn chip_metadata() {
        let chip = MptChip;
        assert_eq!(chip.name(), "mpt");
        assert_eq!(chip.trace_width(), NUM_MPT_COLS);
    }

    #[test]
    fn prove_verify_mpt_leaf() {
        // A leaf node where expected_hash == computed_hash
        let hash = B256::repeat_byte(0xAB);
        let nodes = vec![MptTraceNode {
            depth: 0,
            node_type: node_type::LEAF,
            expected_hash: hash,
            computed_hash: hash,
            key_nibble: 5,
            key_offset: 0,
            is_terminal: true,
        }];

        let trace = generate_mpt_trace(&nodes, 3);
        assert!(trace.height().is_power_of_two());

        let air = MptAir;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("MPT leaf should verify");
    }

    #[test]
    fn prove_verify_mpt_multi_level() {
        let hash1 = B256::repeat_byte(0x11);
        let hash2 = B256::repeat_byte(0x22);
        let nodes = vec![
            MptTraceNode {
                depth: 0,
                node_type: node_type::BRANCH,
                expected_hash: hash1,
                computed_hash: hash1,
                key_nibble: 3,
                key_offset: 0,
                is_terminal: false,
            },
            MptTraceNode {
                depth: 1,
                node_type: node_type::LEAF,
                expected_hash: hash2,
                computed_hash: hash2,
                key_nibble: 0,
                key_offset: 1,
                is_terminal: true,
            },
        ];

        let trace = generate_mpt_trace(&nodes, 3);

        let air = MptAir;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("multi-level MPT should verify");
    }
}
