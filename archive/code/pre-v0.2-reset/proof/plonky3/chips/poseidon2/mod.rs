//! Poseidon2Chip: proves Poseidon2 permutation over BabyBear[16].
//!
//! Used for native-field hashing in dependency proofs (Merkle membership
//! in S_epoch). Dramatically cheaper than Keccak since it operates
//! natively over BabyBear.

pub mod air;
pub mod columns;
pub mod trace;

use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::chip::{GhostChip, TraceGenerator};
use crate::plonky3::config::Val;

use self::columns::NUM_POSEIDON2_COLS;
use self::trace::{Poseidon2Request, generate_poseidon2_trace};

// Re-export commonly used items.
pub use trace::poseidon2_compress;

/// The Poseidon2 chip.
pub struct Poseidon2Chip;

impl GhostChip for Poseidon2Chip {
    fn name(&self) -> &'static str {
        "poseidon2"
    }

    fn trace_width(&self) -> usize {
        NUM_POSEIDON2_COLS
    }
}

impl TraceGenerator<Vec<Poseidon2Request>> for Poseidon2Chip {
    fn generate_trace(
        &self,
        witness: &Vec<Poseidon2Request>,
        min_log_rows: usize,
    ) -> RowMajorMatrix<Val> {
        generate_poseidon2_trace(witness, min_log_rows)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Engine;
    use openvm_stark_sdk::engine::StarkFriEngine;
    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::Matrix;

    use super::air::Poseidon2Air;
    use super::columns::STATE_WIDTH;
    use super::*;

    #[test]
    fn chip_metadata() {
        let chip = Poseidon2Chip;
        assert_eq!(chip.name(), "poseidon2");
        assert_eq!(chip.trace_width(), NUM_POSEIDON2_COLS);
    }

    #[test]
    fn prove_verify_single_permutation() {
        let requests = vec![Poseidon2Request {
            input: [Val::ZERO; STATE_WIDTH],
        }];

        let trace = generate_poseidon2_trace(&requests, 3);
        assert!(trace.height().is_power_of_two());

        let air = Poseidon2Air;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("single Poseidon2 perm should verify");
    }

    #[test]
    fn prove_verify_multiple_permutations() {
        let requests = vec![
            Poseidon2Request {
                input: [Val::ZERO; STATE_WIDTH],
            },
            Poseidon2Request {
                input: {
                    let mut s = [Val::ZERO; STATE_WIDTH];
                    s[0] = Val::from_u32(42);
                    s
                },
            },
            Poseidon2Request {
                input: [Val::from_u32(1); STATE_WIDTH],
            },
        ];

        let trace = generate_poseidon2_trace(&requests, 3);

        let air = Poseidon2Air;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("multiple Poseidon2 perms should verify");
    }

    #[test]
    fn prove_verify_compress() {
        let left = [Val::from_u32(1); 8];
        let right = [Val::from_u32(2); 8];

        // Build the same request that poseidon2_compress does internally
        let mut input = [Val::ZERO; STATE_WIDTH];
        input[..8].copy_from_slice(&left);
        input[8..].copy_from_slice(&right);

        let requests = vec![Poseidon2Request { input }];
        let trace = generate_poseidon2_trace(&requests, 3);

        let air = Poseidon2Air;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("compression permutation should verify");
    }
}
