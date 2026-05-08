//! Secp256k1Chip: proves EC point operations on secp256k1.
//!
//! Supports point_add and point_double. Scalar multiplication is
//! decomposed into a sequence of double-and-add operations.
//!
//! Coordinate arithmetic is delegated to the NonNative chip via
//! the NONNATIVE bus in the composed circuit.

pub mod air;
pub mod columns;
pub mod trace;
pub mod witness;

// Re-export commonly used witness items for backward compatibility.
pub use witness::{AffinePoint, GX, GY, point_add, point_double, scalar_mul};

use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::chip::{GhostChip, TraceGenerator};
use crate::plonky3::config::Val;

use self::columns::NUM_SECP256K1_COLS;
use self::trace::{Secp256k1Request, generate_secp256k1_trace};

/// The Secp256k1 EC chip.
pub struct Secp256k1Chip;

impl GhostChip for Secp256k1Chip {
    fn name(&self) -> &'static str {
        "secp256k1"
    }

    fn trace_width(&self) -> usize {
        NUM_SECP256K1_COLS
    }
}

impl TraceGenerator<Vec<Secp256k1Request>> for Secp256k1Chip {
    fn generate_trace(
        &self,
        witness: &Vec<Secp256k1Request>,
        min_log_rows: usize,
    ) -> RowMajorMatrix<Val> {
        generate_secp256k1_trace(witness, min_log_rows)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_primitives::U256;
    use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Engine;
    use openvm_stark_sdk::engine::StarkFriEngine;
    use p3_matrix::Matrix;

    use super::air::Secp256k1Air;
    use super::trace::{point_add_request, point_double_request};
    use super::*;

    #[test]
    fn chip_metadata() {
        let chip = Secp256k1Chip;
        assert_eq!(chip.name(), "secp256k1");
        assert_eq!(chip.trace_width(), NUM_SECP256K1_COLS);
    }

    #[test]
    fn prove_verify_point_double() {
        let g = AffinePoint::generator();

        let requests = vec![point_double_request(g)];
        let trace = generate_secp256k1_trace(&requests, 3);

        assert!(trace.height().is_power_of_two());

        let air = Secp256k1Air;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("point double should verify");
    }

    #[test]
    fn prove_verify_point_add() {
        let g = AffinePoint::generator();
        let g2 = point_double(&g);

        let requests = vec![point_add_request(g, g2)];
        let trace = generate_secp256k1_trace(&requests, 3);

        let air = Secp256k1Air;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("point add should verify");
    }

    #[test]
    fn prove_verify_multiple_ops() {
        let g = AffinePoint::generator();
        let g2 = point_double(&g);
        let g3 = point_add(&g, &g2);

        let requests = vec![
            point_double_request(g),
            point_add_request(g, g2),
            point_add_request(g2, g3),
        ];
        let trace = generate_secp256k1_trace(&requests, 3);

        let air = Secp256k1Air;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("multiple EC ops should verify");
    }

    #[test]
    fn result_on_curve() {
        let g = AffinePoint::generator();
        let g2 = point_double(&g);
        let g3 = point_add(&g, &g2);

        assert!(g2.is_on_curve(), "2G must be on curve");
        assert!(g3.is_on_curve(), "3G must be on curve");

        let result = scalar_mul(U256::from(7), &g);
        assert!(result.is_on_curve(), "7G must be on curve");
    }
}
