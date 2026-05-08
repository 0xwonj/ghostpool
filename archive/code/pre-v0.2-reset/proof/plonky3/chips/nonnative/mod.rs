//! NonNativeChip: proves 256-bit modular arithmetic in BabyBear.
//!
//! Core operation: a * b = q * p + r with limb-level carry propagation.
//! Supports mulmod, addmod, submod, and modinv via the same constraint.
//!
//! Each 256-bit value is represented as 9 × 29-bit limbs.
//! All limbs and carries are range-checked via the RANGE_CHECK bus (Phase I).

pub mod air;
pub mod columns;
pub mod trace;
pub mod witness;

// Re-export commonly used witness items for backward compatibility.
pub use witness::{BigUint256, SECP256K1_N, SECP256K1_P, modinv_witness, mulmod};

use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::chip::{GhostChip, TraceGenerator};
use crate::plonky3::config::Val;

use self::columns::NUM_NONNATIVE_COLS;
use self::trace::{NonNativeRequest, generate_nonnative_trace};
use self::witness::NUM_LIMBS;

/// The NonNative arithmetic chip.
pub struct NonNativeChip {
    /// Modulus limbs baked into the AIR constraints.
    pub modulus_limbs: [u32; NUM_LIMBS],
}

impl NonNativeChip {
    /// Create a chip for secp256k1 base field (Fp).
    pub fn secp256k1_fp() -> Self {
        Self {
            modulus_limbs: BigUint256::from_u256(witness::SECP256K1_P).limbs,
        }
    }

    /// Create a chip for secp256k1 scalar field (Fn).
    pub fn secp256k1_fn() -> Self {
        Self {
            modulus_limbs: BigUint256::from_u256(witness::SECP256K1_N).limbs,
        }
    }
}

impl GhostChip for NonNativeChip {
    fn name(&self) -> &'static str {
        "nonnative"
    }

    fn trace_width(&self) -> usize {
        NUM_NONNATIVE_COLS
    }
}

impl TraceGenerator<Vec<NonNativeRequest>> for NonNativeChip {
    fn generate_trace(
        &self,
        witness: &Vec<NonNativeRequest>,
        min_log_rows: usize,
    ) -> RowMajorMatrix<Val> {
        generate_nonnative_trace(witness, min_log_rows)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_primitives::U256;
    use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Engine;
    use openvm_stark_sdk::engine::StarkFriEngine;
    use p3_matrix::Matrix;

    use super::air::NonNativeAir;
    use super::trace::mulmod_request;
    use super::witness::{SECP256K1_P, mulmod};
    use super::*;

    #[test]
    fn chip_metadata() {
        let chip = NonNativeChip::secp256k1_fp();
        assert_eq!(chip.name(), "nonnative");
        assert_eq!(chip.trace_width(), NUM_NONNATIVE_COLS);
    }

    #[test]
    fn prove_verify_mulmod_small() {
        let p = BigUint256::from_u256(SECP256K1_P);
        let a = BigUint256::from_u256(U256::from(100));
        let b = BigUint256::from_u256(U256::from(200));

        let requests = vec![mulmod_request(a, b, p)];
        let trace = generate_nonnative_trace(&requests, 3);

        assert!(trace.height().is_power_of_two());

        let air = NonNativeAir {
            modulus_limbs: p.limbs,
        };
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("small mulmod should verify");
    }

    #[test]
    fn prove_verify_mulmod_large() {
        let p = BigUint256::from_u256(SECP256K1_P);
        let a = BigUint256::from_u256(U256::from(0xDEADBEEFCAFEBABEu64));
        let b = BigUint256::from_u256(U256::from(0x1234567890ABCDEFu64));

        let requests = vec![mulmod_request(a, b, p)];
        let trace = generate_nonnative_trace(&requests, 3);

        let air = NonNativeAir {
            modulus_limbs: p.limbs,
        };
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("large mulmod should verify");
    }

    #[test]
    fn prove_verify_multiple_mulmods() {
        let p = BigUint256::from_u256(SECP256K1_P);

        let requests = vec![
            mulmod_request(
                BigUint256::from_u256(U256::from(42)),
                BigUint256::from_u256(U256::from(7)),
                p,
            ),
            mulmod_request(
                BigUint256::from_u256(U256::from(0xDEADBEEFu64)),
                BigUint256::from_u256(U256::from(0xCAFEBABEu64)),
                p,
            ),
            mulmod_request(
                BigUint256::from_u256(U256::from(1)),
                BigUint256::from_u256(SECP256K1_P - U256::from(1)),
                p,
            ),
        ];
        let trace = generate_nonnative_trace(&requests, 3);

        let air = NonNativeAir {
            modulus_limbs: p.limbs,
        };
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("multiple mulmods should verify");
    }

    #[test]
    fn prove_verify_zero_inputs() {
        let p = BigUint256::from_u256(SECP256K1_P);

        // 0 * anything = 0
        let requests = vec![mulmod_request(
            BigUint256::ZERO,
            BigUint256::from_u256(U256::from(42)),
            p,
        )];
        let trace = generate_nonnative_trace(&requests, 3);

        let air = NonNativeAir {
            modulus_limbs: p.limbs,
        };
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("zero * x should verify");
    }

    #[test]
    fn witness_result_matches_mulmod() {
        let a_val = U256::from(0xDEADBEEFu64);
        let b_val = U256::from(0xCAFEBABEu64);
        let expected = mulmod(a_val, b_val, SECP256K1_P);

        let a = BigUint256::from_u256(a_val);
        let b = BigUint256::from_u256(b_val);
        let p = BigUint256::from_u256(SECP256K1_P);
        let w = witness::mulmod_trace_witness(&a, &b, &p);

        assert_eq!(w.r.to_u256(), expected);
    }
}
