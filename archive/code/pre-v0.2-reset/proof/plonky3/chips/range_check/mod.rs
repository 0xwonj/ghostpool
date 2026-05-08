//! RangeCheckChip: proves values are in [0, 2^29).
//!
//! Foundation chip for the GhostPool proof system. Every limb, carry,
//! and nibble in other chips flows through the range check.
//!
//! Strategy: decomposes each value into 3 bytes + 5-bit high part,
//! constraining `value = byte_0 + byte_1*256 + byte_2*65536 + high_bits*2^24`.
//! Byte membership [0, 256) is enforced via the RANGE_CHECK bus (LogUp).

pub mod air;
pub mod columns;
pub mod trace;

use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::chip::{GhostChip, TraceGenerator};
use crate::plonky3::config::Val;

use self::columns::NUM_RANGE_CHECK_COLS;
use self::trace::{RangeCheckRequest, generate_range_check_trace};

/// The RangeCheck chip.
pub struct RangeCheckChip;

impl GhostChip for RangeCheckChip {
    fn name(&self) -> &'static str {
        "range_check"
    }

    fn trace_width(&self) -> usize {
        NUM_RANGE_CHECK_COLS
    }
}

impl TraceGenerator<Vec<RangeCheckRequest>> for RangeCheckChip {
    fn generate_trace(
        &self,
        witness: &Vec<RangeCheckRequest>,
        min_log_rows: usize,
    ) -> RowMajorMatrix<Val> {
        generate_range_check_trace(witness, min_log_rows)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use p3_matrix::Matrix;
    use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Engine;
    use openvm_stark_sdk::engine::StarkFriEngine;

    use super::*;

    #[test]
    fn chip_metadata() {
        let chip = RangeCheckChip;
        assert_eq!(chip.name(), "range_check");
        assert_eq!(chip.trace_width(), NUM_RANGE_CHECK_COLS);
    }

    #[test]
    fn prove_verify_valid_range_checks() {
        let requests = vec![
            RangeCheckRequest { value: 0 },
            RangeCheckRequest { value: 42 },
            RangeCheckRequest { value: 255 },
            RangeCheckRequest { value: 256 },
            RangeCheckRequest {
                value: (1 << 29) - 1,
            },
        ];

        let trace = generate_range_check_trace(&requests, 3);
        assert!(trace.height().is_power_of_two());

        let air = air::RangeCheckAir;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("valid range checks should verify");
    }

    #[test]
    fn prove_verify_single_zero() {
        let requests = vec![RangeCheckRequest { value: 0 }];

        let trace = generate_range_check_trace(&requests, 3);
        let air = air::RangeCheckAir;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("zero value should verify");
    }

    #[test]
    fn prove_verify_max_29bit() {
        let max_29 = (1u32 << 29) - 1;
        let requests = vec![RangeCheckRequest { value: max_29 }];

        let trace = generate_range_check_trace(&requests, 3);
        let air = air::RangeCheckAir;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("max 29-bit value should verify");
    }
}
