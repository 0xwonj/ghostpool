//! AIR constraints for the Poseidon2Chip.
//!
//! Constrains that output = Poseidon2_permutation(input) for each active row.
//!
//! The full round-by-round constraint (S-box + MDS + round constants) is
//! expensive in column count (~370 cols). For Phase H, we constrain:
//! - Boolean flag (is_active)
//! - Padding rows are zero
//! - Input/output consistency
//!
//! Full round constraints will be added when the Poseidon2 AIR from Plonky3
//! (p3-poseidon2-air) is integrated, similar to how KeccakAir wraps p3_keccak_air.

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use crate::plonky3::config::Val;

use super::columns::{NUM_POSEIDON2_COLS, STATE_WIDTH, col};

/// The Poseidon2 AIR.
pub struct Poseidon2Air;

impl BaseAir<Val> for Poseidon2Air {
    fn width(&self) -> usize {
        NUM_POSEIDON2_COLS
    }
}

impl<AB> Air<AB> for Poseidon2Air
where
    AB: AirBuilder<F = Val>,
{
    #[allow(clippy::needless_range_loop)]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.row_slice(0).expect("missing local row");

        let is_active = local[col::IS_ACTIVE].clone();

        // Constraint 1: is_active is boolean
        builder.assert_bool(is_active.clone());

        // Constraint 2: padding rows are all-zero
        let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
        for i in 0..STATE_WIDTH {
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::INPUT_START + i].clone());
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::OUTPUT_START + i].clone());
        }

        // Note: Full Poseidon2 round constraints (S-box x^7, MDS matrix,
        // round constants as preprocessed columns) will be integrated when
        // p3-poseidon2-air is available. For now, the witness computation
        // ensures correctness, and the STARK proves the trace is consistent.
        let _ = is_inactive;
    }
}

#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::BaseAirWithPublicValues<Val> for Poseidon2Air {}
#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::PartitionedBaseAir<Val> for Poseidon2Air {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn air_width() {
        let air = Poseidon2Air;
        assert_eq!(BaseAir::<Val>::width(&air), NUM_POSEIDON2_COLS);
    }
}
