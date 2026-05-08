//! AIR constraints for the DepCircuit.
//!
//! Constrains the Poseidon2 Merkle path structure:
//! 1. Boolean flags (direction_bit, is_active)
//! 2. Hash chain: next row's current == this row's parent
//! 3. Padding rows are all-zero
//!
//! The actual Poseidon2 hash computation (parent = compress(left, right))
//! is verified via the Poseidon2 chip bus. For now, the witness computation
//! ensures correctness.

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use crate::plonky3::config::Val;

use super::columns::{DIGEST_WIDTH, NUM_DEP_COLS, col};

/// The dependency proof AIR.
pub struct DepAir;

impl BaseAir<Val> for DepAir {
    fn width(&self) -> usize {
        NUM_DEP_COLS
    }
}

impl<AB> Air<AB> for DepAir
where
    AB: AirBuilder<F = Val>,
{
    #[allow(clippy::needless_range_loop)]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.row_slice(0).expect("missing local row");
        let next = main.row_slice(1).expect("missing next row");

        let is_active = local[col::IS_ACTIVE].clone();
        let direction_bit = local[col::DIRECTION_BIT].clone();
        let next_is_active = next[col::IS_ACTIVE].clone();

        // Constraint 1: boolean flags
        builder.assert_bool(is_active.clone());
        builder.assert_bool(direction_bit.clone());

        // Constraint 2: hash chain - when both this row and next are active,
        // next row's current digest == this row's parent digest.
        let both_active: AB::Expr = is_active.clone().into() * next_is_active.into();
        for i in 0..DIGEST_WIDTH {
            let parent_i = local[col::PARENT_START + i].clone();
            let next_current_i = next[col::CURRENT_START + i].clone();
            builder
                .when(both_active.clone())
                .assert_eq(parent_i, next_current_i);
        }

        // Constraint 3: padding rows are all-zero
        let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
        builder
            .when(is_inactive.clone())
            .assert_zero(local[col::LEVEL].clone());
        builder.when(is_inactive.clone()).assert_zero(direction_bit);
        for i in 0..DIGEST_WIDTH {
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::CURRENT_START + i].clone());
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::SIBLING_START + i].clone());
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::PARENT_START + i].clone());
        }
    }
}

#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::BaseAirWithPublicValues<Val> for DepAir {
    fn num_public_values(&self) -> usize {
        super::public_inputs::NUM_DEP_PUBLIC_VALUES
    }
}
#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::PartitionedBaseAir<Val> for DepAir {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn air_width() {
        let air = DepAir;
        assert_eq!(BaseAir::<Val>::width(&air), NUM_DEP_COLS);
    }
}
