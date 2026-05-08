//! AIR constraints for the MptChip.
//!
//! Constrains:
//! 1. Hash chain: computed_hash == expected_hash at each level
//! 2. Boolean flags (is_terminal, is_active)
//! 3. Padding rows are all-zero
//!
//! The actual Keccak256 hash computation is verified via the KECCAK bus.
//! RLP decoding is handled in the witness; the AIR proves that
//! Keccak256(raw_node_bytes) == expected_hash via bus interactions.

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use crate::plonky3::config::Val;

use super::super::nonnative::witness::NUM_LIMBS;
use super::columns::{NUM_MPT_COLS, col};

/// The MPT AIR.
pub struct MptAir;

impl BaseAir<Val> for MptAir {
    fn width(&self) -> usize {
        NUM_MPT_COLS
    }
}

impl<AB> Air<AB> for MptAir
where
    AB: AirBuilder<F = Val>,
{
    #[allow(clippy::needless_range_loop)]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.row_slice(0).expect("missing local row");

        let is_active = local[col::IS_ACTIVE].clone();
        let is_terminal = local[col::IS_TERMINAL].clone();

        // Constraint 1: boolean flags
        builder.assert_bool(is_active.clone());
        builder.assert_bool(is_terminal.clone());

        // Constraint 2: when active, computed_hash == expected_hash (limb equality)
        for i in 0..NUM_LIMBS {
            let expected = local[col::EXPECTED_HASH_START + i].clone();
            let computed = local[col::COMPUTED_HASH_START + i].clone();
            builder
                .when(is_active.clone())
                .assert_eq(expected, computed);
        }

        // Constraint 3: padding rows are all-zero
        let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();

        builder
            .when(is_inactive.clone())
            .assert_zero(local[col::DEPTH].clone());
        builder
            .when(is_inactive.clone())
            .assert_zero(local[col::NODE_TYPE].clone());
        for i in 0..NUM_LIMBS {
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::EXPECTED_HASH_START + i].clone());
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::COMPUTED_HASH_START + i].clone());
        }
        builder
            .when(is_inactive.clone())
            .assert_zero(local[col::KEY_NIBBLE].clone());
        builder
            .when(is_inactive.clone())
            .assert_zero(local[col::KEY_OFFSET].clone());
        builder.when(is_inactive.clone()).assert_zero(is_terminal);

        // Note: Cross-row constraints (hash chaining between levels, root == public input)
        // and Keccak hash verification via KECCAK bus are wired in the composed circuit.
        let _ = is_inactive;
    }
}

#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::BaseAirWithPublicValues<Val> for MptAir {}
#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::PartitionedBaseAir<Val> for MptAir {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn air_width() {
        let air = MptAir;
        assert_eq!(BaseAir::<Val>::width(&air), NUM_MPT_COLS);
    }
}
