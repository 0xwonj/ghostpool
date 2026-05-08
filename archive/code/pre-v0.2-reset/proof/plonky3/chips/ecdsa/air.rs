//! AIR constraints for the EcdsaChip.
//!
//! The ECDSA chip orchestrates NonNative and Secp256k1 chips.
//! The core constraints are:
//! 1. s * s_inv ≡ 1 (mod n) — verified via NonNative bus
//! 2. u1 = z * s_inv mod n — verified via NonNative bus
//! 3. u2 = r * s_inv mod n — verified via NonNative bus
//! 4. R = u1*G + u2*Q — verified via Secp256k1 bus
//! 5. R.x ≡ r (mod n) — verified via NonNative comparison
//!
//! Here we constrain structural correctness and boolean flags.
//! The arithmetic is verified via bus interactions in the composed circuit.

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use crate::plonky3::config::Val;

use super::super::nonnative::witness::NUM_LIMBS;
use super::columns::{NUM_ECDSA_COLS, col};

/// The ECDSA AIR.
pub struct EcdsaAir;

impl BaseAir<Val> for EcdsaAir {
    fn width(&self) -> usize {
        NUM_ECDSA_COLS
    }
}

impl<AB> Air<AB> for EcdsaAir
where
    AB: AirBuilder<F = Val>,
{
    #[allow(clippy::needless_range_loop)]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.row_slice(0).expect("missing local row");

        let is_active = local[col::IS_ACTIVE].clone();
        let is_valid = local[col::IS_VALID].clone();

        // Constraint 1: is_active and is_valid are boolean
        builder.assert_bool(is_active.clone());
        builder.assert_bool(is_valid.clone());

        // Constraint 2: padding rows have all-zero columns
        let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();

        // Zero all limb columns when inactive
        let limb_col_starts = [
            col::Z_START,
            col::R_START,
            col::S_START,
            col::S_INV_START,
            col::U1_START,
            col::U2_START,
            col::RX_START,
            col::RY_START,
        ];
        for &start in &limb_col_starts {
            for i in 0..NUM_LIMBS {
                builder
                    .when(is_inactive.clone())
                    .assert_zero(local[start + i].clone());
            }
        }
        builder.when(is_inactive.clone()).assert_zero(is_valid);

        // Note: Arithmetic correctness constraints (s*s_inv ≡ 1, u1 = z*s_inv, etc.)
        // are enforced via bus interactions to NonNative and Secp256k1 chips
        // in the composed circuit (Phase I).
        let _ = is_inactive;
    }
}

#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::BaseAirWithPublicValues<Val> for EcdsaAir {}
#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::PartitionedBaseAir<Val> for EcdsaAir {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn air_width() {
        let air = EcdsaAir;
        assert_eq!(BaseAir::<Val>::width(&air), NUM_ECDSA_COLS);
    }
}
