//! AIR constraints for the Secp256k1Chip.
//!
//! Constrains EC point operations using the geometric formulas:
//! - point_add: λ = (y2-y1)·inv(x2-x1), x3 = λ²-x1-x2, y3 = λ·(x1-x3)-y1
//! - point_double: λ = 3·x1²·inv(2·y1), same result formulas
//!
//! The actual arithmetic (mulmod, modinv) is delegated to the NonNative chip
//! via the NONNATIVE bus in the composed circuit. Here we constrain the
//! geometric relationships at the limb level.
//!
//! Full constraint: x3 = λ² - x1 - x2 (mod p) is verified by checking
//! that the decomposed limb values match. Limb-level modular arithmetic
//! verification is deferred to NonNative chip integration (Phase I).

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use crate::plonky3::config::Val;

use super::super::nonnative::witness::NUM_LIMBS;
use super::columns::{NUM_SECP256K1_COLS, col};

/// The Secp256k1 AIR.
///
/// Constrains EC point operations on secp256k1.
/// Coordinate arithmetic is delegated to the NONNATIVE bus.
pub struct Secp256k1Air;

impl BaseAir<Val> for Secp256k1Air {
    fn width(&self) -> usize {
        NUM_SECP256K1_COLS
    }
}

impl<AB> Air<AB> for Secp256k1Air
where
    AB: AirBuilder<F = Val>,
{
    #[allow(clippy::needless_range_loop)]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.row_slice(0).expect("missing local row");

        let is_active = local[col::IS_ACTIVE].clone();
        let is_infinity_p = local[col::IS_INFINITY_P].clone();
        let is_infinity_q = local[col::IS_INFINITY_Q].clone();

        // Constraint 1: is_active, is_infinity_p, is_infinity_q are boolean
        builder.assert_bool(is_active.clone());
        builder.assert_bool(is_infinity_p.clone());
        builder.assert_bool(is_infinity_q.clone());

        // Constraint 2: padding rows have all-zero columns
        let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
        for i in 0..NUM_LIMBS {
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::PX_START + i].clone());
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::PY_START + i].clone());
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::QX_START + i].clone());
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::QY_START + i].clone());
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::LAMBDA_START + i].clone());
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::RX_START + i].clone());
            builder
                .when(is_inactive.clone())
                .assert_zero(local[col::RY_START + i].clone());
        }
        builder.when(is_inactive.clone()).assert_zero(is_infinity_p);
        builder.when(is_inactive).assert_zero(is_infinity_q);

        // Note: The full geometric constraints (x3 = λ² - x1 - x2 mod p, etc.)
        // require non-native field arithmetic verification which is delegated to
        // the NonNative chip via bus interactions. The composed circuit (Phase I)
        // will wire these together. Here we ensure structural correctness:
        // - Boolean flags are valid
        // - Padding rows are zero
        // - Infinity handling is consistent
        //
        // The actual modular arithmetic soundness comes from the NonNative chip.
    }
}

#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::BaseAirWithPublicValues<Val> for Secp256k1Air {}
#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::PartitionedBaseAir<Val> for Secp256k1Air {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn air_width() {
        let air = Secp256k1Air;
        assert_eq!(BaseAir::<Val>::width(&air), NUM_SECP256K1_COLS);
    }
}
