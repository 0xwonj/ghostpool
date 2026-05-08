//! AIR constraints for the NonNativeChip.
//!
//! Core constraint: a * b = q * p + r at the limb level.
//!
//! For each limb position k, the schoolbook product terms satisfy:
//!   Σ_{i+j=k} a[i]*b[j] - Σ_{i+j=k} q[i]*p[j] - r[k] + carry[k-1] = carry[k] * 2^29
//!
//! The carry chain propagates differences through the limb structure.
//! All limbs and carries are range-checked via the RANGE_CHECK bus (Phase I).

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use crate::plonky3::config::Val;

use super::columns::{NUM_NONNATIVE_COLS, col};
use super::witness::NUM_LIMBS;

/// The NonNative arithmetic AIR.
///
/// Constrains modular arithmetic operations on 256-bit values
/// represented as 9×29-bit limbs in BabyBear.
pub struct NonNativeAir {
    /// The modulus limbs (e.g., secp256k1 p or n), baked into constraints.
    pub modulus_limbs: [u32; NUM_LIMBS],
}

impl BaseAir<Val> for NonNativeAir {
    fn width(&self) -> usize {
        NUM_NONNATIVE_COLS
    }
}

impl<AB> Air<AB> for NonNativeAir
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

        // Read operand limbs
        let a: Vec<AB::Var> = (0..NUM_LIMBS)
            .map(|i| local[col::A_START + i].clone())
            .collect();
        let b: Vec<AB::Var> = (0..NUM_LIMBS)
            .map(|i| local[col::B_START + i].clone())
            .collect();
        let q: Vec<AB::Var> = (0..NUM_LIMBS)
            .map(|i| local[col::Q_START + i].clone())
            .collect();
        let r: Vec<AB::Var> = (0..NUM_LIMBS)
            .map(|i| local[col::R_START + i].clone())
            .collect();

        let num_carries = super::columns::NUM_CARRIES;
        let carries: Vec<AB::Var> = (0..num_carries)
            .map(|i| local[col::CARRIES_START + i].clone())
            .collect();

        // Modulus as expressions
        let p: Vec<AB::Expr> = self
            .modulus_limbs
            .iter()
            .map(|&l| AB::Expr::from_u32(l))
            .collect();

        let limb_base = AB::Expr::from_u32(1 << 29);

        // Constraint 2: carry propagation for a*b = q*p + r
        // For each position k in [0, 2*NUM_LIMBS-1):
        //   Σ_{i+j=k} a[i]*b[j] - Σ_{i+j=k} q[i]*p[j] - r[k] + carry_in = carry[k] * 2^29
        for k in 0..num_carries {
            // Compute Σ_{i+j=k} a[i]*b[j]
            let mut ab_sum = AB::Expr::ZERO;
            for i in 0..NUM_LIMBS {
                let j = k.wrapping_sub(i);
                if j < NUM_LIMBS && i + j == k {
                    ab_sum += a[i].clone().into() * b[j].clone().into();
                }
            }

            // Compute Σ_{i+j=k} q[i]*p[j]
            let mut qp_sum = AB::Expr::ZERO;
            for i in 0..NUM_LIMBS {
                let j = k.wrapping_sub(i);
                if j < NUM_LIMBS && i + j == k {
                    qp_sum += q[i].clone().into() * p[j].clone();
                }
            }

            // r[k] (only for k < NUM_LIMBS)
            let r_k: AB::Expr = if k < NUM_LIMBS {
                r[k].clone().into()
            } else {
                AB::Expr::ZERO
            };

            // carry_in (0 for k=0, carries[k-1] for k>0)
            let carry_in: AB::Expr = if k > 0 {
                carries[k - 1].clone().into()
            } else {
                AB::Expr::ZERO
            };

            // Constraint: ab_sum - qp_sum - r_k + carry_in = carries[k] * 2^29
            let lhs = ab_sum - qp_sum - r_k + carry_in;
            let rhs: AB::Expr = carries[k].clone().into() * limb_base.clone();

            builder.when(is_active.clone()).assert_eq(lhs, rhs);
        }

        // Constraint 3: padding rows have all-zero columns
        let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
        for i in 0..NUM_LIMBS {
            builder.when(is_inactive.clone()).assert_zero(a[i].clone());
            builder.when(is_inactive.clone()).assert_zero(b[i].clone());
            builder.when(is_inactive.clone()).assert_zero(q[i].clone());
            builder.when(is_inactive.clone()).assert_zero(r[i].clone());
        }
        for i in 0..num_carries {
            builder
                .when(is_inactive.clone())
                .assert_zero(carries[i].clone());
        }
    }
}

#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::BaseAirWithPublicValues<Val> for NonNativeAir {}
#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::PartitionedBaseAir<Val> for NonNativeAir {}

#[cfg(test)]
mod tests {
    use super::super::witness::SECP256K1_P;
    use super::*;

    #[test]
    fn air_width() {
        let air = NonNativeAir {
            modulus_limbs: BigUint256::from_u256(SECP256K1_P).limbs,
        };
        assert_eq!(BaseAir::<Val>::width(&air), NUM_NONNATIVE_COLS);
    }

    use super::super::witness::BigUint256;
}
