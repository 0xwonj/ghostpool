//! Sponge overlay AIR for the Keccak chip.
//!
//! Constrains the sponge construction metadata:
//! - Boolean flags (is_first, is_last, is_active)
//! - Permutation ordering within each hash
//! - Padding rows are all-zero
//!
//! The actual permutation constraints come from p3_keccak_air::KeccakAir
//! which is wired via the KECCAK bus in the composed circuit.

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use crate::plonky3::config::Val;

use super::columns::{NUM_SPONGE_COLS, col};

/// The Keccak sponge overlay AIR.
pub struct KeccakSpongeAir;

impl BaseAir<Val> for KeccakSpongeAir {
    fn width(&self) -> usize {
        NUM_SPONGE_COLS
    }
}

impl<AB> Air<AB> for KeccakSpongeAir
where
    AB: AirBuilder<F = Val>,
{
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.row_slice(0).expect("missing local row");

        let is_active = local[col::IS_ACTIVE].clone();
        let is_first = local[col::IS_FIRST].clone();
        let is_last = local[col::IS_LAST].clone();

        // Constraint 1: boolean flags
        builder.assert_bool(is_active.clone());
        builder.assert_bool(is_first.clone());
        builder.assert_bool(is_last.clone());

        // Constraint 2: padding rows have all-zero columns
        let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
        builder
            .when(is_inactive.clone())
            .assert_zero(local[col::HASH_ID].clone());
        builder
            .when(is_inactive.clone())
            .assert_zero(local[col::PERM_IDX].clone());
        builder.when(is_inactive.clone()).assert_zero(is_first);
        builder.when(is_inactive.clone()).assert_zero(is_last);

        // Note: Cross-row constraints (perm_idx incrementing, hash_id chaining)
        // and permutation correctness via KECCAK bus are wired in the composed
        // circuit (Phase I).
        let _ = is_inactive;
    }
}

#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::BaseAirWithPublicValues<Val> for KeccakSpongeAir {}
#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::PartitionedBaseAir<Val> for KeccakSpongeAir {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn air_width() {
        let air = KeccakSpongeAir;
        assert_eq!(BaseAir::<Val>::width(&air), NUM_SPONGE_COLS);
    }
}
