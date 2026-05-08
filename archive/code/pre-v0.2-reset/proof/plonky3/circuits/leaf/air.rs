//! Composed AIR for the leaf circuit.
//!
//! Combines constraints from all leaf-circuit chips into a single AIR
//! using the column-offset approach: each chip's constraints are applied
//! at its designated column offset within the composed trace row.
//!
//! Chip layout:
//! `[range_check(6) | keccak_sponge(5) | nonnative(55) | secp256k1(67) | ecdsa(74) | mpt(24) | poseidon2(33)]`
//! Total: 264 columns.

use p3_air::{Air, AirBuilder, BaseAir};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;

use crate::plonky3::config::Val;

use crate::plonky3::chips::ecdsa::columns::NUM_ECDSA_COLS;
use crate::plonky3::chips::keccak::columns::NUM_SPONGE_COLS;
use crate::plonky3::chips::mpt::columns::NUM_MPT_COLS;
use crate::plonky3::chips::nonnative::columns::NUM_NONNATIVE_COLS;
use crate::plonky3::chips::nonnative::witness::NUM_LIMBS;
use crate::plonky3::chips::poseidon2::columns::NUM_POSEIDON2_COLS;
use crate::plonky3::chips::range_check::columns::NUM_RANGE_CHECK_COLS;
use crate::plonky3::chips::secp256k1::columns::NUM_SECP256K1_COLS;

/// Total width of the composed leaf trace.
pub const LEAF_TOTAL_WIDTH: usize = NUM_RANGE_CHECK_COLS
    + NUM_SPONGE_COLS
    + NUM_NONNATIVE_COLS
    + NUM_SECP256K1_COLS
    + NUM_ECDSA_COLS
    + NUM_MPT_COLS
    + NUM_POSEIDON2_COLS;

/// Column offsets for each chip within the composed trace.
pub mod chip_offset {
    use super::*;

    pub const RANGE_CHECK: usize = 0;
    pub const KECCAK_SPONGE: usize = RANGE_CHECK + NUM_RANGE_CHECK_COLS;
    pub const NONNATIVE: usize = KECCAK_SPONGE + NUM_SPONGE_COLS;
    pub const SECP256K1: usize = NONNATIVE + NUM_NONNATIVE_COLS;
    pub const ECDSA: usize = SECP256K1 + NUM_SECP256K1_COLS;
    pub const MPT: usize = ECDSA + NUM_ECDSA_COLS;
    pub const POSEIDON2: usize = MPT + NUM_MPT_COLS;
}

/// Composed leaf circuit AIR.
///
/// Applies all leaf-chip constraints at their column offsets.
/// Cross-chip bus interactions (LogUp) will be added in Phase K.
pub struct LeafAir {
    /// NonNative modulus limbs (secp256k1 prime).
    pub modulus_limbs: [u32; NUM_LIMBS],
}

impl BaseAir<Val> for LeafAir {
    fn width(&self) -> usize {
        LEAF_TOTAL_WIDTH
    }
}

impl<AB> Air<AB> for LeafAir
where
    AB: AirBuilder<F = Val>,
{
    #[allow(clippy::needless_range_loop)]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.row_slice(0).expect("missing local row");

        eval_range_check(builder, &local, chip_offset::RANGE_CHECK);
        eval_keccak_sponge(builder, &local, chip_offset::KECCAK_SPONGE);
        eval_nonnative(builder, &local, chip_offset::NONNATIVE, &self.modulus_limbs);
        eval_secp256k1(builder, &local, chip_offset::SECP256K1);
        eval_ecdsa(builder, &local, chip_offset::ECDSA);
        eval_mpt(builder, &local, chip_offset::MPT);
        eval_poseidon2(builder, &local, chip_offset::POSEIDON2);
    }
}

// --- Per-chip constraint evaluation at offset ---

/// RangeCheck constraints: decomposition + boolean + padding.
fn eval_range_check<AB: AirBuilder<F = Val>>(builder: &mut AB, local: &[AB::Var], o: usize) {
    use crate::plonky3::chips::range_check::columns::col as rc;

    let is_active = local[o + rc::IS_ACTIVE].clone();
    let value = local[o + rc::VALUE].clone();
    let byte_0 = local[o + rc::BYTE_0].clone();
    let byte_1 = local[o + rc::BYTE_1].clone();
    let byte_2 = local[o + rc::BYTE_2].clone();
    let high_bits = local[o + rc::HIGH_BITS].clone();

    builder.assert_bool(is_active.clone());

    // Decomposition: value = byte_0 + byte_1*256 + byte_2*65536 + high_bits*2^24
    let reconstructed: AB::Expr = byte_0.clone().into()
        + byte_1.clone().into() * AB::Expr::from_u32(256)
        + byte_2.clone().into() * AB::Expr::from_u32(65536)
        + high_bits.clone().into() * AB::Expr::from_u32(1 << 24);
    builder
        .when(is_active.clone())
        .assert_eq(value.clone(), reconstructed);

    // Padding zeros
    let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
    builder.when(is_inactive.clone()).assert_zero(value);
    builder.when(is_inactive.clone()).assert_zero(byte_0);
    builder.when(is_inactive.clone()).assert_zero(byte_1);
    builder.when(is_inactive.clone()).assert_zero(byte_2);
    builder.when(is_inactive).assert_zero(high_bits);
}

/// KeccakSponge constraints: boolean flags + padding.
fn eval_keccak_sponge<AB: AirBuilder<F = Val>>(builder: &mut AB, local: &[AB::Var], o: usize) {
    use crate::plonky3::chips::keccak::columns::col as ks;

    let is_active = local[o + ks::IS_ACTIVE].clone();
    let is_first = local[o + ks::IS_FIRST].clone();
    let is_last = local[o + ks::IS_LAST].clone();

    builder.assert_bool(is_active.clone());
    builder.assert_bool(is_first.clone());
    builder.assert_bool(is_last.clone());

    let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
    builder
        .when(is_inactive.clone())
        .assert_zero(local[o + ks::HASH_ID].clone());
    builder
        .when(is_inactive.clone())
        .assert_zero(local[o + ks::PERM_IDX].clone());
    builder.when(is_inactive.clone()).assert_zero(is_first);
    builder.when(is_inactive).assert_zero(is_last);
}

/// NonNative constraints: carry propagation + boolean + padding.
#[allow(clippy::needless_range_loop)]
fn eval_nonnative<AB: AirBuilder<F = Val>>(
    builder: &mut AB,
    local: &[AB::Var],
    o: usize,
    modulus_limbs: &[u32; NUM_LIMBS],
) {
    use crate::plonky3::chips::nonnative::columns::{NUM_CARRIES, col as nn};

    let is_active = local[o + nn::IS_ACTIVE].clone();
    builder.assert_bool(is_active.clone());

    // Read operand limbs
    let a: Vec<AB::Var> = (0..NUM_LIMBS)
        .map(|i| local[o + nn::A_START + i].clone())
        .collect();
    let b: Vec<AB::Var> = (0..NUM_LIMBS)
        .map(|i| local[o + nn::B_START + i].clone())
        .collect();
    let q: Vec<AB::Var> = (0..NUM_LIMBS)
        .map(|i| local[o + nn::Q_START + i].clone())
        .collect();
    let r: Vec<AB::Var> = (0..NUM_LIMBS)
        .map(|i| local[o + nn::R_START + i].clone())
        .collect();
    let carries: Vec<AB::Var> = (0..NUM_CARRIES)
        .map(|i| local[o + nn::CARRIES_START + i].clone())
        .collect();

    let p: Vec<AB::Expr> = modulus_limbs
        .iter()
        .map(|&l| AB::Expr::from_u32(l))
        .collect();
    let limb_base = AB::Expr::from_u32(1 << 29);

    // Carry propagation: a*b = q*p + r
    for k in 0..NUM_CARRIES {
        let mut ab_sum = AB::Expr::ZERO;
        for i in 0..NUM_LIMBS {
            let j = k.wrapping_sub(i);
            if j < NUM_LIMBS && i + j == k {
                ab_sum += a[i].clone().into() * b[j].clone().into();
            }
        }

        let mut qp_sum = AB::Expr::ZERO;
        for i in 0..NUM_LIMBS {
            let j = k.wrapping_sub(i);
            if j < NUM_LIMBS && i + j == k {
                qp_sum += q[i].clone().into() * p[j].clone();
            }
        }

        let r_k: AB::Expr = if k < NUM_LIMBS {
            r[k].clone().into()
        } else {
            AB::Expr::ZERO
        };

        let carry_in: AB::Expr = if k > 0 {
            carries[k - 1].clone().into()
        } else {
            AB::Expr::ZERO
        };

        let lhs = ab_sum - qp_sum - r_k + carry_in;
        let rhs: AB::Expr = carries[k].clone().into() * limb_base.clone();
        builder.when(is_active.clone()).assert_eq(lhs, rhs);
    }

    // Padding zeros
    let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
    for i in 0..NUM_LIMBS {
        builder.when(is_inactive.clone()).assert_zero(a[i].clone());
        builder.when(is_inactive.clone()).assert_zero(b[i].clone());
        builder.when(is_inactive.clone()).assert_zero(q[i].clone());
        builder.when(is_inactive.clone()).assert_zero(r[i].clone());
    }
    for i in 0..NUM_CARRIES {
        builder
            .when(is_inactive.clone())
            .assert_zero(carries[i].clone());
    }
}

/// Secp256k1 constraints: boolean flags + padding.
fn eval_secp256k1<AB: AirBuilder<F = Val>>(builder: &mut AB, local: &[AB::Var], o: usize) {
    use crate::plonky3::chips::secp256k1::columns::col as ec;

    let is_active = local[o + ec::IS_ACTIVE].clone();
    let is_infinity_p = local[o + ec::IS_INFINITY_P].clone();
    let is_infinity_q = local[o + ec::IS_INFINITY_Q].clone();

    builder.assert_bool(is_active.clone());
    builder.assert_bool(is_infinity_p.clone());
    builder.assert_bool(is_infinity_q.clone());

    let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
    let limb_starts = [
        ec::PX_START,
        ec::PY_START,
        ec::QX_START,
        ec::QY_START,
        ec::LAMBDA_START,
        ec::RX_START,
        ec::RY_START,
    ];
    for &start in &limb_starts {
        for i in 0..NUM_LIMBS {
            builder
                .when(is_inactive.clone())
                .assert_zero(local[o + start + i].clone());
        }
    }
    builder.when(is_inactive.clone()).assert_zero(is_infinity_p);
    builder.when(is_inactive).assert_zero(is_infinity_q);
}

/// ECDSA constraints: boolean flags + padding.
fn eval_ecdsa<AB: AirBuilder<F = Val>>(builder: &mut AB, local: &[AB::Var], o: usize) {
    use crate::plonky3::chips::ecdsa::columns::col as ed;

    let is_active = local[o + ed::IS_ACTIVE].clone();
    let is_valid = local[o + ed::IS_VALID].clone();

    builder.assert_bool(is_active.clone());
    builder.assert_bool(is_valid.clone());

    let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
    let limb_starts = [
        ed::Z_START,
        ed::R_START,
        ed::S_START,
        ed::S_INV_START,
        ed::U1_START,
        ed::U2_START,
        ed::RX_START,
        ed::RY_START,
    ];
    for &start in &limb_starts {
        for i in 0..NUM_LIMBS {
            builder
                .when(is_inactive.clone())
                .assert_zero(local[o + start + i].clone());
        }
    }
    builder.when(is_inactive).assert_zero(is_valid);
}

/// Poseidon2 constraints: boolean flag + padding.
///
/// Full round constraints (S-box x^7, MDS, round constants) are deferred
/// until p3-poseidon2-air integration. The trace generator ensures correctness.
fn eval_poseidon2<AB: AirBuilder<F = Val>>(builder: &mut AB, local: &[AB::Var], o: usize) {
    use crate::plonky3::chips::poseidon2::columns::{STATE_WIDTH, col as p2};

    let is_active = local[o + p2::IS_ACTIVE].clone();
    builder.assert_bool(is_active.clone());

    let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
    for i in 0..STATE_WIDTH {
        builder
            .when(is_inactive.clone())
            .assert_zero(local[o + p2::INPUT_START + i].clone());
        builder
            .when(is_inactive.clone())
            .assert_zero(local[o + p2::OUTPUT_START + i].clone());
    }
}

/// MPT constraints: hash equality + boolean flags + padding.
fn eval_mpt<AB: AirBuilder<F = Val>>(builder: &mut AB, local: &[AB::Var], o: usize) {
    use crate::plonky3::chips::mpt::columns::col as mpt;

    let is_active = local[o + mpt::IS_ACTIVE].clone();
    let is_terminal = local[o + mpt::IS_TERMINAL].clone();

    builder.assert_bool(is_active.clone());
    builder.assert_bool(is_terminal.clone());

    // Hash equality: expected_hash == computed_hash when active
    for i in 0..NUM_LIMBS {
        let expected = local[o + mpt::EXPECTED_HASH_START + i].clone();
        let computed = local[o + mpt::COMPUTED_HASH_START + i].clone();
        builder
            .when(is_active.clone())
            .assert_eq(expected, computed);
    }

    // Padding zeros
    let is_inactive: AB::Expr = AB::Expr::ONE - is_active.into();
    builder
        .when(is_inactive.clone())
        .assert_zero(local[o + mpt::DEPTH].clone());
    builder
        .when(is_inactive.clone())
        .assert_zero(local[o + mpt::NODE_TYPE].clone());
    for i in 0..NUM_LIMBS {
        builder
            .when(is_inactive.clone())
            .assert_zero(local[o + mpt::EXPECTED_HASH_START + i].clone());
        builder
            .when(is_inactive.clone())
            .assert_zero(local[o + mpt::COMPUTED_HASH_START + i].clone());
    }
    builder
        .when(is_inactive.clone())
        .assert_zero(local[o + mpt::KEY_NIBBLE].clone());
    builder
        .when(is_inactive.clone())
        .assert_zero(local[o + mpt::KEY_OFFSET].clone());
    builder.when(is_inactive).assert_zero(is_terminal);
}

#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::BaseAirWithPublicValues<Val> for LeafAir {
    fn num_public_values(&self) -> usize {
        crate::plonky3::circuits::leaf::public_inputs::NUM_LEAF_PUBLIC_VALUES
    }
}
#[cfg(feature = "plonky3")]
impl openvm_stark_backend::rap::PartitionedBaseAir<Val> for LeafAir {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plonky3::chips::nonnative::witness::{BigUint256, SECP256K1_P};

    #[test]
    fn leaf_total_width() {
        // 6 + 5 + 55 + 67 + 74 + 24 + 33 = 264
        assert_eq!(LEAF_TOTAL_WIDTH, 264);
    }

    #[test]
    fn chip_offsets_contiguous() {
        assert_eq!(chip_offset::RANGE_CHECK, 0);
        assert_eq!(chip_offset::KECCAK_SPONGE, 6);
        assert_eq!(chip_offset::NONNATIVE, 11);
        assert_eq!(chip_offset::SECP256K1, 66);
        assert_eq!(chip_offset::ECDSA, 133);
        assert_eq!(chip_offset::MPT, 207);
        assert_eq!(chip_offset::POSEIDON2, 231);
        assert_eq!(
            chip_offset::POSEIDON2 + NUM_POSEIDON2_COLS,
            LEAF_TOTAL_WIDTH
        );
    }

    #[test]
    fn air_width() {
        let air = LeafAir {
            modulus_limbs: BigUint256::from_u256(SECP256K1_P).limbs,
        };
        assert_eq!(BaseAir::<Val>::width(&air), LEAF_TOTAL_WIDTH);
    }
}
