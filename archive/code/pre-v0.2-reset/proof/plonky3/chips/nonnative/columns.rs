//! Column layout for the NonNativeChip.
//!
//! Each row represents one modular arithmetic operation.
//! The chip verifies a*b = q*p + r at the limb level with carry propagation.

use super::witness::NUM_LIMBS;

/// Operation type flags.
pub mod op {
    /// Modular multiplication: a*b mod p.
    pub const MULMOD: u32 = 0;
    /// Modular addition: (a + b) mod p.
    pub const ADDMOD: u32 = 1;
    /// Modular subtraction: (a - b) mod p.
    pub const SUBMOD: u32 = 2;
    /// Modular inverse check: a * a_inv ≡ 1 (mod p).
    pub const MODINV: u32 = 3;
}

/// Number of carry limbs for the product difference (2 * NUM_LIMBS - 1).
pub const NUM_CARRIES: usize = NUM_LIMBS * 2 - 1;

/// Column index offsets for the nonnative arithmetic trace.
pub mod col {
    use super::NUM_CARRIES;
    use super::NUM_LIMBS;

    /// Operation type (one of op::*).
    pub const OP_TYPE: usize = 0;

    /// First operand limbs a[0..9].
    pub const A_START: usize = 1;

    /// Second operand limbs b[0..9].
    pub const B_START: usize = A_START + NUM_LIMBS;

    /// Quotient limbs q[0..9].
    pub const Q_START: usize = B_START + NUM_LIMBS;

    /// Result/remainder limbs r[0..9].
    pub const R_START: usize = Q_START + NUM_LIMBS;

    /// Carry chain values carries[0..17].
    pub const CARRIES_START: usize = R_START + NUM_LIMBS;

    /// Whether this row is active (1) or padding (0).
    pub const IS_ACTIVE: usize = CARRIES_START + NUM_CARRIES;
}

/// Total number of main trace columns.
/// op_type(1) + a(9) + b(9) + q(9) + r(9) + carries(17) + is_active(1) = 55
pub const NUM_NONNATIVE_COLS: usize = col::IS_ACTIVE + 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_count() {
        // 1 + 9 + 9 + 9 + 9 + 17 + 1 = 55
        assert_eq!(NUM_NONNATIVE_COLS, 55);
    }

    #[test]
    fn column_offsets_non_overlapping() {
        assert_eq!(col::OP_TYPE, 0);
        assert_eq!(col::A_START, 1);
        assert_eq!(col::B_START, 10);
        assert_eq!(col::Q_START, 19);
        assert_eq!(col::R_START, 28);
        assert_eq!(col::CARRIES_START, 37);
        assert_eq!(col::IS_ACTIVE, 54);
    }
}
