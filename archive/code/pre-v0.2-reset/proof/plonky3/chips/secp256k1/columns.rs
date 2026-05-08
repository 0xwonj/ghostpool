//! Column layout for the Secp256k1Chip.
//!
//! Each row represents one EC operation (point_add or point_double).
//! Coordinates are stored as 9×29-bit limbs.

use super::super::nonnative::witness::NUM_LIMBS;

/// Operation type flags.
pub mod op {
    /// Point addition: P + Q.
    pub const POINT_ADD: u32 = 0;
    /// Point doubling: 2P.
    pub const POINT_DOUBLE: u32 = 1;
}

/// Column index offsets for the secp256k1 trace.
pub mod col {
    use super::NUM_LIMBS;

    /// Operation type (one of op::*).
    pub const OP_TYPE: usize = 0;

    /// P.x limbs [0..9).
    pub const PX_START: usize = 1;
    /// P.y limbs [0..9).
    pub const PY_START: usize = PX_START + NUM_LIMBS;

    /// Q.x limbs [0..9) (for addition; unused in doubling).
    pub const QX_START: usize = PY_START + NUM_LIMBS;
    /// Q.y limbs [0..9).
    pub const QY_START: usize = QX_START + NUM_LIMBS;

    /// Lambda (slope) limbs [0..9).
    pub const LAMBDA_START: usize = QY_START + NUM_LIMBS;

    /// Result x limbs [0..9).
    pub const RX_START: usize = LAMBDA_START + NUM_LIMBS;
    /// Result y limbs [0..9).
    pub const RY_START: usize = RX_START + NUM_LIMBS;

    /// Whether P is at infinity.
    pub const IS_INFINITY_P: usize = RY_START + NUM_LIMBS;
    /// Whether Q is at infinity.
    pub const IS_INFINITY_Q: usize = IS_INFINITY_P + 1;

    /// Whether this row is active (1) or padding (0).
    pub const IS_ACTIVE: usize = IS_INFINITY_Q + 1;
}

/// Total number of main trace columns.
/// op_type(1) + px(9) + py(9) + qx(9) + qy(9) + lambda(9) + rx(9) + ry(9)
/// + is_infinity_p(1) + is_infinity_q(1) + is_active(1) = 67
pub const NUM_SECP256K1_COLS: usize = col::IS_ACTIVE + 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_count() {
        // 1 + 7*9 + 3 = 67
        assert_eq!(NUM_SECP256K1_COLS, 67);
    }

    #[test]
    fn column_offsets_non_overlapping() {
        assert_eq!(col::OP_TYPE, 0);
        assert_eq!(col::PX_START, 1);
        assert_eq!(col::PY_START, 10);
        assert_eq!(col::QX_START, 19);
        assert_eq!(col::QY_START, 28);
        assert_eq!(col::LAMBDA_START, 37);
        assert_eq!(col::RX_START, 46);
        assert_eq!(col::RY_START, 55);
        assert_eq!(col::IS_INFINITY_P, 64);
        assert_eq!(col::IS_INFINITY_Q, 65);
        assert_eq!(col::IS_ACTIVE, 66);
    }
}
