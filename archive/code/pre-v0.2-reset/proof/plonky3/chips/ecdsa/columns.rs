//! Column layout for the EcdsaChip.
//!
//! Each row represents one ECDSA verification. The chip orchestrates
//! NonNative and Secp256k1 chips for the underlying arithmetic.

use super::super::nonnative::witness::NUM_LIMBS;

/// Column index offsets for the ECDSA trace.
pub mod col {
    use super::NUM_LIMBS;

    /// Message hash z limbs [0..9).
    pub const Z_START: usize = 0;
    /// Signature r limbs [0..9).
    pub const R_START: usize = Z_START + NUM_LIMBS;
    /// Signature s limbs [0..9).
    pub const S_START: usize = R_START + NUM_LIMBS;
    /// s_inv = s^(-1) mod n, limbs [0..9).
    pub const S_INV_START: usize = S_START + NUM_LIMBS;
    /// u1 = z * s_inv mod n, limbs [0..9).
    pub const U1_START: usize = S_INV_START + NUM_LIMBS;
    /// u2 = r * s_inv mod n, limbs [0..9).
    pub const U2_START: usize = U1_START + NUM_LIMBS;
    /// R.x (result point x), limbs [0..9).
    pub const RX_START: usize = U2_START + NUM_LIMBS;
    /// R.y (result point y), limbs [0..9).
    pub const RY_START: usize = RX_START + NUM_LIMBS;
    /// Whether the verification passed (boolean).
    pub const IS_VALID: usize = RY_START + NUM_LIMBS;
    /// Whether this row is active (1) or padding (0).
    pub const IS_ACTIVE: usize = IS_VALID + 1;
}

/// Total number of main trace columns.
/// z(9) + r(9) + s(9) + s_inv(9) + u1(9) + u2(9) + rx(9) + ry(9) + is_valid(1) + is_active(1) = 74
pub const NUM_ECDSA_COLS: usize = col::IS_ACTIVE + 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_count() {
        // 8*9 + 2 = 74
        assert_eq!(NUM_ECDSA_COLS, 74);
    }

    #[test]
    fn column_offsets_non_overlapping() {
        assert_eq!(col::Z_START, 0);
        assert_eq!(col::R_START, 9);
        assert_eq!(col::S_START, 18);
        assert_eq!(col::S_INV_START, 27);
        assert_eq!(col::U1_START, 36);
        assert_eq!(col::U2_START, 45);
        assert_eq!(col::RX_START, 54);
        assert_eq!(col::RY_START, 63);
        assert_eq!(col::IS_VALID, 72);
        assert_eq!(col::IS_ACTIVE, 73);
    }
}
