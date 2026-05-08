//! Column layout for the Poseidon2Chip.
//!
//! Each row represents one Poseidon2 permutation call over BabyBear[16].
//! Used for native-field hashing in dependency proofs (Merkle membership).

/// Width of the Poseidon2 state (16 BabyBear elements).
pub const STATE_WIDTH: usize = 16;

/// Column index offsets for the Poseidon2 trace.
pub mod col {
    use super::STATE_WIDTH;

    /// Input state [0..16).
    pub const INPUT_START: usize = 0;
    /// Output state [0..16).
    pub const OUTPUT_START: usize = INPUT_START + STATE_WIDTH;
    /// Whether this row is active (1) or padding (0).
    pub const IS_ACTIVE: usize = OUTPUT_START + STATE_WIDTH;
}

/// Total number of main trace columns.
/// input(16) + output(16) + is_active(1) = 33
pub const NUM_POSEIDON2_COLS: usize = col::IS_ACTIVE + 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_count() {
        assert_eq!(NUM_POSEIDON2_COLS, 33);
    }

    #[test]
    fn column_offsets() {
        assert_eq!(col::INPUT_START, 0);
        assert_eq!(col::OUTPUT_START, 16);
        assert_eq!(col::IS_ACTIVE, 32);
    }
}
