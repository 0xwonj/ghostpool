//! Column layout for the DepCircuit Merkle path trace.
//!
//! Each row represents one level of the Poseidon2 Merkle path.

/// Width of a Poseidon2 digest (8 BabyBear elements, capacity portion).
pub const DIGEST_WIDTH: usize = 8;

/// Column index offsets for the dep Merkle path trace.
pub mod col {
    use super::DIGEST_WIDTH;

    /// Level index (0 = leaf, increasing toward root).
    pub const LEVEL: usize = 0;
    /// Direction bit: 0 = current is left child, 1 = current is right child.
    pub const DIRECTION_BIT: usize = 1;
    /// Current digest at this level [8 elements].
    pub const CURRENT_START: usize = 2;
    /// Sibling digest at this level [8 elements].
    pub const SIBLING_START: usize = CURRENT_START + DIGEST_WIDTH;
    /// Parent (output) digest [8 elements].
    pub const PARENT_START: usize = SIBLING_START + DIGEST_WIDTH;
    /// Whether this row is active (1) or padding (0).
    pub const IS_ACTIVE: usize = PARENT_START + DIGEST_WIDTH;
}

/// Total number of dep trace columns.
/// level(1) + direction_bit(1) + current(8) + sibling(8) + parent(8) + is_active(1) = 27
pub const NUM_DEP_COLS: usize = col::IS_ACTIVE + 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_count() {
        assert_eq!(NUM_DEP_COLS, 27);
    }

    #[test]
    fn column_offsets() {
        assert_eq!(col::LEVEL, 0);
        assert_eq!(col::DIRECTION_BIT, 1);
        assert_eq!(col::CURRENT_START, 2);
        assert_eq!(col::SIBLING_START, 10);
        assert_eq!(col::PARENT_START, 18);
        assert_eq!(col::IS_ACTIVE, 26);
    }
}
