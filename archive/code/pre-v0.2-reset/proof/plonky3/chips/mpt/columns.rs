//! Column layout for the MptChip.
//!
//! Each row represents one trie level in the MPT proof walk.
//! Hash verification is delegated to the KECCAK bus.

use super::super::nonnative::witness::NUM_LIMBS;

/// Node type flags.
pub mod node_type {
    /// Branch node (17 items).
    pub const BRANCH: u32 = 0;
    /// Extension node (2 items, shared path).
    pub const EXTENSION: u32 = 1;
    /// Leaf node (2 items, remaining key + value).
    pub const LEAF: u32 = 2;
}

/// Column index offsets for the MPT trace.
pub mod col {
    use super::NUM_LIMBS;

    /// Depth in the trie (0 = root).
    pub const DEPTH: usize = 0;
    /// Node type (branch/extension/leaf).
    pub const NODE_TYPE: usize = 1;
    /// Expected hash of this node, limbs [0..9).
    pub const EXPECTED_HASH_START: usize = 2;
    /// Computed hash of this node, limbs [0..9).
    pub const COMPUTED_HASH_START: usize = EXPECTED_HASH_START + NUM_LIMBS;
    /// Key nibble consumed at this level (0-15 for branch, unused for leaf).
    pub const KEY_NIBBLE: usize = COMPUTED_HASH_START + NUM_LIMBS;
    /// Current key offset (number of nibbles consumed so far).
    pub const KEY_OFFSET: usize = KEY_NIBBLE + 1;
    /// Whether this is a terminal node (leaf found).
    pub const IS_TERMINAL: usize = KEY_OFFSET + 1;
    /// Whether this row is active (1) or padding (0).
    pub const IS_ACTIVE: usize = IS_TERMINAL + 1;
}

/// Total number of main trace columns.
/// depth(1) + node_type(1) + expected_hash(9) + computed_hash(9)
/// + key_nibble(1) + key_offset(1) + is_terminal(1) + is_active(1) = 24
pub const NUM_MPT_COLS: usize = col::IS_ACTIVE + 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_count() {
        assert_eq!(NUM_MPT_COLS, 24);
    }

    #[test]
    fn column_offsets_non_overlapping() {
        assert_eq!(col::DEPTH, 0);
        assert_eq!(col::NODE_TYPE, 1);
        assert_eq!(col::EXPECTED_HASH_START, 2);
        assert_eq!(col::COMPUTED_HASH_START, 11);
        assert_eq!(col::KEY_NIBBLE, 20);
        assert_eq!(col::KEY_OFFSET, 21);
        assert_eq!(col::IS_TERMINAL, 22);
        assert_eq!(col::IS_ACTIVE, 23);
    }
}
