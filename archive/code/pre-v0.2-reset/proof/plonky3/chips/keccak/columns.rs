//! Column layout for the Keccak sponge overlay.
//!
//! The sponge overlay sits on top of p3_keccak_air::KeccakAir (the permutation).
//! Each row represents one Keccak-f permutation call within the sponge.

/// Number of u64 words in the Keccak state rate portion (136/8 = 17).
pub const RATE_WORDS: usize = 17;

/// Number of u64 words in the full Keccak state (200/8 = 25).
pub const STATE_WORDS: usize = 25;

/// Column index offsets for the sponge overlay trace.
pub mod col {
    /// Hash instance ID (groups permutations belonging to the same hash).
    pub const HASH_ID: usize = 0;
    /// Permutation index within the hash (0-based).
    pub const PERM_IDX: usize = 1;
    /// Whether this is the first permutation of a hash.
    pub const IS_FIRST: usize = 2;
    /// Whether this is the last permutation (squeeze step follows).
    pub const IS_LAST: usize = 3;
    /// Whether this row is active (1) or padding (0).
    pub const IS_ACTIVE: usize = 4;
}

/// Total sponge overlay columns.
/// hash_id(1) + perm_idx(1) + is_first(1) + is_last(1) + is_active(1) = 5
pub const NUM_SPONGE_COLS: usize = col::IS_ACTIVE + 1;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_count() {
        assert_eq!(NUM_SPONGE_COLS, 5);
    }

    #[test]
    fn constants() {
        assert_eq!(RATE_WORDS, 17);
        assert_eq!(STATE_WORDS, 25);
    }
}
