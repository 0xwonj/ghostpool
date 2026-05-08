//! Column layout for the RangeCheckChip.
//!
//! Each row represents a range check request. The chip verifies that
//! the requested value fits within the specified bit width by
//! decomposing it into bytes.

/// Number of main trace columns for the range check chip.
pub const NUM_RANGE_CHECK_COLS: usize = 6;

/// Column indices for the range check trace.
pub mod col {
    /// The value being range-checked.
    pub const VALUE: usize = 0;
    /// Low byte (bits 0-7) of the decomposition.
    pub const BYTE_0: usize = 1;
    /// Middle byte (bits 8-15) of the decomposition.
    pub const BYTE_1: usize = 2;
    /// High byte (bits 16-23) of the decomposition.
    pub const BYTE_2: usize = 3;
    /// Top bits (bits 24-28) of the decomposition (5 bits for 29-bit limbs).
    pub const HIGH_BITS: usize = 4;
    /// Whether this row is active (1) or padding (0).
    pub const IS_ACTIVE: usize = 5;
}

/// Byte range limit (exclusive): values must be in [0, 256).
pub const BYTE_RANGE: u32 = 256;

/// High bits range limit for 29-bit limbs: values must be in [0, 32).
pub const HIGH_BITS_RANGE: u32 = 32;
