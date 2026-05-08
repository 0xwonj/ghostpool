//! Trace generation for the RangeCheckChip.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::util::{min_trace_log_size, pad_trace};
use crate::plonky3::config::Val;

use super::columns::{NUM_RANGE_CHECK_COLS, col};

/// A single range check request.
#[derive(Debug, Clone, Copy)]
pub struct RangeCheckRequest {
    /// The value to range-check.
    pub value: u32,
}

/// Generate the range check trace from a set of requests.
///
/// Each request becomes one row. The trace is padded to a power of 2.
pub fn generate_range_check_trace(
    requests: &[RangeCheckRequest],
    min_log_rows: usize,
) -> RowMajorMatrix<Val> {
    let log_rows = min_trace_log_size(requests.len().max(1), min_log_rows);
    let height = 1usize << log_rows;
    let width = NUM_RANGE_CHECK_COLS;

    let mut values = vec![Val::ZERO; height * width];

    for (row, req) in requests.iter().enumerate() {
        let v = req.value;
        let byte_0 = v & 0xFF;
        let byte_1 = (v >> 8) & 0xFF;
        let byte_2 = (v >> 16) & 0xFF;
        let high_bits = (v >> 24) & 0x1F; // 5 bits

        let offset = row * width;
        values[offset + col::VALUE] = Val::from_u32(v);
        values[offset + col::BYTE_0] = Val::from_u32(byte_0);
        values[offset + col::BYTE_1] = Val::from_u32(byte_1);
        values[offset + col::BYTE_2] = Val::from_u32(byte_2);
        values[offset + col::HIGH_BITS] = Val::from_u32(high_bits);
        values[offset + col::IS_ACTIVE] = Val::ONE;
    }

    let trace = RowMajorMatrix::new(values, width);
    pad_trace(trace, log_rows)
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;

    use super::*;

    #[test]
    fn trace_single_byte() {
        let requests = vec![RangeCheckRequest { value: 42 }];
        let trace = generate_range_check_trace(&requests, 0);

        assert_eq!(trace.width(), NUM_RANGE_CHECK_COLS);
        assert!(trace.height().is_power_of_two());

        // Row 0: value=42, byte_0=42, rest=0, active=1
        let row = &trace.values[0..NUM_RANGE_CHECK_COLS];
        assert_eq!(row[col::VALUE].as_canonical_u32(), 42);
        assert_eq!(row[col::BYTE_0].as_canonical_u32(), 42);
        assert_eq!(row[col::BYTE_1].as_canonical_u32(), 0);
        assert_eq!(row[col::BYTE_2].as_canonical_u32(), 0);
        assert_eq!(row[col::HIGH_BITS].as_canonical_u32(), 0);
        assert_eq!(row[col::IS_ACTIVE].as_canonical_u32(), 1);
    }

    #[test]
    fn trace_29bit_value() {
        // Max 29-bit value: 2^29 - 1 = 536870911
        let value = (1u32 << 29) - 1;
        let requests = vec![RangeCheckRequest { value }];
        let trace = generate_range_check_trace(&requests, 0);

        let row = &trace.values[0..NUM_RANGE_CHECK_COLS];
        assert_eq!(row[col::VALUE].as_canonical_u32(), value);
        assert_eq!(row[col::BYTE_0].as_canonical_u32(), 0xFF);
        assert_eq!(row[col::BYTE_1].as_canonical_u32(), 0xFF);
        assert_eq!(row[col::BYTE_2].as_canonical_u32(), 0xFF);
        assert_eq!(row[col::HIGH_BITS].as_canonical_u32(), 0x1F); // 5 bits all set
    }

    #[test]
    fn trace_padding_is_inactive() {
        let requests = vec![RangeCheckRequest { value: 1 }];
        let trace = generate_range_check_trace(&requests, 3); // pad to 8 rows

        assert_eq!(trace.height(), 8);

        // Row 0 is active
        assert_eq!(trace.values[col::IS_ACTIVE].as_canonical_u32(), 1);
        // Row 1+ are inactive (padding)
        assert_eq!(
            trace.values[NUM_RANGE_CHECK_COLS + col::IS_ACTIVE].as_canonical_u32(),
            0
        );
    }

    #[test]
    fn trace_multiple_requests() {
        let requests = vec![
            RangeCheckRequest { value: 0 },
            RangeCheckRequest { value: 255 },
            RangeCheckRequest { value: 256 },
        ];
        let trace = generate_range_check_trace(&requests, 0);

        assert!(trace.height() >= 3);

        // value=256: byte_0=0, byte_1=1
        let row = &trace.values[2 * NUM_RANGE_CHECK_COLS..3 * NUM_RANGE_CHECK_COLS];
        assert_eq!(row[col::VALUE].as_canonical_u32(), 256);
        assert_eq!(row[col::BYTE_0].as_canonical_u32(), 0);
        assert_eq!(row[col::BYTE_1].as_canonical_u32(), 1);
    }
}
