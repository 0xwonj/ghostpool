//! Sponge overlay trace generation for the Keccak chip.
//!
//! Creates a lightweight trace that records which permutation calls
//! belong to which hash instance, enabling constraint verification
//! of the sponge construction.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::util::{min_trace_log_size, pad_trace};
use crate::plonky3::config::Val;

use super::columns::{NUM_SPONGE_COLS, col};

/// A sponge-level hash request.
///
/// Each request produces one or more permutation calls depending on
/// the input length.
#[derive(Debug, Clone)]
pub struct SpongeRequest {
    /// Number of Keccak-f permutation calls for this hash.
    pub num_perms: usize,
}

/// Generate the sponge overlay trace.
///
/// Each permutation call within each hash gets one row.
pub fn generate_sponge_trace(
    requests: &[SpongeRequest],
    min_log_rows: usize,
) -> RowMajorMatrix<Val> {
    let total_rows: usize = requests.iter().map(|r| r.num_perms).sum();
    let log_rows = min_trace_log_size(total_rows.max(1), min_log_rows);
    let height = 1usize << log_rows;
    let width = NUM_SPONGE_COLS;

    let mut values = vec![Val::ZERO; height * width];
    let mut row = 0;

    for (hash_id, req) in requests.iter().enumerate() {
        for perm_idx in 0..req.num_perms {
            let offset = row * width;

            values[offset + col::HASH_ID] = Val::from_u32(hash_id as u32);
            values[offset + col::PERM_IDX] = Val::from_u32(perm_idx as u32);
            values[offset + col::IS_FIRST] = Val::from_u32(u32::from(perm_idx == 0));
            values[offset + col::IS_LAST] = Val::from_u32(u32::from(perm_idx == req.num_perms - 1));
            values[offset + col::IS_ACTIVE] = Val::ONE;

            row += 1;
        }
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
    fn trace_single_block_hash() {
        let requests = vec![SpongeRequest { num_perms: 1 }];
        let trace = generate_sponge_trace(&requests, 3);

        assert_eq!(trace.width(), NUM_SPONGE_COLS);
        assert!(trace.height().is_power_of_two());

        let row = &trace.values[0..NUM_SPONGE_COLS];
        assert_eq!(row[col::HASH_ID].as_canonical_u32(), 0);
        assert_eq!(row[col::PERM_IDX].as_canonical_u32(), 0);
        assert_eq!(row[col::IS_FIRST].as_canonical_u32(), 1);
        assert_eq!(row[col::IS_LAST].as_canonical_u32(), 1);
        assert_eq!(row[col::IS_ACTIVE].as_canonical_u32(), 1);
    }

    #[test]
    fn trace_multi_block_hash() {
        let requests = vec![SpongeRequest { num_perms: 3 }];
        let trace = generate_sponge_trace(&requests, 3);

        // Row 0: first perm
        let row0 = &trace.values[0..NUM_SPONGE_COLS];
        assert_eq!(row0[col::IS_FIRST].as_canonical_u32(), 1);
        assert_eq!(row0[col::IS_LAST].as_canonical_u32(), 0);

        // Row 1: middle perm
        let row1 = &trace.values[NUM_SPONGE_COLS..2 * NUM_SPONGE_COLS];
        assert_eq!(row1[col::IS_FIRST].as_canonical_u32(), 0);
        assert_eq!(row1[col::IS_LAST].as_canonical_u32(), 0);

        // Row 2: last perm
        let row2 = &trace.values[2 * NUM_SPONGE_COLS..3 * NUM_SPONGE_COLS];
        assert_eq!(row2[col::IS_FIRST].as_canonical_u32(), 0);
        assert_eq!(row2[col::IS_LAST].as_canonical_u32(), 1);
    }

    #[test]
    fn trace_multiple_hashes() {
        let requests = vec![
            SpongeRequest { num_perms: 1 },
            SpongeRequest { num_perms: 2 },
        ];
        let trace = generate_sponge_trace(&requests, 3);

        // Row 0: hash_id=0
        let row0 = &trace.values[0..NUM_SPONGE_COLS];
        assert_eq!(row0[col::HASH_ID].as_canonical_u32(), 0);

        // Row 1: hash_id=1, perm_idx=0
        let row1 = &trace.values[NUM_SPONGE_COLS..2 * NUM_SPONGE_COLS];
        assert_eq!(row1[col::HASH_ID].as_canonical_u32(), 1);
        assert_eq!(row1[col::PERM_IDX].as_canonical_u32(), 0);
        assert_eq!(row1[col::IS_FIRST].as_canonical_u32(), 1);

        // Row 2: hash_id=1, perm_idx=1
        let row2 = &trace.values[2 * NUM_SPONGE_COLS..3 * NUM_SPONGE_COLS];
        assert_eq!(row2[col::HASH_ID].as_canonical_u32(), 1);
        assert_eq!(row2[col::PERM_IDX].as_canonical_u32(), 1);
        assert_eq!(row2[col::IS_LAST].as_canonical_u32(), 1);
    }

    #[test]
    fn trace_padding_is_inactive() {
        let requests = vec![SpongeRequest { num_perms: 1 }];
        let trace = generate_sponge_trace(&requests, 3);

        assert_eq!(trace.height(), 8);
        assert_eq!(
            trace.values[NUM_SPONGE_COLS + col::IS_ACTIVE].as_canonical_u32(),
            0
        );
    }
}
