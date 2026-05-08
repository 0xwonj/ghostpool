//! Trace generation for the Poseidon2Chip.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;

use crate::plonky3::air::util::{min_trace_log_size, pad_trace};
use crate::plonky3::config::{Val, default_perm};

use super::columns::{NUM_POSEIDON2_COLS, STATE_WIDTH, col};

/// A single Poseidon2 permutation request.
#[derive(Debug, Clone)]
pub struct Poseidon2Request {
    /// Input state (16 BabyBear elements).
    pub input: [Val; STATE_WIDTH],
}

/// Generate the Poseidon2 trace from a set of permutation requests.
pub fn generate_poseidon2_trace(
    requests: &[Poseidon2Request],
    min_log_rows: usize,
) -> RowMajorMatrix<Val> {
    let log_rows = min_trace_log_size(requests.len().max(1), min_log_rows);
    let height = 1usize << log_rows;
    let width = NUM_POSEIDON2_COLS;

    let mut values = vec![Val::ZERO; height * width];
    let perm = default_perm();

    for (row, req) in requests.iter().enumerate() {
        let offset = row * width;

        // Input state
        for i in 0..STATE_WIDTH {
            values[offset + col::INPUT_START + i] = req.input[i];
        }

        // Compute output = Poseidon2(input)
        let output = perm.permute(req.input);
        for i in 0..STATE_WIDTH {
            values[offset + col::OUTPUT_START + i] = output[i];
        }

        // Active flag
        values[offset + col::IS_ACTIVE] = Val::ONE;
    }

    let trace = RowMajorMatrix::new(values, width);
    pad_trace(trace, log_rows)
}

/// Compute a 2-to-1 Poseidon2 hash for Merkle tree compression.
///
/// Takes two 8-element digests and returns an 8-element digest.
pub fn poseidon2_compress(left: &[Val; 8], right: &[Val; 8]) -> [Val; 8] {
    let perm = default_perm();
    let mut state = [Val::ZERO; STATE_WIDTH];
    state[..8].copy_from_slice(left);
    state[8..].copy_from_slice(right);
    let output = perm.permute(state);
    let mut digest = [Val::ZERO; 8];
    digest.copy_from_slice(&output[..8]);
    digest
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;

    use super::*;

    #[test]
    fn trace_single_permutation() {
        let input = [Val::ZERO; STATE_WIDTH];
        let requests = vec![Poseidon2Request { input }];
        let trace = generate_poseidon2_trace(&requests, 3);

        assert_eq!(trace.width(), NUM_POSEIDON2_COLS);
        assert!(trace.height().is_power_of_two());

        let row = &trace.values[0..NUM_POSEIDON2_COLS];
        assert_eq!(row[col::IS_ACTIVE].as_canonical_u32(), 1);
    }

    #[test]
    fn trace_output_matches_permutation() {
        let mut input = [Val::ZERO; STATE_WIDTH];
        input[0] = Val::from_u32(42);

        let perm = default_perm();
        let expected_output = perm.permute(input);

        let requests = vec![Poseidon2Request { input }];
        let trace = generate_poseidon2_trace(&requests, 3);

        let row = &trace.values[0..NUM_POSEIDON2_COLS];
        for i in 0..STATE_WIDTH {
            assert_eq!(
                row[col::OUTPUT_START + i].as_canonical_u32(),
                expected_output[i].as_canonical_u32(),
                "output mismatch at index {i}"
            );
        }
    }

    #[test]
    fn trace_padding_is_inactive() {
        let requests = vec![Poseidon2Request {
            input: [Val::ZERO; STATE_WIDTH],
        }];
        let trace = generate_poseidon2_trace(&requests, 3);

        assert_eq!(trace.height(), 8);
        assert_eq!(
            trace.values[NUM_POSEIDON2_COLS + col::IS_ACTIVE].as_canonical_u32(),
            0
        );
    }

    #[test]
    fn compress_deterministic() {
        let left = [Val::from_u32(1); 8];
        let right = [Val::from_u32(2); 8];
        let digest1 = poseidon2_compress(&left, &right);
        let digest2 = poseidon2_compress(&left, &right);
        assert_eq!(digest1, digest2, "compression should be deterministic");
    }

    #[test]
    fn compress_different_inputs_different_outputs() {
        let left1 = [Val::from_u32(1); 8];
        let right1 = [Val::from_u32(2); 8];
        let left2 = [Val::from_u32(3); 8];
        let right2 = [Val::from_u32(4); 8];

        let d1 = poseidon2_compress(&left1, &right1);
        let d2 = poseidon2_compress(&left2, &right2);
        assert_ne!(d1, d2);
    }
}
