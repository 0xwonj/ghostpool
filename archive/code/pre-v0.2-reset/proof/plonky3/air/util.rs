//! AIR constraint and trace utility functions.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::config::Val;

/// Compute the minimum log2 trace height to hold `active_rows` rows,
/// subject to a minimum of `2^min_log`.
pub fn min_trace_log_size(active_rows: usize, min_log: usize) -> usize {
    let needed = active_rows.next_power_of_two().trailing_zeros() as usize;
    needed.max(min_log)
}

/// Pad a trace to `2^target_log` rows by filling extra rows with zeros.
///
/// If the trace already has enough rows, it is returned as-is.
pub fn pad_trace(trace: RowMajorMatrix<Val>, target_log: usize) -> RowMajorMatrix<Val> {
    let target_height = 1usize << target_log;
    let width = trace.width();
    let current_height = trace.values.len() / width;

    if current_height >= target_height {
        return trace;
    }

    let mut values = trace.values;
    values.resize(target_height * width, Val::ZERO);
    RowMajorMatrix::new(values, width)
}

/// Build the expression `value - Σ parts[i] * base^i`.
///
/// The result should be constrained to zero to assert decomposition correctness.
/// Used for verifying limb decompositions (e.g., 29-bit limbs of a 256-bit value).
pub fn decomposition_diff<E: PrimeCharacteristicRing + Clone>(
    value: E,
    parts: &[E],
    base: u64,
) -> E {
    let base_e = E::from_u64(base);
    let mut sum = E::ZERO;
    let mut power = E::ONE;
    for part in parts {
        sum += part.clone() * power.clone();
        power *= base_e.clone();
    }
    value - sum
}

/// Build the expression `a * (1 - a)`.
///
/// Constrain this to zero to assert `a` is boolean (0 or 1).
pub fn bool_check<E: PrimeCharacteristicRing + Clone>(a: E) -> E {
    a.clone() * (E::ONE - a)
}

/// Build the expression `selector * (value - expected)`.
///
/// Constrain this to zero to assert `value == expected` when `selector` is active.
pub fn when_eq<E: PrimeCharacteristicRing + Clone>(selector: E, value: E, expected: E) -> E {
    selector * (value - expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;

    fn val_at(m: &RowMajorMatrix<Val>, row: usize, col: usize) -> u32 {
        m.values[row * m.width() + col].as_canonical_u32()
    }

    #[test]
    fn min_trace_log_basic() {
        assert_eq!(min_trace_log_size(1, 0), 0);
        assert_eq!(min_trace_log_size(1, 3), 3);
        assert_eq!(min_trace_log_size(5, 0), 3); // next pow2 of 5 = 8 = 2^3
        assert_eq!(min_trace_log_size(8, 0), 3);
        assert_eq!(min_trace_log_size(9, 0), 4); // next pow2 of 9 = 16 = 2^4
        assert_eq!(min_trace_log_size(100, 8), 8); // 100 needs 2^7=128, but min is 2^8
    }

    #[test]
    fn pad_trace_extends() {
        let trace = RowMajorMatrix::new(vec![Val::from_u32(1), Val::from_u32(2)], 2);
        assert_eq!(trace.height(), 1);

        let padded = pad_trace(trace, 2);
        assert_eq!(padded.height(), 4);
        assert_eq!(padded.width(), 2);

        // Original data preserved
        assert_eq!(val_at(&padded, 0, 0), 1);
        assert_eq!(val_at(&padded, 0, 1), 2);
        // Padding is zero
        assert_eq!(val_at(&padded, 1, 0), 0);
    }

    #[test]
    fn pad_trace_already_large_enough() {
        let trace = RowMajorMatrix::new(vec![Val::ZERO; 8 * 3], 3);
        let padded = pad_trace(trace, 2); // 2^2 = 4, but trace has 8 rows
        assert_eq!(padded.height(), 8);
    }

    #[test]
    fn decomposition_diff_correct() {
        // value = 1 + 2*10 + 3*100 = 321
        let value = Val::from_u32(321);
        let parts = vec![Val::from_u32(1), Val::from_u32(2), Val::from_u32(3)];
        let diff = decomposition_diff(value, &parts, 10);
        assert_eq!(diff, Val::ZERO);
    }

    #[test]
    fn decomposition_diff_wrong() {
        let value = Val::from_u32(322);
        let parts = vec![Val::from_u32(1), Val::from_u32(2), Val::from_u32(3)];
        let diff = decomposition_diff(value, &parts, 10);
        assert_ne!(diff, Val::ZERO);
    }

    #[test]
    fn bool_check_valid() {
        assert_eq!(bool_check(Val::ZERO), Val::ZERO);
        assert_eq!(bool_check(Val::ONE), Val::ZERO);
    }

    #[test]
    fn bool_check_invalid() {
        assert_ne!(bool_check(Val::TWO), Val::ZERO);
    }

    #[test]
    fn when_eq_active() {
        let selector = Val::ONE;
        let value = Val::from_u32(42);
        let expected = Val::from_u32(42);
        assert_eq!(when_eq(selector, value, expected), Val::ZERO);
    }

    #[test]
    fn when_eq_inactive() {
        // When selector is 0, constraint is satisfied regardless of values
        let selector = Val::ZERO;
        let value = Val::from_u32(42);
        let expected = Val::from_u32(99);
        assert_eq!(when_eq(selector, value, expected), Val::ZERO);
    }
}
