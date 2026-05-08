//! Unified chip interface for GhostPool STARK circuits.
//!
//! Every chip implements `GhostChip` for metadata and optionally
//! `TraceGenerator<W>` for witness-to-trace conversion.

use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::config::Val;

/// Unified chip interface — every chip implements this.
///
/// Separates concerns: metadata, witness generation, AIR constraints.
/// Each chip is a self-contained unit with its own columns, constraints,
/// and trace generator, following the SP1/OpenVM pattern.
pub trait GhostChip: Send + Sync {
    /// Human-readable name for diagnostics.
    fn name(&self) -> &'static str;

    /// Number of main trace columns this chip uses.
    fn trace_width(&self) -> usize;

    /// Number of preprocessed (constant) columns. Default: 0.
    fn preprocessed_width(&self) -> usize {
        0
    }

    /// Number of public value field elements. Default: 0.
    fn num_public_values(&self) -> usize {
        0
    }

    /// Generate preprocessed trace (round constants, lookup tables).
    /// Returns `None` if this chip has no preprocessed columns.
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<Val>> {
        None
    }
}

/// Witness-to-trace conversion, parameterized by witness type `W`.
///
/// The trace is padded to at least `2^min_log_rows` rows for FRI compatibility.
pub trait TraceGenerator<W>: GhostChip {
    /// Generate main trace from witness data.
    fn generate_trace(&self, witness: &W, min_log_rows: usize) -> RowMajorMatrix<Val>;
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeCharacteristicRing;

    use super::*;

    /// Dummy chip for testing trait bounds.
    struct DummyChip;

    impl GhostChip for DummyChip {
        fn name(&self) -> &'static str {
            "dummy"
        }

        fn trace_width(&self) -> usize {
            4
        }
    }

    impl TraceGenerator<Vec<u32>> for DummyChip {
        fn generate_trace(&self, witness: &Vec<u32>, min_log_rows: usize) -> RowMajorMatrix<Val> {
            let height = (1usize << min_log_rows).max(witness.len());
            let width = self.trace_width();
            let values = vec![Val::ZERO; height * width];
            RowMajorMatrix::new(values, width)
        }
    }

    #[test]
    fn dummy_chip_metadata() {
        let chip = DummyChip;
        assert_eq!(chip.name(), "dummy");
        assert_eq!(chip.trace_width(), 4);
        assert_eq!(chip.preprocessed_width(), 0);
        assert_eq!(chip.num_public_values(), 0);
        assert!(chip.preprocessed_trace().is_none());
    }

    #[test]
    fn dummy_chip_generates_trace() {
        use p3_matrix::Matrix;

        let chip = DummyChip;
        let witness = vec![1u32, 2, 3];
        let trace = chip.generate_trace(&witness, 3);

        assert_eq!(trace.width(), 4);
        assert!(trace.height() >= 8); // 2^3 = 8
    }

    #[test]
    fn ghost_chip_is_object_safe() {
        let chip: Box<dyn GhostChip> = Box::new(DummyChip);
        assert_eq!(chip.name(), "dummy");
        assert_eq!(chip.trace_width(), 4);
    }
}
