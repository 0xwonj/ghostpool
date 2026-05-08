//! Multi-chip column layout and trace composition.
//!
//! Manages the mapping from chip names to column offsets within a single
//! flattened trace row. Each circuit (LeafCircuit, DepCircuit) uses a
//! `ChipLayout` to compute its total width and per-chip column offsets.
//!
//! Column layout: `[chip_0 cols | chip_1 cols | ... | chip_n cols]`

use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::config::Val;

use super::chip::GhostChip;

/// Metadata for a chip's column range within the composed trace.
#[derive(Debug, Clone)]
pub struct ChipEntry {
    /// Human-readable chip name.
    pub name: &'static str,
    /// Number of columns this chip occupies.
    pub width: usize,
    /// Starting column index in the composed trace.
    pub offset: usize,
}

/// Column layout manager for composed multi-chip AIRs.
///
/// Tracks the column offset for each registered chip.
/// Chips are laid out sequentially: the first chip starts at offset 0,
/// the second starts after the first's columns, and so on.
#[derive(Debug, Clone)]
pub struct ChipLayout {
    entries: Vec<ChipEntry>,
    total_width: usize,
}

impl ChipLayout {
    /// Create an empty layout.
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
            total_width: 0,
        }
    }

    /// Register a chip by name and width, returning its column offset.
    pub fn add(&mut self, name: &'static str, width: usize) -> usize {
        let offset = self.total_width;
        self.entries.push(ChipEntry {
            name,
            width,
            offset,
        });
        self.total_width += width;
        offset
    }

    /// Register a chip from its `GhostChip` implementation, returning its column offset.
    pub fn add_chip(&mut self, chip: &dyn GhostChip) -> usize {
        self.add(chip.name(), chip.trace_width())
    }

    /// Total width of the composed trace (sum of all chip widths).
    pub fn total_width(&self) -> usize {
        self.total_width
    }

    /// All registered chip entries.
    pub fn entries(&self) -> &[ChipEntry] {
        &self.entries
    }

    /// Look up the column offset of a chip by name.
    pub fn chip_offset(&self, name: &str) -> Option<usize> {
        self.entries
            .iter()
            .find(|e| e.name == name)
            .map(|e| e.offset)
    }

    /// Look up a chip entry by name.
    pub fn chip_entry(&self, name: &str) -> Option<&ChipEntry> {
        self.entries.iter().find(|e| e.name == name)
    }

    /// Number of registered chips.
    pub fn chip_count(&self) -> usize {
        self.entries.len()
    }
}

impl Default for ChipLayout {
    fn default() -> Self {
        Self::new()
    }
}

/// Compose per-chip traces into a single wide trace matrix.
///
/// Each chip's trace is placed at its column offset. The output trace
/// has height `2^log_rows` and width equal to the layout's total width.
/// Unoccupied cells are filled with zero.
pub fn compose_traces(
    layout: &ChipLayout,
    chip_traces: &[(&str, &RowMajorMatrix<Val>)],
    log_rows: usize,
) -> RowMajorMatrix<Val> {
    let height = 1usize << log_rows;
    let total_width = layout.total_width();
    let mut values = vec![Val::ZERO; height * total_width];

    for &(name, trace) in chip_traces {
        let entry = layout
            .chip_entry(name)
            .unwrap_or_else(|| panic!("unknown chip in compose_traces: {name}"));
        let chip_width = entry.width;
        let rows_to_copy = trace.height().min(height);

        for row in 0..rows_to_copy {
            let src_start = row * trace.width();
            let dst_start = row * total_width + entry.offset;
            values[dst_start..dst_start + chip_width]
                .copy_from_slice(&trace.values[src_start..src_start + chip_width]);
        }
    }

    RowMajorMatrix::new(values, total_width)
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;

    use super::*;

    /// Read a value from a trace matrix at (row, col).
    fn val_at(m: &RowMajorMatrix<Val>, row: usize, col: usize) -> u32 {
        m.values[row * m.width() + col].as_canonical_u32()
    }

    #[test]
    fn empty_layout() {
        let layout = ChipLayout::new();
        assert_eq!(layout.total_width(), 0);
        assert_eq!(layout.chip_count(), 0);
        assert!(layout.entries().is_empty());
    }

    #[test]
    fn single_chip_layout() {
        let mut layout = ChipLayout::new();
        let offset = layout.add("range_check", 6);

        assert_eq!(offset, 0);
        assert_eq!(layout.total_width(), 6);
        assert_eq!(layout.chip_count(), 1);
        assert_eq!(layout.chip_offset("range_check"), Some(0));
    }

    #[test]
    fn multi_chip_layout() {
        let mut layout = ChipLayout::new();
        let o1 = layout.add("range_check", 6);
        let o2 = layout.add("keccak_sponge", 75);
        let o3 = layout.add("nonnative", 56);

        assert_eq!(o1, 0);
        assert_eq!(o2, 6);
        assert_eq!(o3, 81);
        assert_eq!(layout.total_width(), 137);
        assert_eq!(layout.chip_count(), 3);

        assert_eq!(layout.chip_offset("range_check"), Some(0));
        assert_eq!(layout.chip_offset("keccak_sponge"), Some(6));
        assert_eq!(layout.chip_offset("nonnative"), Some(81));
        assert_eq!(layout.chip_offset("nonexistent"), None);
    }

    #[test]
    fn add_chip_from_ghost_chip() {
        struct TestChip;
        impl super::super::chip::GhostChip for TestChip {
            fn name(&self) -> &'static str {
                "test"
            }
            fn trace_width(&self) -> usize {
                10
            }
        }

        let mut layout = ChipLayout::new();
        let offset = layout.add_chip(&TestChip);
        assert_eq!(offset, 0);
        assert_eq!(layout.total_width(), 10);
    }

    #[test]
    fn compose_traces_basic() {
        let mut layout = ChipLayout::new();
        layout.add("a", 2);
        layout.add("b", 3);

        // Chip A: 2 rows × 2 cols
        let trace_a = RowMajorMatrix::new(
            vec![
                Val::from_u32(1),
                Val::from_u32(2),
                Val::from_u32(3),
                Val::from_u32(4),
            ],
            2,
        );

        // Chip B: 2 rows × 3 cols
        let trace_b = RowMajorMatrix::new(
            vec![
                Val::from_u32(10),
                Val::from_u32(20),
                Val::from_u32(30),
                Val::from_u32(40),
                Val::from_u32(50),
                Val::from_u32(60),
            ],
            3,
        );

        let composed = compose_traces(&layout, &[("a", &trace_a), ("b", &trace_b)], 1);

        // 2^1 = 2 rows, 5 total cols
        assert_eq!(composed.height(), 2);
        assert_eq!(composed.width(), 5);

        // Row 0: [1, 2, 10, 20, 30]
        assert_eq!(val_at(&composed, 0, 0), 1);
        assert_eq!(val_at(&composed, 0, 1), 2);
        assert_eq!(val_at(&composed, 0, 2), 10);
        assert_eq!(val_at(&composed, 0, 3), 20);
        assert_eq!(val_at(&composed, 0, 4), 30);

        // Row 1: [3, 4, 40, 50, 60]
        assert_eq!(val_at(&composed, 1, 0), 3);
        assert_eq!(val_at(&composed, 1, 1), 4);
        assert_eq!(val_at(&composed, 1, 2), 40);
        assert_eq!(val_at(&composed, 1, 3), 50);
        assert_eq!(val_at(&composed, 1, 4), 60);
    }

    #[test]
    fn compose_traces_pads_with_zeros() {
        let mut layout = ChipLayout::new();
        layout.add("a", 2);

        // 1 row of data, pad to 2^2 = 4 rows
        let trace_a = RowMajorMatrix::new(vec![Val::from_u32(1), Val::from_u32(2)], 2);

        let composed = compose_traces(&layout, &[("a", &trace_a)], 2);
        assert_eq!(composed.height(), 4);

        // Row 0 has data
        assert_eq!(val_at(&composed, 0, 0), 1);
        // Rows 1-3 are zero-padded
        assert_eq!(val_at(&composed, 1, 0), 0);
        assert_eq!(val_at(&composed, 2, 0), 0);
        assert_eq!(val_at(&composed, 3, 0), 0);
    }
}
