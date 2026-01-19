//! Keccak chip for MPT verification.
//!
//! This chip handles Keccak-256 hashing operations required for:
//! - Ethereum address derivation
//! - MPT (Merkle Patricia Trie) node hashing
//! - Transaction ID computation
//!
//! ## Implementation Notes
//!
//! For production, this should use the optimized Keccak chip from SP1:
//! - Uses LogUp for bitwise operation lookups
//! - Processes 1600-bit state in chunks
//! - Achieves ~2M hashes/sec on M3 Max
//!
//! Current implementation is a placeholder that defines the interface.

use crate::prover::air::{BusId, Chip, FieldElement, MptWitness, TraceRow};

use alloy_primitives::B256;
use std::marker::PhantomData;

/// Number of columns in the Keccak trace.
pub const KECCAK_TRACE_WIDTH: usize = 200; // Simplified; real is ~1600+

/// A row in the Keccak trace.
#[derive(Debug, Clone)]
pub struct KeccakRow<F: FieldElement> {
    /// Column values.
    pub values: Vec<F>,
}

impl<F: FieldElement> TraceRow<F> for KeccakRow<F> {
    fn width(&self) -> usize {
        KECCAK_TRACE_WIDTH
    }

    fn get(&self, col: usize) -> &F {
        &self.values[col]
    }

    fn set(&mut self, col: usize, value: F) {
        self.values[col] = value;
    }
}

impl<F: FieldElement> Default for KeccakRow<F> {
    fn default() -> Self {
        Self {
            values: vec![F::zero(); KECCAK_TRACE_WIDTH],
        }
    }
}

/// Keccak chip for hashing operations.
///
/// This chip verifies:
/// 1. Correct Keccak permutation execution
/// 2. Input/output consistency with bus messages
/// 3. Proper chaining for multi-block inputs
#[derive(Debug)]
pub struct KeccakChip<F: FieldElement> {
    /// Maximum number of hash operations per proof.
    pub max_hashes: usize,

    /// Phantom data for field type.
    _phantom: PhantomData<F>,
}

impl<F: FieldElement> Default for KeccakChip<F> {
    fn default() -> Self {
        Self::new(256) // Default: support up to 256 hashes
    }
}

impl<F: FieldElement> KeccakChip<F> {
    /// Create a new Keccak chip.
    pub fn new(max_hashes: usize) -> Self {
        Self {
            max_hashes,
            _phantom: PhantomData,
        }
    }

    /// Compute Keccak-256 (native, for witness generation).
    pub fn keccak256(input: &[u8]) -> B256 {
        use sha3::{Digest, Keccak256};
        B256::from_slice(&Keccak256::digest(input))
    }

    /// Generate trace for a single hash operation.
    fn generate_hash_trace(&self, input: &[u8], _output: &B256) -> Vec<KeccakRow<F>> {
        // Placeholder: In real implementation, this would:
        // 1. Pad input to 136-byte blocks (rate for Keccak-256)
        // 2. Generate trace for each round (24 rounds per block)
        // 3. Use lookup tables for bitwise operations

        let num_blocks = input.len().div_ceil(136);
        let rows_per_block = 24; // 24 rounds

        let mut rows = Vec::with_capacity(num_blocks * rows_per_block);

        for _ in 0..(num_blocks * rows_per_block) {
            rows.push(KeccakRow::default());
        }

        rows
    }
}

impl<F: FieldElement> Chip<F> for KeccakChip<F> {
    type Witness = MptWitness;
    type Row = KeccakRow<F>;

    fn chip_id(&self) -> &'static str {
        "keccak"
    }

    fn trace_width(&self) -> usize {
        KECCAK_TRACE_WIDTH
    }

    fn generate_trace(&self, witness: &Self::Witness) -> Vec<Self::Row> {
        let mut all_rows = Vec::new();

        // Generate trace for each MPT proof node
        for (i, node) in witness.proof_nodes.iter().enumerate() {
            // In real MPT verification, we'd hash parent node to get child
            // For now, just hash the node itself
            let output = Self::keccak256(node.as_slice());

            // Generate rows for this hash
            let rows = self.generate_hash_trace(node.as_slice(), &output);
            all_rows.extend(rows);

            // Also need to verify address → balance/nonce lookup
            if i == witness.proof_nodes.len() - 1 {
                // Final node should contain account data
                let _account_hash = Self::keccak256(witness.address.as_slice());
                // This would be verified against the state root
            }
        }

        all_rows
    }

    fn sends_to(&self) -> &[BusId] {
        // Keccak chip sends verified (address, balance, nonce) to other chips
        &[BusId::MPT_STATE]
    }

    fn receives_from(&self) -> &[BusId] {
        // Keccak chip doesn't receive from other chips
        &[]
    }

    fn max_constraint_degree(&self) -> usize {
        3 // Most Keccak constraints are degree 2-3
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prover::plonky3::field::GoldilocksField;

    #[test]
    fn test_keccak256() {
        let input = b"hello world";
        let output = KeccakChip::<GoldilocksField>::keccak256(input);

        // Known Keccak-256 hash of "hello world"
        let expected = "47173285a8d7341e5e972fc677286384f802f8ef42a5ec5f03bbfa254cb01fad";
        assert_eq!(format!("{:x}", output), expected);
    }

    #[test]
    fn test_chip_id() {
        let chip = KeccakChip::<GoldilocksField>::default();
        assert_eq!(chip.chip_id(), "keccak");
    }

    #[test]
    fn test_trace_width() {
        let chip = KeccakChip::<GoldilocksField>::default();
        assert_eq!(chip.trace_width(), KECCAK_TRACE_WIDTH);
    }
}
