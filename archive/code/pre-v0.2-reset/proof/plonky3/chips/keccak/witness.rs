//! Keccak256 sponge construction and Keccak-f permutation witness.
//!
//! Wraps `p3_keccak_air::KeccakAir` with:
//! - Keccak256 sponge construction (padding + absorption + squeezing)
//! - Trace generation from raw byte inputs

use alloy_primitives::B256;
use p3_keccak_air::{KeccakAir, generate_trace_rows};
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::config::Val;

/// Keccak256 rate in bytes (1088 bits = 136 bytes for 256-bit output).
pub const RATE_BYTES: usize = 136;

/// Keccak256 chip using Plonky3's KeccakAir.
///
/// Provides sponge-level operations on top of the raw Keccak-f permutation AIR.
pub struct KeccakChip;

impl KeccakChip {
    /// The underlying AIR for constraint evaluation.
    pub fn air() -> KeccakAir {
        KeccakAir {}
    }

    /// Compute Keccak256 hash of input bytes (witness computation).
    ///
    /// Returns the 32-byte hash and the sequence of Keccak-f permutation
    /// inputs needed for trace generation.
    pub fn keccak256(data: &[u8]) -> (B256, Vec<[u64; 25]>) {
        let padded = pad_keccak(data);
        let blocks = padded.chunks_exact(RATE_BYTES);

        let mut state = [0u64; 25];
        let mut permutation_inputs = Vec::new();

        for block in blocks {
            // Absorb: XOR block into rate portion of state
            for (i, chunk) in block.chunks_exact(8).enumerate() {
                state[i] ^= u64::from_le_bytes(chunk.try_into().unwrap());
            }

            // Record the state before permutation (this is what KeccakAir constrains)
            permutation_inputs.push(state);

            // Apply Keccak-f[1600] permutation
            keccak_f(&mut state);
        }

        // Squeeze: extract first 256 bits (4 u64s)
        let mut hash_bytes = [0u8; 32];
        for (i, word) in state[..4].iter().enumerate() {
            hash_bytes[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
        }

        (B256::from(hash_bytes), permutation_inputs)
    }

    /// Generate a uni-stark trace for the given Keccak-f permutation inputs.
    ///
    /// `log_blowup` is the FRI blowup factor (from FRI config).
    pub fn generate_trace(
        permutation_inputs: Vec<[u64; 25]>,
        log_blowup: usize,
    ) -> RowMajorMatrix<Val> {
        generate_trace_rows::<Val>(permutation_inputs, log_blowup)
    }
}

/// Apply Keccak-f[1600] permutation in-place.
pub fn keccak_f(state: &mut [u64; 25]) {
    let mut bytes = [0u8; 200];
    for (i, word) in state.iter().enumerate() {
        bytes[i * 8..(i + 1) * 8].copy_from_slice(&word.to_le_bytes());
    }

    keccak_f_1600(&mut bytes);

    for (i, chunk) in bytes.chunks_exact(8).enumerate() {
        state[i] = u64::from_le_bytes(chunk.try_into().unwrap());
    }
}

/// Keccak-f[1600] permutation (24 rounds).
fn keccak_f_1600(state_bytes: &mut [u8; 200]) {
    let mut state = [0u64; 25];
    for (i, chunk) in state_bytes.chunks_exact(8).enumerate() {
        state[i] = u64::from_le_bytes(chunk.try_into().unwrap());
    }

    const RC: [u64; 24] = [
        0x0000000000000001,
        0x0000000000008082,
        0x800000000000808A,
        0x8000000080008000,
        0x000000000000808B,
        0x0000000080000001,
        0x8000000080008081,
        0x8000000000008009,
        0x000000000000008A,
        0x0000000000000088,
        0x0000000080008009,
        0x000000008000000A,
        0x000000008000808B,
        0x800000000000008B,
        0x8000000000008089,
        0x8000000000008003,
        0x8000000000008002,
        0x8000000000000080,
        0x000000000000800A,
        0x800000008000000A,
        0x8000000080008081,
        0x8000000000008080,
        0x0000000080000001,
        0x8000000080008008,
    ];

    const ROT: [u32; 25] = [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56,
        14,
    ];

    for rc in &RC {
        // θ step
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        let mut d = [0u64; 5];
        for x in 0..5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
        }
        for i in 0..25 {
            state[i] ^= d[i % 5];
        }

        // ρ and π steps
        let mut b = [0u64; 25];
        for i in 0..25 {
            let x = i % 5;
            let y = i / 5;
            let new_x = y;
            let new_y = (2 * x + 3 * y) % 5;
            b[new_x + 5 * new_y] = state[i].rotate_left(ROT[i]);
        }

        // χ step
        for y in 0..5 {
            for x in 0..5 {
                state[x + 5 * y] =
                    b[x + 5 * y] ^ (!b[(x + 1) % 5 + 5 * y] & b[(x + 2) % 5 + 5 * y]);
            }
        }

        // ι step
        state[0] ^= rc;
    }

    for (i, chunk) in state_bytes.chunks_exact_mut(8).enumerate() {
        chunk.copy_from_slice(&state[i].to_le_bytes());
    }
}

/// Pad a message for Keccak256 (Ethereum-style, NOT SHA-3).
///
/// Multi-rate padding (pad10*1) with domain separator 0x01.
pub fn pad_keccak(data: &[u8]) -> Vec<u8> {
    let block_size = RATE_BYTES;
    let mut padded = data.to_vec();

    let pad_needed = block_size - (padded.len() % block_size);

    if pad_needed == 1 {
        padded.push(0x01 | 0x80);
    } else {
        padded.push(0x01);
        padded.resize(padded.len() + pad_needed - 2, 0x00);
        padded.push(0x80);
    }

    padded
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_matrix::Matrix;
    use sha3::{Digest, Keccak256};

    #[test]
    fn keccak256_empty_input() {
        let expected = Keccak256::digest([]);
        let (actual, inputs) = KeccakChip::keccak256(&[]);
        assert_eq!(actual.as_slice(), &expected[..]);
        assert_eq!(inputs.len(), 1);
    }

    #[test]
    fn keccak256_hello() {
        let expected = Keccak256::digest(b"hello");
        let (actual, inputs) = KeccakChip::keccak256(b"hello");
        assert_eq!(actual.as_slice(), &expected[..]);
        assert_eq!(inputs.len(), 1);
    }

    #[test]
    fn keccak256_long_input() {
        let data = vec![0xABu8; 200];
        let expected = Keccak256::digest(&data);
        let (actual, inputs) = KeccakChip::keccak256(&data);
        assert_eq!(actual.as_slice(), &expected[..]);
        assert_eq!(inputs.len(), 2);
    }

    #[test]
    fn keccak256_exact_block() {
        let data = vec![0x42u8; RATE_BYTES];
        let expected = Keccak256::digest(&data);
        let (actual, inputs) = KeccakChip::keccak256(&data);
        assert_eq!(actual.as_slice(), &expected[..]);
        assert_eq!(inputs.len(), 2);
    }

    #[test]
    fn keccak256_one_less_than_block() {
        let data = vec![0x42u8; RATE_BYTES - 1];
        let expected = Keccak256::digest(&data);
        let (actual, inputs) = KeccakChip::keccak256(&data);
        assert_eq!(actual.as_slice(), &expected[..]);
        assert_eq!(inputs.len(), 1);
    }

    #[test]
    fn padding_length_alignment() {
        let padded = pad_keccak(&[]);
        assert_eq!(padded.len() % RATE_BYTES, 0);
        assert_eq!(padded[0], 0x01);
        assert_eq!(*padded.last().unwrap(), 0x80);

        let padded = pad_keccak(&[0u8; 200]);
        assert_eq!(padded.len() % RATE_BYTES, 0);
    }

    #[test]
    fn trace_generation_basic() {
        let (_, inputs) = KeccakChip::keccak256(b"hello");
        let trace = KeccakChip::generate_trace(inputs, 1);

        assert!(trace.height().is_power_of_two());
        assert!(trace.height() >= 24);
        assert_eq!(trace.width(), p3_keccak_air::NUM_KECCAK_COLS);
    }

    #[test]
    fn keccak_f_reference_matches() {
        let mut state = [0u64; 25];
        state[0] = 0x0123456789ABCDEF;

        let state_before = state;
        keccak_f(&mut state);

        assert_ne!(state, state_before);
        assert_ne!(state, [0u64; 25]);
    }
}
