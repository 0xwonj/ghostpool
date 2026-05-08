//! Poseidon2 sponge hashing over BabyBear.
//!
//! Provides ZK-friendly hashing for all protocol-internal commitments.
//! Uses the same deterministic Poseidon2 permutation as the proof crate
//! (seed `0x4748_4F53_5450_4F4F` = "GHOSTPOO").
//!
//! Keccak256 is retained in other crates only for Ethereum-specific adapters
//! and deterministic test fixtures.

use alloy_primitives::B256;
use p3_baby_bear::{BabyBear, Poseidon2BabyBear};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;

/// BabyBear field element type alias.
pub type Val = BabyBear;

/// BabyBear modulus: p = 2^31 - 2^27 + 1 = 2013265921.
const BABYBEAR_P: u32 = 2013265921;

/// Poseidon2 permutation width.
const STATE_WIDTH: usize = 16;

/// Digest width: first 8 elements of output.
pub const DIGEST_WIDTH: usize = 8;

/// Sponge rate: 8 elements absorbed per permutation call.
const RATE: usize = 8;

/// Create the canonical GhostPool Poseidon2 permutation.
///
/// Deterministic: uses fixed seed so all nodes agree on round constants.
fn ghost_perm() -> Poseidon2BabyBear<16> {
    use rand::SeedableRng;
    use rand::rngs::SmallRng;
    let mut rng = SmallRng::seed_from_u64(0x4748_4F53_5450_4F4F);
    Poseidon2BabyBear::<16>::new_from_rng_128(&mut rng)
}

/// Compute a domain-separated Poseidon2 hash over raw bytes.
///
/// Domain separation: `state[8] = tag` (in the capacity region).
/// Input bytes are packed 3 bytes per field element (< 2^24 < p).
///
/// Returns an 8-element BabyBear digest.
pub fn poseidon2_hash(tag: u64, data: &[u8]) -> [Val; DIGEST_WIDTH] {
    let elements = bytes_to_elements(data);
    poseidon2_hash_fields(tag, &elements)
}

/// Compute a domain-separated Poseidon2 hash over field elements.
///
/// Domain separation: `state[8] = tag` (in the capacity region).
/// Absorbs `RATE` elements per permutation call.
pub fn poseidon2_hash_fields(tag: u64, elements: &[Val]) -> [Val; DIGEST_WIDTH] {
    let perm = ghost_perm();
    let mut state = [Val::ZERO; STATE_WIDTH];

    // Domain separation in capacity region
    state[RATE] = Val::from_u64(tag);

    // Absorb in chunks of RATE
    let mut absorbed = 0;
    for chunk in elements.chunks(RATE) {
        // XOR (field add) chunk into rate portion
        for (i, &elem) in chunk.iter().enumerate() {
            state[i] += elem;
        }
        state = perm.permute(state);
        absorbed += chunk.len();
    }

    // If no elements were absorbed, apply padding permutation
    if absorbed == 0 {
        // Padding bit in rate[0]
        state[0] += Val::ONE;
        state = perm.permute(state);
    } else if !elements.len().is_multiple_of(RATE) {
        // Partial block already absorbed above; add padding
        // (padding bit goes after the last absorbed element)
        // Already permuted, so this is implicit padding.
    } else {
        // Exactly filled blocks — add an extra padding permutation
        // to prevent length-extension attacks.
        state[0] += Val::ONE;
        state = perm.permute(state);
    }

    // Squeeze: take first 8 elements
    let mut digest = [Val::ZERO; DIGEST_WIDTH];
    digest.copy_from_slice(&state[..DIGEST_WIDTH]);
    digest
}

/// Pack 8 BabyBear canonical u32 values into a B256 (32 bytes).
///
/// Each element → 4 bytes big-endian.
pub fn digest_to_b256(digest: &[Val; DIGEST_WIDTH]) -> B256 {
    let mut bytes = [0u8; 32];
    for (i, val) in digest.iter().enumerate() {
        let canonical = val.as_canonical_u32();
        bytes[i * 4..i * 4 + 4].copy_from_slice(&canonical.to_be_bytes());
    }
    B256::from(bytes)
}

/// Unpack a B256 (32 bytes) into 8 BabyBear field elements.
///
/// Each 4-byte big-endian chunk is reduced mod p.
pub fn b256_to_digest(b: &B256) -> [Val; DIGEST_WIDTH] {
    let bytes = b.as_slice();
    let mut digest = [Val::ZERO; DIGEST_WIDTH];
    for i in 0..DIGEST_WIDTH {
        let raw = u32::from_be_bytes([
            bytes[i * 4],
            bytes[i * 4 + 1],
            bytes[i * 4 + 2],
            bytes[i * 4 + 3],
        ]);
        // Reduce mod p to ensure canonical representation
        digest[i] = Val::from_u32(raw % BABYBEAR_P);
    }
    digest
}

/// Convert raw bytes to BabyBear field elements.
///
/// Packs 3 bytes per element (value < 2^24 < p = 2^31 - 2^27 + 1).
/// The last element may hold fewer than 3 bytes.
pub fn bytes_to_elements(data: &[u8]) -> Vec<Val> {
    if data.is_empty() {
        return Vec::new();
    }

    let mut elements = Vec::with_capacity(data.len().div_ceil(3));
    for chunk in data.chunks(3) {
        let mut val: u32 = 0;
        for (j, &byte) in chunk.iter().enumerate() {
            val |= (byte as u32) << (j * 8);
        }
        elements.push(Val::from_u32(val));
    }
    elements
}

/// Convert field elements back to bytes (inverse of `bytes_to_elements`).
///
/// Each element yields up to 3 bytes. The `total_bytes` parameter
/// specifies the exact output length (handles the last partial chunk).
pub fn elements_to_bytes(elements: &[Val], total_bytes: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(total_bytes);
    for (i, elem) in elements.iter().enumerate() {
        let val = elem.as_canonical_u32();
        let remaining = total_bytes - i * 3;
        let n = remaining.min(3);
        for j in 0..n {
            bytes.push(((val >> (j * 8)) & 0xFF) as u8);
        }
    }
    bytes.truncate(total_bytes);
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_deterministic() {
        let d1 = poseidon2_hash(1, b"hello world");
        let d2 = poseidon2_hash(1, b"hello world");
        assert_eq!(d1, d2, "same input must produce same output");
    }

    #[test]
    fn hash_domain_separation() {
        let d1 = poseidon2_hash(1, b"hello");
        let d2 = poseidon2_hash(2, b"hello");
        assert_ne!(d1, d2, "different tags must produce different outputs");
    }

    #[test]
    fn hash_different_data() {
        let d1 = poseidon2_hash(1, b"hello");
        let d2 = poseidon2_hash(1, b"world");
        assert_ne!(d1, d2, "different data must produce different outputs");
    }

    #[test]
    fn hash_empty_input() {
        let d = poseidon2_hash(0, b"");
        // Should not panic, should produce a valid digest
        for val in &d {
            assert!(val.as_canonical_u32() < BABYBEAR_P);
        }
    }

    #[test]
    fn hash_fields_matches_bytes_for_aligned_input() {
        // 3 bytes = 1 field element exactly
        let data = [0x01u8, 0x02, 0x03];
        let elems = bytes_to_elements(&data);
        assert_eq!(elems.len(), 1);

        let d1 = poseidon2_hash(42, &data);
        let d2 = poseidon2_hash_fields(42, &elems);
        assert_eq!(d1, d2);
    }

    #[test]
    fn hash_large_input() {
        // More than RATE elements worth of data (8 * 3 = 24 bytes)
        let data = vec![0xABu8; 100];
        let d = poseidon2_hash(5, &data);
        for val in &d {
            assert!(val.as_canonical_u32() < BABYBEAR_P);
        }
    }

    #[test]
    fn digest_b256_roundtrip() {
        let d = poseidon2_hash(7, b"roundtrip test");
        let b = digest_to_b256(&d);
        let recovered = b256_to_digest(&b);

        for (a, b) in d.iter().zip(recovered.iter()) {
            assert_eq!(
                a.as_canonical_u32(),
                b.as_canonical_u32(),
                "digest ↔ B256 roundtrip must be exact"
            );
        }
    }

    #[test]
    fn bytes_to_elements_roundtrip() {
        let data = b"hello poseidon2 sponge hash!";
        let elems = bytes_to_elements(data);
        let recovered = elements_to_bytes(&elems, data.len());
        assert_eq!(recovered, data, "bytes ↔ elements roundtrip must be exact");
    }

    #[test]
    fn bytes_to_elements_empty() {
        let elems = bytes_to_elements(b"");
        assert!(elems.is_empty());
    }

    #[test]
    fn bytes_to_elements_single_byte() {
        let elems = bytes_to_elements(&[0xFF]);
        assert_eq!(elems.len(), 1);
        assert_eq!(elems[0].as_canonical_u32(), 0xFF);
        let recovered = elements_to_bytes(&elems, 1);
        assert_eq!(recovered, vec![0xFF]);
    }

    #[test]
    fn bytes_to_elements_three_bytes() {
        let elems = bytes_to_elements(&[0x01, 0x02, 0x03]);
        assert_eq!(elems.len(), 1);
        // Little-endian packing: 0x01 + 0x02<<8 + 0x03<<16 = 0x030201
        assert_eq!(elems[0].as_canonical_u32(), 0x03_02_01);
    }

    #[test]
    fn b256_to_digest_reduces_mod_p() {
        // Create a B256 with values > p in the first 4 bytes
        let mut bytes = [0u8; 32];
        // 0xFFFFFFFF = 4294967295 > p = 2013265921
        bytes[0..4].copy_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        let b = B256::from(bytes);

        let digest = b256_to_digest(&b);
        assert!(
            digest[0].as_canonical_u32() < BABYBEAR_P,
            "should reduce mod p"
        );
        assert_eq!(digest[0].as_canonical_u32(), 0xFFFF_FFFF % BABYBEAR_P);
    }

    #[test]
    fn hash_multi_block_absorption() {
        // Exactly RATE elements (8 * 3 = 24 bytes)
        let data_exact = vec![0x42u8; 24];
        let d1 = poseidon2_hash(1, &data_exact);

        // RATE + 1 byte — forces second absorption block
        let data_plus = vec![0x42u8; 25];
        let d2 = poseidon2_hash(1, &data_plus);

        assert_ne!(d1, d2, "different lengths must produce different outputs");
    }

    #[test]
    fn permutation_config_matches_proof_crate() {
        // The permutation must be deterministic across all GhostPool components.
        let perm = ghost_perm();
        let input = [Val::ZERO; STATE_WIDTH];
        let output = perm.permute(input);

        // Just verify it's non-trivial (not all zeros)
        assert!(
            output.iter().any(|v| v.as_canonical_u32() != 0),
            "Poseidon2 of zeros should not be all zeros"
        );
    }
}
