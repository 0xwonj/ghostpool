//! Field element conversions between Ethereum types and BabyBear.
//!
//! BabyBear is a 31-bit prime field (p = 2^31 - 2^27 + 1 = 2013265921).
//! Ethereum values (B256, U256) are 256-bit, so they must be split into
//! multiple BabyBear limbs.
//!
//! We use 9 × 29-bit limbs to represent 256-bit values (9 × 29 = 261 > 256).
//! Each limb fits in a BabyBear element (31 bits).

use alloy_primitives::B256;
use p3_baby_bear::BabyBear;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_monty_31::MontyField31;

/// Number of 29-bit limbs to represent a 256-bit value.
pub const NUM_LIMBS: usize = 9;

/// Bits per limb.
pub const LIMB_BITS: u32 = 29;

/// Limb mask (2^29 - 1).
const LIMB_MASK: u64 = (1u64 << LIMB_BITS) - 1;

/// Split a 256-bit value (B256) into 9 BabyBear limbs (little-endian).
pub fn b256_to_limbs(value: &B256) -> [BabyBear; NUM_LIMBS] {
    let bytes = value.as_slice();
    let mut limbs = [BabyBear::ZERO; NUM_LIMBS];

    // Interpret as a big integer in little-endian bit order
    let mut bit_offset = 0usize;
    for limb in &mut limbs {
        let mut val = 0u64;
        for bit in 0..LIMB_BITS {
            let global_bit = bit_offset + bit as usize;
            if global_bit >= 256 {
                break;
            }
            // bytes are big-endian in B256, convert to little-endian bit access
            let byte_idx = 31 - (global_bit / 8);
            let bit_idx = global_bit % 8;
            if (bytes[byte_idx] >> bit_idx) & 1 == 1 {
                val |= 1u64 << bit;
            }
        }
        *limb = MontyField31::new(val as u32);
        bit_offset += LIMB_BITS as usize;
    }

    limbs
}

/// Reconstruct a B256 from 9 BabyBear limbs (little-endian).
pub fn limbs_to_b256(limbs: &[BabyBear; NUM_LIMBS]) -> B256 {
    let mut bytes = [0u8; 32];

    let mut bit_offset = 0usize;
    for limb in limbs {
        let val = limb.as_canonical_u32() as u64;
        for bit in 0..LIMB_BITS {
            let global_bit = bit_offset + bit as usize;
            if global_bit >= 256 {
                break;
            }
            if (val >> bit) & 1 == 1 {
                let byte_idx = 31 - (global_bit / 8);
                let bit_idx = global_bit % 8;
                bytes[byte_idx] |= 1u8 << bit_idx;
            }
        }
        bit_offset += LIMB_BITS as usize;
    }

    B256::from(bytes)
}

/// Convert a u64 into BabyBear limbs (fits in 3 limbs).
pub fn u64_to_limbs(value: u64) -> [BabyBear; 3] {
    [
        MontyField31::new((value & LIMB_MASK) as u32),
        MontyField31::new(((value >> LIMB_BITS) & LIMB_MASK) as u32),
        MontyField31::new(((value >> (LIMB_BITS * 2)) & LIMB_MASK) as u32),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_zero() {
        let zero = B256::ZERO;
        let limbs = b256_to_limbs(&zero);
        let back = limbs_to_b256(&limbs);
        assert_eq!(zero, back);
    }

    #[test]
    fn roundtrip_ones() {
        let val = B256::repeat_byte(0xFF);
        let limbs = b256_to_limbs(&val);
        let back = limbs_to_b256(&limbs);
        assert_eq!(val, back);
    }

    #[test]
    fn roundtrip_sequential() {
        let val = B256::from([
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B,
            0x1C, 0x1D, 0x1E, 0x1F,
        ]);
        let limbs = b256_to_limbs(&val);
        let back = limbs_to_b256(&limbs);
        assert_eq!(val, back);
    }

    #[test]
    fn limbs_in_range() {
        let val = B256::repeat_byte(0xFF);
        let limbs = b256_to_limbs(&val);
        for limb in &limbs {
            assert!(limb.as_canonical_u32() < (1 << LIMB_BITS));
        }
    }

    #[test]
    fn u64_roundtrip() {
        let limbs = u64_to_limbs(0xDEAD_BEEF_CAFE_BABE);
        let val = limbs[0].as_canonical_u32() as u64
            | (limbs[1].as_canonical_u32() as u64) << LIMB_BITS
            | (limbs[2].as_canonical_u32() as u64) << (LIMB_BITS * 2);
        assert_eq!(val, 0xDEAD_BEEF_CAFE_BABE);
    }
}
