//! BabyBear encoding of leaf proof public inputs.
//!
//! Encodes 8 public fields into 58 BabyBear field elements using
//! 9×29-bit limbs for B256 values and 3×29-bit limbs for u64 values.

use alloy_primitives::B256;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use crate::plonky3::config::Val;
use crate::plonky3::field::{NUM_LIMBS, b256_to_limbs, limbs_to_b256, u64_to_limbs};

/// Total number of BabyBear public values for a leaf proof.
/// nullifier(9) + ciphertext_commit(9) + anchor_hash(9) + chain_id(3) +
/// protocol_hash(9) + version(1) + meta_commit(9) + tx_commit(9) = 58
pub const NUM_LEAF_PUBLIC_VALUES: usize = 58;

/// Public value offsets within the 58-element array.
pub mod pv {
    use crate::plonky3::field::NUM_LIMBS;

    pub const NULLIFIER_START: usize = 0;
    pub const CIPHERTEXT_COMMIT_START: usize = NULLIFIER_START + NUM_LIMBS;
    pub const ANCHOR_HASH_START: usize = CIPHERTEXT_COMMIT_START + NUM_LIMBS;
    pub const CHAIN_ID_START: usize = ANCHOR_HASH_START + NUM_LIMBS;
    pub const PROTOCOL_HASH_START: usize = CHAIN_ID_START + 3;
    pub const VERSION: usize = PROTOCOL_HASH_START + NUM_LIMBS;
    pub const META_COMMIT_START: usize = VERSION + 1;
    pub const TX_COMMIT_START: usize = META_COMMIT_START + NUM_LIMBS;
}

/// Encode leaf public inputs into BabyBear field elements.
#[allow(clippy::too_many_arguments)]
pub fn encode_leaf_public_values(
    nullifier: &B256,
    ciphertext_commit: &B256,
    anchor_hash: &B256,
    chain_id: u64,
    protocol_hash: &B256,
    version: u32,
    meta_commit: &B256,
    tx_commit: &B256,
) -> [Val; NUM_LEAF_PUBLIC_VALUES] {
    let mut values = [Val::ZERO; NUM_LEAF_PUBLIC_VALUES];

    values[pv::NULLIFIER_START..pv::NULLIFIER_START + NUM_LIMBS]
        .copy_from_slice(&b256_to_limbs(nullifier));
    values[pv::CIPHERTEXT_COMMIT_START..pv::CIPHERTEXT_COMMIT_START + NUM_LIMBS]
        .copy_from_slice(&b256_to_limbs(ciphertext_commit));
    values[pv::ANCHOR_HASH_START..pv::ANCHOR_HASH_START + NUM_LIMBS]
        .copy_from_slice(&b256_to_limbs(anchor_hash));
    values[pv::CHAIN_ID_START..pv::CHAIN_ID_START + 3].copy_from_slice(&u64_to_limbs(chain_id));
    values[pv::PROTOCOL_HASH_START..pv::PROTOCOL_HASH_START + NUM_LIMBS]
        .copy_from_slice(&b256_to_limbs(protocol_hash));
    values[pv::VERSION] = Val::from_u32(version);
    values[pv::META_COMMIT_START..pv::META_COMMIT_START + NUM_LIMBS]
        .copy_from_slice(&b256_to_limbs(meta_commit));
    values[pv::TX_COMMIT_START..pv::TX_COMMIT_START + NUM_LIMBS]
        .copy_from_slice(&b256_to_limbs(tx_commit));

    values
}

/// Decoded leaf public values (B256/u64 types).
#[derive(Debug, Clone)]
pub struct DecodedLeafPublicValues {
    pub nullifier: B256,
    pub ciphertext_commit: B256,
    pub anchor_hash: B256,
    pub chain_id: u64,
    pub protocol_hash: B256,
    pub version: u32,
    pub meta_commit: B256,
    pub tx_commit: B256,
}

/// Decode BabyBear field elements back to leaf public values.
pub fn decode_leaf_public_values(
    values: &[Val; NUM_LEAF_PUBLIC_VALUES],
) -> DecodedLeafPublicValues {
    let nullifier = limbs_to_b256(
        values[pv::NULLIFIER_START..pv::NULLIFIER_START + NUM_LIMBS]
            .try_into()
            .unwrap(),
    );
    let ciphertext_commit = limbs_to_b256(
        values[pv::CIPHERTEXT_COMMIT_START..pv::CIPHERTEXT_COMMIT_START + NUM_LIMBS]
            .try_into()
            .unwrap(),
    );
    let anchor_hash = limbs_to_b256(
        values[pv::ANCHOR_HASH_START..pv::ANCHOR_HASH_START + NUM_LIMBS]
            .try_into()
            .unwrap(),
    );

    let chain_id_limbs = &values[pv::CHAIN_ID_START..pv::CHAIN_ID_START + 3];
    let chain_id = chain_id_limbs[0].as_canonical_u32() as u64
        | (chain_id_limbs[1].as_canonical_u32() as u64) << 29
        | (chain_id_limbs[2].as_canonical_u32() as u64) << 58;

    let protocol_hash = limbs_to_b256(
        values[pv::PROTOCOL_HASH_START..pv::PROTOCOL_HASH_START + NUM_LIMBS]
            .try_into()
            .unwrap(),
    );
    let version = values[pv::VERSION].as_canonical_u32();
    let meta_commit = limbs_to_b256(
        values[pv::META_COMMIT_START..pv::META_COMMIT_START + NUM_LIMBS]
            .try_into()
            .unwrap(),
    );
    let tx_commit = limbs_to_b256(
        values[pv::TX_COMMIT_START..pv::TX_COMMIT_START + NUM_LIMBS]
            .try_into()
            .unwrap(),
    );

    DecodedLeafPublicValues {
        nullifier,
        ciphertext_commit,
        anchor_hash,
        chain_id,
        protocol_hash,
        version,
        meta_commit,
        tx_commit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_values_count() {
        // 9*7 + 3 + 1 = 67... wait: 9+9+9+3+9+1+9+9 = 58
        assert_eq!(NUM_LEAF_PUBLIC_VALUES, 58);
    }

    #[test]
    fn offsets_are_contiguous() {
        assert_eq!(pv::NULLIFIER_START, 0);
        assert_eq!(pv::CIPHERTEXT_COMMIT_START, 9);
        assert_eq!(pv::ANCHOR_HASH_START, 18);
        assert_eq!(pv::CHAIN_ID_START, 27);
        assert_eq!(pv::PROTOCOL_HASH_START, 30);
        assert_eq!(pv::VERSION, 39);
        assert_eq!(pv::META_COMMIT_START, 40);
        assert_eq!(pv::TX_COMMIT_START, 49);
        // Last element: 49 + 9 - 1 = 57, so 58 total
        assert_eq!(pv::TX_COMMIT_START + NUM_LIMBS, NUM_LEAF_PUBLIC_VALUES);
    }

    #[test]
    fn encode_decode_roundtrip() {
        let nullifier = B256::repeat_byte(0x01);
        let ciphertext_commit = B256::repeat_byte(0x02);
        let anchor_hash = B256::repeat_byte(0x03);
        let chain_id = 1u64;
        let protocol_hash = B256::repeat_byte(0x04);
        let version = 1u32;
        let meta_commit = B256::repeat_byte(0x05);
        let tx_commit = B256::repeat_byte(0x06);

        let encoded = encode_leaf_public_values(
            &nullifier,
            &ciphertext_commit,
            &anchor_hash,
            chain_id,
            &protocol_hash,
            version,
            &meta_commit,
            &tx_commit,
        );

        let decoded = decode_leaf_public_values(&encoded);
        assert_eq!(decoded.nullifier, nullifier);
        assert_eq!(decoded.ciphertext_commit, ciphertext_commit);
        assert_eq!(decoded.anchor_hash, anchor_hash);
        assert_eq!(decoded.chain_id, chain_id);
        assert_eq!(decoded.protocol_hash, protocol_hash);
        assert_eq!(decoded.version, version);
        assert_eq!(decoded.meta_commit, meta_commit);
        assert_eq!(decoded.tx_commit, tx_commit);
    }

    #[test]
    fn encode_decode_large_chain_id() {
        let chain_id = 0xDEAD_BEEF_CAFE_BABEu64;
        let encoded = encode_leaf_public_values(
            &B256::ZERO,
            &B256::ZERO,
            &B256::ZERO,
            chain_id,
            &B256::ZERO,
            0,
            &B256::ZERO,
            &B256::ZERO,
        );
        let decoded = decode_leaf_public_values(&encoded);
        assert_eq!(decoded.chain_id, chain_id);
    }
}
