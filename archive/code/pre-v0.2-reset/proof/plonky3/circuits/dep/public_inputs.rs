//! BabyBear encoding of dependency proof public inputs.
//!
//! Encodes the dep proof's public fields into 30 BabyBear field elements.

use alloy_primitives::B256;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use crate::plonky3::config::Val;
use crate::plonky3::field::{NUM_LIMBS, b256_to_limbs, limbs_to_b256, u64_to_limbs};

use super::columns::DIGEST_WIDTH;

/// Total number of BabyBear public values for a dependency proof.
/// tx_commit(9) + ref_digest(8) + epoch_id(3) + producer_id(9) + tree_depth(1) = 30
pub const NUM_DEP_PUBLIC_VALUES: usize = 30;

/// Public value offsets within the 30-element array.
pub mod pv {
    use crate::plonky3::field::NUM_LIMBS;

    use super::DIGEST_WIDTH;

    pub const TX_COMMIT_START: usize = 0;
    pub const REF_DIGEST_START: usize = TX_COMMIT_START + NUM_LIMBS;
    pub const EPOCH_ID_START: usize = REF_DIGEST_START + DIGEST_WIDTH;
    pub const PRODUCER_ID_START: usize = EPOCH_ID_START + 3;
    pub const TREE_DEPTH: usize = PRODUCER_ID_START + NUM_LIMBS;
}

/// Encode dependency proof public inputs into BabyBear field elements.
pub fn encode_dep_public_values(
    tx_commit: &B256,
    ref_digest: &[Val; DIGEST_WIDTH],
    epoch_id: u64,
    producer_id: &B256,
    tree_depth: u32,
) -> [Val; NUM_DEP_PUBLIC_VALUES] {
    let mut values = [Val::ZERO; NUM_DEP_PUBLIC_VALUES];

    values[pv::TX_COMMIT_START..pv::TX_COMMIT_START + NUM_LIMBS]
        .copy_from_slice(&b256_to_limbs(tx_commit));
    values[pv::REF_DIGEST_START..pv::REF_DIGEST_START + DIGEST_WIDTH].copy_from_slice(ref_digest);
    values[pv::EPOCH_ID_START..pv::EPOCH_ID_START + 3].copy_from_slice(&u64_to_limbs(epoch_id));
    values[pv::PRODUCER_ID_START..pv::PRODUCER_ID_START + NUM_LIMBS]
        .copy_from_slice(&b256_to_limbs(producer_id));
    values[pv::TREE_DEPTH] = Val::from_u32(tree_depth);

    values
}

/// Decoded dependency proof public values.
#[derive(Debug, Clone)]
pub struct DecodedDepPublicValues {
    pub tx_commit: B256,
    pub ref_digest: [Val; DIGEST_WIDTH],
    pub epoch_id: u64,
    pub producer_id: B256,
    pub tree_depth: u32,
}

/// Decode BabyBear field elements back to dependency proof public values.
pub fn decode_dep_public_values(values: &[Val; NUM_DEP_PUBLIC_VALUES]) -> DecodedDepPublicValues {
    let tx_commit = limbs_to_b256(
        values[pv::TX_COMMIT_START..pv::TX_COMMIT_START + NUM_LIMBS]
            .try_into()
            .unwrap(),
    );

    let mut ref_digest = [Val::ZERO; DIGEST_WIDTH];
    ref_digest.copy_from_slice(&values[pv::REF_DIGEST_START..pv::REF_DIGEST_START + DIGEST_WIDTH]);

    let epoch_id_limbs = &values[pv::EPOCH_ID_START..pv::EPOCH_ID_START + 3];
    let epoch_id = epoch_id_limbs[0].as_canonical_u32() as u64
        | (epoch_id_limbs[1].as_canonical_u32() as u64) << 29
        | (epoch_id_limbs[2].as_canonical_u32() as u64) << 58;

    let producer_id = limbs_to_b256(
        values[pv::PRODUCER_ID_START..pv::PRODUCER_ID_START + NUM_LIMBS]
            .try_into()
            .unwrap(),
    );

    let tree_depth = values[pv::TREE_DEPTH].as_canonical_u32();

    DecodedDepPublicValues {
        tx_commit,
        ref_digest,
        epoch_id,
        producer_id,
        tree_depth,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_values_count() {
        // 9 + 8 + 3 + 9 + 1 = 30
        assert_eq!(NUM_DEP_PUBLIC_VALUES, 30);
    }

    #[test]
    fn offsets_are_contiguous() {
        assert_eq!(pv::TX_COMMIT_START, 0);
        assert_eq!(pv::REF_DIGEST_START, 9);
        assert_eq!(pv::EPOCH_ID_START, 17);
        assert_eq!(pv::PRODUCER_ID_START, 20);
        assert_eq!(pv::TREE_DEPTH, 29);
        assert_eq!(pv::TREE_DEPTH + 1, NUM_DEP_PUBLIC_VALUES);
    }

    #[test]
    fn encode_decode_roundtrip() {
        let tx_commit = B256::repeat_byte(0x01);
        let ref_digest = [Val::from_u32(42); DIGEST_WIDTH];
        let epoch_id = 100u64;
        let producer_id = B256::repeat_byte(0x02);
        let tree_depth = 4u32;

        let encoded =
            encode_dep_public_values(&tx_commit, &ref_digest, epoch_id, &producer_id, tree_depth);
        let decoded = decode_dep_public_values(&encoded);

        assert_eq!(decoded.tx_commit, tx_commit);
        assert_eq!(decoded.ref_digest, ref_digest);
        assert_eq!(decoded.epoch_id, epoch_id);
        assert_eq!(decoded.producer_id, producer_id);
        assert_eq!(decoded.tree_depth, tree_depth);
    }
}
