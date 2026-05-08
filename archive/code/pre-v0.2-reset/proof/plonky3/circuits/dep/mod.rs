//! Dependency proof circuit using Poseidon2 Merkle membership.
//!
//! Proves that a parent nullifier is a member of the epoch reference set
//! S_epoch without revealing which parent. Uses Poseidon2 (native BabyBear)
//! for the Merkle tree, making it orders of magnitude cheaper than Keccak.

pub mod air;
pub mod columns;
pub mod public_inputs;
pub mod trace;
pub mod witness;

// Re-export commonly used items.
pub use witness::{
    DepVerifyResult, DepWitness, build_poseidon2_merkle_tree, generate_dep_witness,
    verify_dep_witness,
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use p3_field::PrimeCharacteristicRing;
    use p3_matrix::Matrix;
    use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Engine;
    use openvm_stark_sdk::engine::StarkFriEngine;

    use super::air::DepAir;
    use super::columns::DIGEST_WIDTH;
    use super::public_inputs::{
        NUM_DEP_PUBLIC_VALUES, decode_dep_public_values, encode_dep_public_values,
    };
    use super::trace::generate_dep_trace;
    use super::*;
    use crate::plonky3::config::Val;

    fn make_leaf(seed: u32) -> [Val; DIGEST_WIDTH] {
        let mut leaf = [Val::ZERO; DIGEST_WIDTH];
        leaf[0] = Val::from_u32(seed);
        leaf
    }

    #[test]
    fn prove_verify_two_leaf_membership() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let witness = generate_dep_witness(&leaves, 0).unwrap();

        let trace = generate_dep_trace(&witness, 3);
        assert!(trace.height().is_power_of_two());

        let air = DepAir;
        let pis = vec![vec![Val::ZERO; NUM_DEP_PUBLIC_VALUES]];
        BabyBearPoseidon2Engine::run_simple_test_fast(
            vec![Arc::new(air)],
            vec![trace],
            pis,
        )
        .expect("2-leaf membership should verify");
    }

    #[test]
    fn prove_verify_four_leaf_membership() {
        let leaves: Vec<_> = (0..4).map(|i| make_leaf(i + 10)).collect();

        for leaf_idx in 0..4 {
            let witness = generate_dep_witness(&leaves, leaf_idx).unwrap();
            let trace = generate_dep_trace(&witness, 3);

            let air = DepAir;
            let pis = vec![vec![Val::ZERO; NUM_DEP_PUBLIC_VALUES]];
            BabyBearPoseidon2Engine::run_simple_test_fast(
                vec![Arc::new(air)],
                vec![trace],
                pis,
            )
            .unwrap_or_else(|_| panic!("leaf {leaf_idx} membership should verify"));
        }
    }

    #[test]
    fn prove_verify_eight_leaf_membership() {
        let leaves: Vec<_> = (0..8).map(|i| make_leaf(i + 100)).collect();

        let witness = generate_dep_witness(&leaves, 5).unwrap();
        let trace = generate_dep_trace(&witness, 3);

        let air = DepAir;
        let pis = vec![vec![Val::ZERO; NUM_DEP_PUBLIC_VALUES]];
        BabyBearPoseidon2Engine::run_simple_test_fast(
            vec![Arc::new(air)],
            vec![trace],
            pis,
        )
        .expect("8-leaf membership should verify");
    }

    #[test]
    fn witness_verification_matches_tree() {
        let leaves: Vec<_> = (0..4).map(|i| make_leaf(i + 1)).collect();
        let root = build_poseidon2_merkle_tree(&leaves);

        for i in 0..4 {
            let witness = generate_dep_witness(&leaves, i).unwrap();
            assert_eq!(witness.root, root);
            assert!(verify_dep_witness(&witness).membership_valid);
        }
    }

    #[test]
    fn wrong_root_rejected() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let mut witness = generate_dep_witness(&leaves, 0).unwrap();
        witness.root = [Val::from_u32(999); DIGEST_WIDTH];
        assert!(!verify_dep_witness(&witness).membership_valid);
    }

    #[test]
    fn public_inputs_roundtrip() {
        use alloy_primitives::B256;

        let tx_commit = B256::repeat_byte(0x01);
        let ref_digest = [Val::from_u32(42); DIGEST_WIDTH];
        let epoch_id = 100u64;
        let producer_id = B256::repeat_byte(0x02);
        let tree_depth = 3u32;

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
