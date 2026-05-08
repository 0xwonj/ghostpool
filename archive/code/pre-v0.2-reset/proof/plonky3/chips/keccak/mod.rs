//! KeccakSpongeChip: proves Keccak256 hashing via sponge construction.
//!
//! Two-layer architecture:
//! 1. Inner: `p3_keccak_air::KeccakAir` — constrains each Keccak-f[1600] permutation
//! 2. Outer: Sponge overlay — constrains absorption, XOR-chaining, and squeezing
//!
//! The sponge overlay sends `(state_before, state_after)` to the KECCAK bus,
//! and KeccakAir receives to prove permutation correctness.

pub mod columns;
pub mod sponge_air;
pub mod sponge_trace;
pub mod witness;

// Re-export commonly used items for backward compatibility.
pub use witness::KeccakChip;

use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::chip::{GhostChip, TraceGenerator};
use crate::plonky3::config::Val;

use self::columns::NUM_SPONGE_COLS;
use self::sponge_trace::{SpongeRequest, generate_sponge_trace};

/// The Keccak sponge chip (overlay on KeccakAir).
pub struct KeccakSpongeChip;

impl GhostChip for KeccakSpongeChip {
    fn name(&self) -> &'static str {
        "keccak_sponge"
    }

    fn trace_width(&self) -> usize {
        NUM_SPONGE_COLS
    }
}

impl TraceGenerator<Vec<SpongeRequest>> for KeccakSpongeChip {
    fn generate_trace(
        &self,
        witness: &Vec<SpongeRequest>,
        min_log_rows: usize,
    ) -> RowMajorMatrix<Val> {
        generate_sponge_trace(witness, min_log_rows)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use p3_matrix::Matrix;
    use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Engine;
    use openvm_stark_sdk::engine::StarkFriEngine;

    use super::sponge_air::KeccakSpongeAir;
    use super::*;

    #[test]
    fn chip_metadata() {
        let chip = KeccakSpongeChip;
        assert_eq!(chip.name(), "keccak_sponge");
        assert_eq!(chip.trace_width(), NUM_SPONGE_COLS);
    }

    #[test]
    fn prove_verify_sponge_single() {
        let requests = vec![SpongeRequest { num_perms: 1 }];
        let trace = generate_sponge_trace(&requests, 3);

        assert!(trace.height().is_power_of_two());

        let air = KeccakSpongeAir;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("single sponge should verify");
    }

    #[test]
    fn prove_verify_sponge_multi_block() {
        let requests = vec![SpongeRequest { num_perms: 3 }];
        let trace = generate_sponge_trace(&requests, 3);

        let air = KeccakSpongeAir;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("multi-block sponge should verify");
    }

    #[test]
    fn prove_verify_multiple_hashes() {
        let requests = vec![
            SpongeRequest { num_perms: 1 },
            SpongeRequest { num_perms: 2 },
            SpongeRequest { num_perms: 1 },
        ];
        let trace = generate_sponge_trace(&requests, 3);

        let air = KeccakSpongeAir;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("multiple hashes should verify");
    }

    #[test]
    fn keccak_permutation_stark_still_works() {
        // KeccakAir is from p3_keccak_air (external) — use p3_uni_stark directly
        // since we can't add openvm trait impls to external types.
        use crate::plonky3::config::{
            ChallengeMmcs, Challenger, Dft, GhostCompress, GhostHash, Pcs, Perm, ValMmcs,
        };
        use p3_uni_stark::{StarkConfig, prove, verify};
        use rand::SeedableRng;
        use rand::rngs::SmallRng;

        let mut rng = SmallRng::seed_from_u64(0x4748_4F53_5450_4F4F);
        let perm = Perm::new_from_rng_128(&mut rng);
        let hash = GhostHash::new(perm.clone());
        let compress = GhostCompress::new(perm.clone());
        let val_mmcs = ValMmcs::new(hash, compress);
        let challenge_mmcs = ChallengeMmcs::new(val_mmcs.clone());
        let fri_params = p3_fri::FriParameters {
            log_blowup: 3,
            log_final_poly_len: 0,
            num_queries: 10,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: 8,
            mmcs: challenge_mmcs,
        };
        let pcs = Pcs::new(Dft::default(), val_mmcs, fri_params);
        let config = StarkConfig::new(pcs, Challenger::new(perm));

        let (_, inputs) = KeccakChip::keccak256(b"hello");
        let trace = KeccakChip::generate_trace(inputs, 3);
        let proof = prove(&config, &KeccakChip::air(), trace, &[]);
        verify(&config, &KeccakChip::air(), &proof, &[]).expect("KeccakAir should still verify");
    }
}
