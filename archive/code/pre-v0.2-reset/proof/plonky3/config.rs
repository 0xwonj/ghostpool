//! Plonky3 proof system configuration.
//!
//! Defines the field, hash, PCS, and FRI parameters for the GhostPool STARK.

use p3_baby_bear::{BabyBear, Poseidon2BabyBear};
use p3_challenger::DuplexChallenger;
use p3_commit::ExtensionMmcs;
use p3_dft::Radix2DitParallel;
use p3_field::Field;
use p3_field::extension::BinomialExtensionField;
use p3_fri::{FriParameters, TwoAdicFriPcs};
use p3_merkle_tree::MerkleTreeMmcs;
use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};

/// The base field: BabyBear (p = 2^31 - 2^27 + 1).
pub type Val = BabyBear;

/// Quartic extension of BabyBear for FRI.
pub type Challenge = BinomialExtensionField<Val, 4>;

/// Poseidon2 permutation width = 16 BabyBear elements.
pub type Perm = Poseidon2BabyBear<16>;

/// Hash: 8-element output from Poseidon2 sponge.
pub type GhostHash = PaddingFreeSponge<Perm, 16, 8, 8>;

/// Compression: truncated Poseidon2 permutation for Merkle tree.
pub type GhostCompress = TruncatedPermutation<Perm, 2, 8, 16>;

/// MMCS over Val (for trace commitments).
pub type ValMmcs =
    MerkleTreeMmcs<<Val as Field>::Packing, <Val as Field>::Packing, GhostHash, GhostCompress, 8>;

/// MMCS over Challenge (for FRI).
pub type ChallengeMmcs = ExtensionMmcs<Val, Challenge, ValMmcs>;

/// DFT implementation for polynomial evaluation.
pub type Dft = Radix2DitParallel<Val>;

/// Polynomial commitment scheme: FRI over BabyBear.
pub type Pcs = TwoAdicFriPcs<Val, Dft, ValMmcs, ChallengeMmcs>;

/// Fiat-Shamir challenger.
pub type Challenger = DuplexChallenger<Val, Perm, 16, 8>;

/// Standard FRI configuration for GhostPool proofs.
pub fn default_fri_params() -> FriParameters<ChallengeMmcs> {
    let perm = default_perm();
    let hash = GhostHash::new(perm.clone());
    let compress = GhostCompress::new(perm);
    let val_mmcs = ValMmcs::new(hash, compress);
    let challenge_mmcs = ChallengeMmcs::new(val_mmcs);

    FriParameters {
        log_blowup: 1,
        log_final_poly_len: 0,
        num_queries: 100,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 16,
        mmcs: challenge_mmcs,
    }
}

/// Default Poseidon2 permutation with deterministic round constants (128-bit security).
///
/// Uses a fixed seed so prover and verifier agree on the same permutation.
pub fn default_perm() -> Perm {
    use rand::SeedableRng;
    use rand::rngs::SmallRng;
    // Fixed seed: "GHOSTPOOL" as u64 for deterministic round constants
    let mut rng = SmallRng::seed_from_u64(0x4748_4F53_5450_4F4F);
    Perm::new_from_rng_128(&mut rng)
}

/// Create a fresh challenger.
pub fn new_challenger() -> Challenger {
    Challenger::new(default_perm())
}

// -------------------------------------------------------------------------
// OpenVM multi-AIR engine (for per-chip STARK proving)
// -------------------------------------------------------------------------

/// OpenVM's BabyBear+Poseidon2 STARK config (used for multi-AIR proofs).
///
/// Uses openvm's own deterministic round constants for FRI/Fiat-Shamir
/// (internal to proof system), separate from the protocol's Poseidon2
/// (`primitives/poseidon2.rs` for nullifier/commits). They don't need to match.
pub type GhostStarkConfig =
    openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Config;

/// Type alias for the openvm engine.
pub type GhostEngine = openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Engine;

/// Type alias for AIR references in the multi-AIR engine.
pub type AirRef = openvm_stark_backend::AirRef<GhostStarkConfig>;

/// Type alias for serializable STARK proofs.
pub type GhostProof = openvm_stark_backend::proof::Proof<GhostStarkConfig>;

/// Create a STARK engine for GhostPool proofs.
///
/// Uses openvm's default BabyBear+Poseidon2 config with custom FRI params
/// tuned for GhostPool (log_blowup=3, 10 queries, 8-bit PoW).
pub fn ghost_engine() -> GhostEngine {
    use openvm_stark_sdk::config::FriParameters;
    use openvm_stark_sdk::engine::StarkFriEngine;

    GhostEngine::new(FriParameters {
        log_blowup: 3,
        log_final_poly_len: 0,
        num_queries: 10,
        commit_proof_of_work_bits: 0,
        query_proof_of_work_bits: 8,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_constructs() {
        let _params = default_fri_params();
        let _challenger = new_challenger();
    }

    #[test]
    fn ghost_engine_constructs() {
        let _engine = ghost_engine();
    }
}
