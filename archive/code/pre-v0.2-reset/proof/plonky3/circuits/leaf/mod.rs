//! Composed leaf proof circuit.
//!
//! Combines Keccak, ECDSA, MPT, Poseidon2, and non-native arithmetic chips
//! to prove the validity of a GhostPool transaction envelope (Section 7.2).
//!
//! The leaf circuit proves 7 constraints:
//! 1. Nullifier binding: ECDSA verify + `nullifier == Poseidon2(r ∥ s)`
//! 2. Ciphertext commit: `ct_commit == Poseidon2("CT_COMMIT", binding ∥ ciphertext)`
//! 3. Address derivation: `address == Keccak256(pubkey)[12:]`
//! 4. Account exists in state trie at anchor_hash (MPT/Keccak)
//! 5. Balance sufficient: `balance >= value + gas_limit * price`
//! 6. Meta commit: `meta_commit == Poseidon2("META_COMMIT", binding ∥ meta_bytes)`
//! 7. Tx commit: `tx_commit == Poseidon2("TX_COMMIT", binding ∥ ...)`

pub mod air;
pub mod public_inputs;
pub mod trace_builder;
pub mod witness;

// Re-export commonly used items for backward compatibility.
pub use witness::{
    LeafKeccakProof, LeafVerifyResult, LeafWitness, prove_leaf_keccak, verify_leaf_witness,
};

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::composer::{ChipLayout, compose_traces};
use crate::plonky3::air::util::min_trace_log_size;
use crate::plonky3::chips::ecdsa::EcdsaChip;
use crate::plonky3::chips::keccak::KeccakSpongeChip;
use crate::plonky3::chips::mpt::MptChip;
use crate::plonky3::chips::nonnative::NonNativeChip;
use crate::plonky3::chips::poseidon2::Poseidon2Chip;
use crate::plonky3::chips::range_check::RangeCheckChip;
use crate::plonky3::chips::secp256k1::Secp256k1Chip;
use crate::plonky3::config::Val;

use self::air::LEAF_TOTAL_WIDTH;

/// The composed leaf circuit.
///
/// Registers all leaf-circuit chips and provides trace composition.
pub struct LeafCircuit {
    layout: ChipLayout,
}

impl LeafCircuit {
    /// Create a new leaf circuit with the standard chip layout.
    pub fn new() -> Self {
        let mut layout = ChipLayout::new();
        layout.add_chip(&RangeCheckChip);
        layout.add_chip(&KeccakSpongeChip);
        layout.add_chip(&NonNativeChip::secp256k1_fp());
        layout.add_chip(&Secp256k1Chip);
        layout.add_chip(&EcdsaChip);
        layout.add_chip(&MptChip);
        layout.add_chip(&Poseidon2Chip);
        assert_eq!(layout.total_width(), LEAF_TOTAL_WIDTH);
        Self { layout }
    }

    /// Get the chip layout.
    pub fn layout(&self) -> &ChipLayout {
        &self.layout
    }

    /// Compose per-chip traces into a single leaf circuit trace.
    ///
    /// Each chip trace is placed at its column offset. The output trace
    /// has a power-of-two height and total width = LEAF_TOTAL_WIDTH.
    pub fn compose(
        &self,
        chip_traces: &[(&str, &RowMajorMatrix<Val>)],
        min_log_rows: usize,
    ) -> RowMajorMatrix<Val> {
        // Find the maximum required height across all chips
        let max_active = chip_traces
            .iter()
            .map(|(_, trace)| {
                use p3_matrix::Matrix;
                trace.height()
            })
            .max()
            .unwrap_or(1);

        let log_rows = min_trace_log_size(max_active, min_log_rows);
        compose_traces(&self.layout, chip_traces, log_rows)
    }
}

impl Default for LeafCircuit {
    fn default() -> Self {
        Self::new()
    }
}

/// Generate a minimal valid composed trace for testing.
///
/// Creates a trace with all-zero active rows for each chip at their offsets.
/// Used for prove/verify integration tests.
pub fn generate_empty_leaf_trace(min_log_rows: usize) -> RowMajorMatrix<Val> {
    let height = 1usize << min_log_rows;
    let values = vec![Val::ZERO; height * LEAF_TOTAL_WIDTH];
    RowMajorMatrix::new(values, LEAF_TOTAL_WIDTH)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_primitives::{B256, U256};
    use p3_matrix::Matrix;
    use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Engine;
    use openvm_stark_sdk::engine::StarkFriEngine;

    use super::*;
    use ghostpool_primitives::PurposeTag;
    use ghostpool_primitives::poseidon2::{digest_to_b256, poseidon2_hash};

    use super::air::LeafAir;
    use super::public_inputs::{
        NUM_LEAF_PUBLIC_VALUES, decode_leaf_public_values, encode_leaf_public_values,
    };
    use crate::plonky3::chips::ecdsa::EcdsaSignature;
    use crate::plonky3::chips::keccak::KeccakChip;
    use crate::plonky3::chips::nonnative::witness::{BigUint256, SECP256K1_P};
    use crate::plonky3::chips::nonnative::{SECP256K1_N, modinv_witness, mulmod};
    use crate::plonky3::chips::secp256k1::{AffinePoint, scalar_mul};

    fn leaf_air() -> LeafAir {
        LeafAir {
            modulus_limbs: BigUint256::from_u256(SECP256K1_P).limbs,
        }
    }

    #[test]
    fn circuit_layout() {
        let circuit = LeafCircuit::new();
        assert_eq!(circuit.layout().total_width(), LEAF_TOTAL_WIDTH);
        assert_eq!(circuit.layout().chip_count(), 7);
        assert!(circuit.layout().chip_offset("range_check").is_some());
        assert!(circuit.layout().chip_offset("keccak_sponge").is_some());
        assert!(circuit.layout().chip_offset("nonnative").is_some());
        assert!(circuit.layout().chip_offset("secp256k1").is_some());
        assert!(circuit.layout().chip_offset("ecdsa").is_some());
        assert!(circuit.layout().chip_offset("mpt").is_some());
        assert!(circuit.layout().chip_offset("poseidon2").is_some());
    }

    #[test]
    fn prove_verify_empty_trace() {
        let air = leaf_air();

        // All-zero trace satisfies all constraints (padding/inactive).
        let trace = generate_empty_leaf_trace(3);
        assert_eq!(trace.width(), LEAF_TOTAL_WIDTH);
        assert_eq!(trace.height(), 8);

        let pis = vec![vec![Val::ZERO; NUM_LEAF_PUBLIC_VALUES]];
        BabyBearPoseidon2Engine::run_simple_test_fast(
            vec![Arc::new(air)],
            vec![trace],
            pis,
        )
        .expect("empty leaf trace should verify");
    }

    #[test]
    fn prove_verify_with_range_check_data() {
        let air = leaf_air();

        // Create a trace with one active range check row
        let height = 8usize;
        let mut values = vec![Val::ZERO; height * LEAF_TOTAL_WIDTH];

        // Row 0: active range check for value 42
        let o = super::air::chip_offset::RANGE_CHECK;
        use crate::plonky3::chips::range_check::columns::col as rc;
        values[o + rc::VALUE] = Val::from_u32(42);
        values[o + rc::BYTE_0] = Val::from_u32(42); // 42 = 42 + 0*256 + 0*65536 + 0*2^24
        values[o + rc::BYTE_1] = Val::ZERO;
        values[o + rc::BYTE_2] = Val::ZERO;
        values[o + rc::HIGH_BITS] = Val::ZERO;
        values[o + rc::IS_ACTIVE] = Val::ONE;

        let trace = RowMajorMatrix::new(values, LEAF_TOTAL_WIDTH);
        let pis = vec![vec![Val::ZERO; NUM_LEAF_PUBLIC_VALUES]];
        BabyBearPoseidon2Engine::run_simple_test_fast(
            vec![Arc::new(air)],
            vec![trace],
            pis,
        )
        .expect("range check data should verify");
    }

    #[test]
    fn prove_verify_with_mpt_data() {
        use crate::plonky3::chips::mpt::columns::{col as mpt, node_type};
        use crate::plonky3::field::b256_to_limbs;

        let air = leaf_air();

        let height = 8usize;
        let mut values = vec![Val::ZERO; height * LEAF_TOTAL_WIDTH];

        // Row 0: active MPT leaf node (expected == computed)
        let o = super::air::chip_offset::MPT;
        let hash = B256::repeat_byte(0xAB);
        let limbs = b256_to_limbs(&hash);

        values[o + mpt::DEPTH] = Val::ZERO;
        values[o + mpt::NODE_TYPE] = Val::from_u32(node_type::LEAF);
        for i in 0..9 {
            values[o + mpt::EXPECTED_HASH_START + i] = limbs[i];
            values[o + mpt::COMPUTED_HASH_START + i] = limbs[i]; // equal
        }
        values[o + mpt::KEY_NIBBLE] = Val::from_u32(5);
        values[o + mpt::IS_TERMINAL] = Val::ONE;
        values[o + mpt::IS_ACTIVE] = Val::ONE;

        let trace = RowMajorMatrix::new(values, LEAF_TOTAL_WIDTH);
        let pis = vec![vec![Val::ZERO; NUM_LEAF_PUBLIC_VALUES]];
        BabyBearPoseidon2Engine::run_simple_test_fast(
            vec![Arc::new(air)],
            vec![trace],
            pis,
        )
        .expect("MPT data should verify");
    }

    #[test]
    fn public_inputs_roundtrip() {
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
        assert_eq!(decoded.chain_id, chain_id);
        assert_eq!(decoded.tx_commit, tx_commit);
    }

    // ---- Witness-level tests (Poseidon2-based commitments) ----

    #[test]
    fn valid_witness_passes_hash_checks() {
        let witness = make_valid_witness();
        let result = verify_leaf_witness(&witness);
        assert!(result.nullifier_valid);
        assert!(result.ciphertext_commit_valid);
        assert!(result.signature_valid);
        assert!(result.meta_commit_valid);
        assert!(result.tx_commit_valid);
        assert!(!result.account_exists, "no MPT proof provided");
    }

    #[test]
    fn wrong_nullifier_fails() {
        let mut witness = make_valid_witness();
        witness.nullifier = B256::repeat_byte(0xFF);
        assert!(!verify_leaf_witness(&witness).nullifier_valid);
    }

    #[test]
    fn wrong_ciphertext_commit_fails() {
        let mut witness = make_valid_witness();
        witness.ciphertext_commit = B256::repeat_byte(0xFF);
        assert!(!verify_leaf_witness(&witness).ciphertext_commit_valid);
    }

    #[test]
    fn wrong_signature_fails() {
        let mut witness = make_valid_witness();
        witness.nullifier_sig.s = U256::from(99999);
        assert!(!verify_leaf_witness(&witness).signature_valid);
    }

    #[test]
    fn wrong_meta_commit_fails() {
        let mut witness = make_valid_witness();
        witness.meta_commit = B256::repeat_byte(0xFF);
        assert!(!verify_leaf_witness(&witness).meta_commit_valid);
    }

    #[test]
    fn wrong_tx_commit_fails() {
        let mut witness = make_valid_witness();
        witness.tx_commit = B256::repeat_byte(0xFF);
        assert!(!verify_leaf_witness(&witness).tx_commit_valid);
    }

    #[test]
    fn keccak_proof_generation() {
        let witness = make_valid_witness();
        let proof = prove_leaf_keccak(&witness);
        // Only address derivation uses Keccak now
        assert!(proof.num_hashes >= 1);
        assert!(proof.trace_height.is_power_of_two());
    }

    /// Verify that SDK-level hash functions (hash.rs) produce outputs
    /// the circuit witness checker (witness.rs) accepts.
    ///
    /// This is the critical cross-crate consistency test: if the SDK computes
    /// commitments differently from the circuit, proofs will fail.
    #[test]
    fn sdk_and_circuit_consistency() {
        use ghostpool_primitives::{
            DomainBinding, Nullifier, PublicMeta, RefDigest, compute_ciphertext_commit,
            compute_meta_commit, compute_tx_commit,
        };

        let secret_key = U256::from(12345);
        let nonce = 1u64;
        let tx_data = b"cross crate test data".to_vec();
        let version = 1u32;
        let gas_price = U256::from(20_000_000_000u64);
        let gas_limit = 21000u64;
        let value = U256::from(1_000_000_000_000_000_000u64);
        let anchor_hash = B256::repeat_byte(0xBB);
        let ref_digest_val = B256::repeat_byte(0xCC);

        // Use DomainBinding (the SDK path)
        let domain = DomainBinding::new(1);
        let domain_prefix = domain.prefix_bytes();

        // Derive address via Keccak256(pubkey)[12..]
        let g = AffinePoint::generator();
        let pub_key = scalar_mul(secret_key, &g);
        let mut pubkey_bytes = [0u8; 64];
        pubkey_bytes[..32].copy_from_slice(&pub_key.x.to_be_bytes::<32>());
        pubkey_bytes[32..].copy_from_slice(&pub_key.y.to_be_bytes::<32>());
        let (addr_hash, _) = KeccakChip::keccak256(&pubkey_bytes);
        let mut address_b256 = [0u8; 32];
        address_b256[12..].copy_from_slice(&addr_hash[12..]);
        let address_b256 = B256::from(address_b256);

        // Nullifier derivation (same as wallet.rs)
        let mut msg_data = Vec::with_capacity(32 + 8);
        msg_data.extend_from_slice(address_b256.as_slice());
        msg_data.extend_from_slice(&nonce.to_be_bytes());
        let msg_digest = poseidon2_hash(PurposeTag::Nullifier.domain_tag(), &msg_data);
        let msg_hash = digest_to_b256(&msg_digest);

        let z = U256::from_be_bytes(msg_hash.0);
        let n = SECP256K1_N;
        let k_nonce = U256::from(98765);
        let r_point = scalar_mul(k_nonce, &g);
        let r = r_point.x % n;
        let k_inv = modinv_witness(k_nonce, n).to_u256();
        let z_plus_rd = {
            let rd = mulmod(r, secret_key, n);
            let (sum, overflow) = z.overflowing_add(rd);
            if overflow || sum >= n {
                sum.wrapping_sub(n)
            } else {
                sum
            }
        };
        let s = mulmod(k_inv, z_plus_rd, n);
        let nullifier_sig = EcdsaSignature::new(r, s);

        // Nullifier = Poseidon2(NULL_DERIVE_TAG, r || s)
        let mut rs_data = Vec::with_capacity(64);
        rs_data.extend_from_slice(&r.to_be_bytes::<32>());
        rs_data.extend_from_slice(&s.to_be_bytes::<32>());
        let null_digest = poseidon2_hash(ghostpool_primitives::NULL_DERIVE_TAG, &rs_data);
        let nullifier_b256 = digest_to_b256(&null_digest);
        let nullifier = Nullifier::from_raw(nullifier_b256);

        // --- SDK path: use compute_* functions from primitives/hash.rs ---
        let meta = PublicMeta::new(gas_price, gas_limit, version as u8);
        let sdk_ct_commit = compute_ciphertext_commit(&domain, &tx_data);
        let sdk_meta_commit = compute_meta_commit(&domain, &meta);
        let sdk_tx_commit = compute_tx_commit(
            &domain,
            &tx_data,
            &nullifier,
            &sdk_meta_commit,
            &anchor_hash,
            &RefDigest::from_raw(ref_digest_val),
        );

        // --- Circuit path: build witness and run verify_leaf_witness ---
        let witness = LeafWitness {
            secret_key,
            nonce,
            tx_data,
            nullifier_sig,
            value,
            gas_limit,
            gas_price,
            account_proof: vec![],
            domain_prefix,
            nullifier: nullifier_b256,
            ciphertext_commit: sdk_ct_commit,
            meta_commit: sdk_meta_commit,
            tx_commit: *sdk_tx_commit.as_bytes(),
            anchor_hash,
            chain_id: 1,
            protocol_hash: domain.params_hash(),
            version,
            ref_digest: ref_digest_val,
        };

        let result = verify_leaf_witness(&witness);
        assert!(result.nullifier_valid, "SDK nullifier rejected by circuit");
        assert!(
            result.ciphertext_commit_valid,
            "SDK ct_commit rejected by circuit"
        );
        assert!(result.signature_valid, "SDK signature rejected by circuit");
        assert!(
            result.meta_commit_valid,
            "SDK meta_commit rejected by circuit"
        );
        assert!(result.tx_commit_valid, "SDK tx_commit rejected by circuit");
    }

    /// Build a valid witness with Poseidon2-based commitments.
    fn make_valid_witness() -> LeafWitness {
        let secret_key = U256::from(12345);
        let nonce = 1u64;
        let tx_data = b"test transaction data".to_vec();
        let chain_id = 1u64;
        let protocol_hash = B256::repeat_byte(0xAA);
        let version = 1u32;
        let gas_price = U256::from(20_000_000_000u64);
        let gas_limit = 21000u64;
        let value = U256::from(1_000_000_000_000_000_000u64);

        // Domain binding prefix
        let domain_prefix = {
            let mut p = Vec::new();
            p.extend_from_slice(b"ghostpool");
            p.push(version as u8);
            p.extend_from_slice(&chain_id.to_be_bytes());
            p
        };

        // Derive address: Keccak256(pubkey)[12..]
        let g = AffinePoint::generator();
        let pub_key = scalar_mul(secret_key, &g);
        let mut pubkey_bytes = [0u8; 64];
        pubkey_bytes[..32].copy_from_slice(&pub_key.x.to_be_bytes::<32>());
        pubkey_bytes[32..].copy_from_slice(&pub_key.y.to_be_bytes::<32>());
        let (addr_hash, _) = KeccakChip::keccak256(&pubkey_bytes);
        let mut address_b256 = [0u8; 32];
        address_b256[12..].copy_from_slice(&addr_hash[12..]);
        let address_b256 = B256::from(address_b256);

        // Nullifier: sign(Poseidon2("NULLIFIER", address || nonce))
        let mut msg_data = Vec::with_capacity(32 + 8);
        msg_data.extend_from_slice(address_b256.as_slice());
        msg_data.extend_from_slice(&nonce.to_be_bytes());
        let msg_digest = poseidon2_hash(PurposeTag::Nullifier.domain_tag(), &msg_data);
        let msg_hash = digest_to_b256(&msg_digest);

        // ECDSA sign the message hash (manual construction like the old witness)
        let z = U256::from_be_bytes(msg_hash.0);
        let n = SECP256K1_N;
        let k_nonce = U256::from(98765);
        let r_point = scalar_mul(k_nonce, &g);
        let r = r_point.x % n;
        let k_inv = modinv_witness(k_nonce, n).to_u256();
        let z_plus_rd = {
            let rd = mulmod(r, secret_key, n);
            let (sum, overflow) = z.overflowing_add(rd);
            if overflow || sum >= n {
                sum.wrapping_sub(n)
            } else {
                sum
            }
        };
        let s = mulmod(k_inv, z_plus_rd, n);
        let nullifier_sig = EcdsaSignature::new(r, s);

        // Nullifier = Poseidon2(NULL_DERIVE_TAG, r || s)
        let null_derive_tag = ghostpool_primitives::NULL_DERIVE_TAG;
        let mut rs_data = Vec::with_capacity(64);
        rs_data.extend_from_slice(&r.to_be_bytes::<32>());
        rs_data.extend_from_slice(&s.to_be_bytes::<32>());
        let null_digest = poseidon2_hash(null_derive_tag, &rs_data);
        let nullifier = digest_to_b256(&null_digest);

        // Ciphertext commit = Poseidon2("CT_COMMIT", domain_prefix || tx_data)
        let mut ct_data = Vec::new();
        ct_data.extend_from_slice(&domain_prefix);
        ct_data.extend_from_slice(&tx_data);
        let ciphertext_commit = digest_to_b256(&poseidon2_hash(
            PurposeTag::CiphertextCommit.domain_tag(),
            &ct_data,
        ));

        // Meta commit = Poseidon2("META_COMMIT", domain_prefix || gas_price || gas_limit || version)
        // Version encoded as 1 byte (u8), matching PublicMeta::to_bytes()
        let mut meta_data = Vec::new();
        meta_data.extend_from_slice(&domain_prefix);
        meta_data.extend_from_slice(&gas_price.to_be_bytes::<32>());
        meta_data.extend_from_slice(&gas_limit.to_be_bytes());
        meta_data.push(version as u8);
        let meta_commit = digest_to_b256(&poseidon2_hash(
            PurposeTag::MetaCommit.domain_tag(),
            &meta_data,
        ));

        let anchor_hash = B256::repeat_byte(0xBB);
        let ref_digest = B256::repeat_byte(0xCC);

        // Tx commit = Poseidon2("TX_COMMIT", domain_prefix || tx_data || nullifier || meta_commit || anchor || ref_digest)
        let mut tx_data_full = Vec::new();
        tx_data_full.extend_from_slice(&domain_prefix);
        tx_data_full.extend_from_slice(&tx_data);
        tx_data_full.extend_from_slice(nullifier.as_slice());
        tx_data_full.extend_from_slice(&meta_commit.0);
        tx_data_full.extend_from_slice(&anchor_hash.0);
        tx_data_full.extend_from_slice(&ref_digest.0);
        let tx_commit = digest_to_b256(&poseidon2_hash(
            PurposeTag::TxCommit.domain_tag(),
            &tx_data_full,
        ));

        LeafWitness {
            secret_key,
            nonce,
            tx_data,
            nullifier_sig,
            value,
            gas_limit,
            gas_price,
            account_proof: vec![],
            domain_prefix,
            nullifier,
            ciphertext_commit,
            anchor_hash,
            chain_id,
            protocol_hash,
            version,
            meta_commit,
            tx_commit,
            ref_digest,
        }
    }
}
