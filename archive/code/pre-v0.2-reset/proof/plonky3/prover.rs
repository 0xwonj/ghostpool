//! Proof provers for the composed circuits.
//!
//! - `LeafProver`: validates witness constraints and generates a multi-AIR STARK proof (GP03).
//! - `DepProver`: generates a Poseidon2 Merkle membership STARK proof (GP03).

use std::sync::Arc;

use ghostpool_primitives::{DepProof, LeafProof};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::Matrix;
use openvm_stark_sdk::engine::StarkFriEngine;

use super::circuits::dep::air::DepAir;
use super::circuits::dep::public_inputs::{NUM_DEP_PUBLIC_VALUES, encode_dep_public_values};
use super::circuits::dep::trace::generate_dep_trace;
use super::circuits::dep::witness::{DepWitness, verify_dep_witness};
use super::circuits::leaf::public_inputs::{NUM_LEAF_PUBLIC_VALUES, encode_leaf_public_values};
use super::circuits::leaf::trace_builder::build_leaf_traces;
use super::circuits::leaf::{LeafWitness, verify_leaf_witness};
use super::config::{AirRef, GhostProof, Val, ghost_engine};
use super::proof_format::{ProofType, serialize_gp03_full};
use super::witness::extract_public_inputs;
use crate::plonky3::chips::ecdsa::air::EcdsaAir;
use crate::plonky3::chips::keccak::sponge_air::KeccakSpongeAir;
use crate::plonky3::chips::mpt::air::MptAir;
use crate::plonky3::chips::nonnative::air::NonNativeAir;
use crate::plonky3::chips::nonnative::witness::{BigUint256, SECP256K1_P};
use crate::plonky3::chips::poseidon2::air::Poseidon2Air;
use crate::plonky3::chips::range_check::air::RangeCheckAir;
use crate::plonky3::chips::secp256k1::air::Secp256k1Air;
use crate::traits::ProveError;

// -------------------------------------------------------------------------
// AIR helpers (shared between prover and verifier)
// -------------------------------------------------------------------------

/// Build the leaf circuit AIR list (7 per-chip AIRs).
///
/// Order must match the trace order in `LeafProver::prove()`.
pub(crate) fn leaf_airs() -> Vec<AirRef> {
    vec![
        Arc::new(RangeCheckAir),
        Arc::new(KeccakSpongeAir),
        Arc::new(NonNativeAir {
            modulus_limbs: BigUint256::from_u256(SECP256K1_P).limbs,
        }),
        Arc::new(Secp256k1Air),
        Arc::new(EcdsaAir),
        Arc::new(MptAir),
        Arc::new(Poseidon2Air),
    ]
}

/// Build the dep circuit AIR list (single AIR).
pub(crate) fn dep_airs() -> Vec<AirRef> {
    vec![Arc::new(DepAir)]
}

/// Verify a STARK proof against the given AIRs using the openvm engine.
///
/// Reconstructs the verifying key from the AIR definitions (deterministic)
/// and verifies the proof. Used by the backend verifier.
pub(crate) fn verify_stark(
    airs: Vec<AirRef>,
    proof: &GhostProof,
) -> Result<(), openvm_stark_backend::verifier::VerificationError> {
    use openvm_stark_sdk::engine::StarkEngine;

    let engine = ghost_engine();
    let mut keygen_builder = engine.keygen_builder();
    engine.set_up_keygen_builder(&mut keygen_builder, &airs);
    let pk = keygen_builder.generate_pk();
    let vk = pk.get_vk();
    engine.verify(&vk, proof)
}

// -------------------------------------------------------------------------
// Leaf Prover (GP03 format with multi-AIR STARK)
// -------------------------------------------------------------------------

/// Leaf circuit prover.
///
/// Validates witness constraints and generates a multi-AIR STARK proof
/// covering all 7 leaf chips (RangeCheck, Keccak, NonNative, Secp256k1,
/// ECDSA, MPT, Poseidon2).
pub struct LeafProver;

impl LeafProver {
    /// Generate a leaf proof from a complete witness.
    ///
    /// 1. Runs witness-level constraint checks (fast fail).
    /// 2. Builds per-chip traces.
    /// 3. Generates a multi-AIR STARK proof via openvm engine (prove + verify).
    /// 4. Serializes as GP03 with BabyBear public values.
    pub fn prove(witness: &LeafWitness) -> Result<LeafProof, ProveError> {
        // Fast-fail witness validation
        let result = verify_leaf_witness(witness);

        if !result.nullifier_valid {
            return Err(ProveError::InvalidInputs("nullifier mismatch".into()));
        }
        if !result.ciphertext_commit_valid {
            return Err(ProveError::InvalidInputs(
                "ciphertext commit mismatch".into(),
            ));
        }
        if !result.signature_valid {
            return Err(ProveError::InvalidInputs("ECDSA signature invalid".into()));
        }
        if !result.meta_commit_valid {
            return Err(ProveError::InvalidInputs("meta commit mismatch".into()));
        }
        if !result.tx_commit_valid {
            return Err(ProveError::InvalidInputs("tx commit mismatch".into()));
        }

        // Build per-chip traces
        let min_log_rows = 3;
        let chip_traces = build_leaf_traces(witness, min_log_rows);

        // Multi-AIR prove via openvm engine
        let engine = ghost_engine();
        let airs = leaf_airs();
        let traces = vec![
            chip_traces.range_check,
            chip_traces.keccak_sponge,
            chip_traces.nonnative,
            chip_traces.secp256k1,
            chip_traces.ecdsa,
            chip_traces.mpt,
            chip_traces.poseidon2,
        ];
        // Per-chip AIRs have num_public_values == 0
        let pis = vec![vec![]; 7];

        let verification_data = engine
            .run_simple_test_impl(airs, traces, pis)
            .map_err(|e| {
                ProveError::GenerationFailed(format!("multi-AIR STARK failed: {e:?}"))
            })?;

        // Serialize STARK proof via bincode
        let stark_proof_bytes =
            bincode::serialize(&verification_data.data.proof).map_err(|e| {
                ProveError::GenerationFailed(format!("STARK proof serialization failed: {e}"))
            })?;

        // Encode public values and serialize as GP03 with embedded STARK proof
        let inputs = extract_public_inputs(witness);
        let public_values = encode_leaf_public_values(
            inputs.nullifier.as_bytes(),
            &inputs.ciphertext_commit,
            &inputs.anchor_hash,
            inputs.chain_id,
            &inputs.protocol_hash,
            inputs.version as u32,
            &inputs.public_meta_commit,
            inputs.tx_commit.as_bytes(),
        );

        let data = serialize_gp03_full(ProofType::Leaf, &public_values, &stark_proof_bytes);

        Ok(LeafProof::new(data))
    }
}

/// Deserialized leaf proof components (GP03).
#[derive(Debug)]
pub struct DeserializedLeafProof {
    /// BabyBear public values (58 elements).
    pub public_values: [Val; NUM_LEAF_PUBLIC_VALUES],
    /// Serialized STARK proof (bincode). Empty for test-mode proofs.
    pub stark_proof_bytes: Vec<u8>,
}

/// Deserialize a GP03 leaf proof.
pub fn deserialize_leaf_proof(data: &[u8]) -> Result<DeserializedLeafProof, ProveError> {
    let gp03 = super::proof_format::deserialize_gp03(data)
        .map_err(|e| ProveError::InvalidInputs(e.to_string()))?;

    if gp03.proof_type != ProofType::Leaf {
        return Err(ProveError::InvalidInputs(format!(
            "expected leaf proof type, got {:?}",
            gp03.proof_type
        )));
    }

    if gp03.public_values.len() != NUM_LEAF_PUBLIC_VALUES {
        return Err(ProveError::InvalidInputs(format!(
            "expected {} public values, got {}",
            NUM_LEAF_PUBLIC_VALUES,
            gp03.public_values.len()
        )));
    }

    let mut public_values = [Val::ZERO; NUM_LEAF_PUBLIC_VALUES];
    public_values.copy_from_slice(&gp03.public_values);

    Ok(DeserializedLeafProof {
        public_values,
        stark_proof_bytes: gp03.stark_proof_bytes,
    })
}

// -------------------------------------------------------------------------
// Dep Prover (GP03 format)
// -------------------------------------------------------------------------

/// Dependency circuit prover.
///
/// Generates a STARK proof for Poseidon2 Merkle membership, proving
/// that a parent nullifier is in the epoch reference set S_epoch.
pub struct DepProver;

impl DepProver {
    /// Generate a dep proof from a Merkle membership witness.
    ///
    /// 1. Verifies the witness is valid (Merkle path reconstructs root).
    /// 2. Generates the dep circuit trace.
    /// 3. Runs STARK prove + verify via openvm engine.
    /// 4. Serializes as GP03 with public values.
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        witness: &DepWitness,
        tx_commit: &alloy_primitives::B256,
        epoch_id: u64,
        producer_id: &alloy_primitives::B256,
    ) -> Result<DepProof, ProveError> {
        // Verify witness integrity
        let result = verify_dep_witness(witness);
        if !result.membership_valid {
            return Err(ProveError::InvalidInputs(
                "Merkle membership witness invalid".into(),
            ));
        }

        let tree_depth = witness.siblings.len() as u32;

        // Generate trace
        let min_log_rows = 3;
        let trace = generate_dep_trace(witness, min_log_rows);

        // Prove via openvm engine (DepAir declares num_public_values == 30)
        let engine = ghost_engine();
        let airs = dep_airs();
        let pis = vec![vec![Val::ZERO; NUM_DEP_PUBLIC_VALUES]];

        let verification_data =
            engine
                .run_simple_test_impl(airs, vec![trace], pis)
                .map_err(|e| {
                    ProveError::GenerationFailed(format!("dep STARK failed: {e:?}"))
                })?;

        // Serialize STARK proof via bincode
        let stark_proof_bytes =
            bincode::serialize(&verification_data.data.proof).map_err(|e| {
                ProveError::GenerationFailed(format!("STARK proof serialization failed: {e}"))
            })?;

        // Encode public values and serialize as GP03 with embedded STARK proof
        let public_values =
            encode_dep_public_values(tx_commit, &witness.root, epoch_id, producer_id, tree_depth);

        let data = serialize_gp03_full(ProofType::Dep, &public_values, &stark_proof_bytes);

        Ok(DepProof::new(data))
    }
}

/// Deserialized dep proof components (GP03).
#[derive(Debug)]
pub struct DeserializedDepProof {
    /// BabyBear public values (30 elements).
    pub public_values: [Val; NUM_DEP_PUBLIC_VALUES],
    /// Serialized STARK proof (bincode). Empty for test-mode proofs.
    pub stark_proof_bytes: Vec<u8>,
}

/// Deserialize a GP03 dep proof.
pub fn deserialize_dep_proof(data: &[u8]) -> Result<DeserializedDepProof, ProveError> {
    let gp03 = super::proof_format::deserialize_gp03(data)
        .map_err(|e| ProveError::InvalidInputs(e.to_string()))?;

    if gp03.proof_type != ProofType::Dep {
        return Err(ProveError::InvalidInputs(format!(
            "expected dep proof type, got {:?}",
            gp03.proof_type
        )));
    }

    if gp03.public_values.len() != NUM_DEP_PUBLIC_VALUES {
        return Err(ProveError::InvalidInputs(format!(
            "expected {} public values, got {}",
            NUM_DEP_PUBLIC_VALUES,
            gp03.public_values.len()
        )));
    }

    let mut public_values = [Val::ZERO; NUM_DEP_PUBLIC_VALUES];
    public_values.copy_from_slice(&gp03.public_values);

    Ok(DeserializedDepProof {
        public_values,
        stark_proof_bytes: gp03.stark_proof_bytes,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use alloy_primitives::{B256, U256};
    use p3_field::PrimeCharacteristicRing;

    use super::*;
    use ghostpool_primitives::PurposeTag;
    use ghostpool_primitives::poseidon2::{digest_to_b256, poseidon2_hash};

    use crate::plonky3::chips::ecdsa::EcdsaSignature;
    use crate::plonky3::chips::keccak::KeccakChip;
    use crate::plonky3::chips::nonnative::{SECP256K1_N, modinv_witness, mulmod};
    use crate::plonky3::chips::secp256k1::{AffinePoint, scalar_mul};
    use crate::plonky3::circuits::dep::columns::DIGEST_WIDTH;
    use crate::plonky3::circuits::dep::public_inputs::decode_dep_public_values;
    use crate::plonky3::circuits::dep::witness::generate_dep_witness;

    pub(crate) fn make_provable_witness() -> LeafWitness {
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

        // ECDSA sign the message hash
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

    // -- Leaf prover tests --

    #[test]
    fn prove_valid_witness() {
        let witness = make_provable_witness();
        let proof = LeafProver::prove(&witness).unwrap();
        assert!(!proof.data.is_empty());
        // GP03 header: magic(4) + type(1) + pv_count(2) = 7
        assert!(proof.data.len() >= 7);
        assert_eq!(&proof.data[0..4], b"GP03");
        assert_eq!(proof.data[4], 0x01); // Leaf type
    }

    #[test]
    fn prove_bad_nullifier_fails() {
        let mut witness = make_provable_witness();
        witness.nullifier = B256::repeat_byte(0xFF);
        let result = LeafProver::prove(&witness);
        assert!(result.is_err());
    }

    #[test]
    fn prove_bad_signature_fails() {
        let mut witness = make_provable_witness();
        witness.nullifier_sig.s = U256::from(99999);
        let result = LeafProver::prove(&witness);
        assert!(result.is_err());
    }

    #[test]
    fn proof_serialization_roundtrip() {
        use crate::plonky3::circuits::leaf::public_inputs::decode_leaf_public_values;

        let witness = make_provable_witness();
        let proof = LeafProver::prove(&witness).unwrap();
        let deserialized = deserialize_leaf_proof(&proof.data).unwrap();
        let decoded = decode_leaf_public_values(&deserialized.public_values);

        assert_eq!(decoded.nullifier, witness.nullifier);
        assert_eq!(decoded.ciphertext_commit, witness.ciphertext_commit);
        assert_eq!(decoded.anchor_hash, witness.anchor_hash);
        assert_eq!(decoded.chain_id, witness.chain_id);
        assert_eq!(decoded.meta_commit, witness.meta_commit);
        assert_eq!(decoded.tx_commit, witness.tx_commit);
    }

    #[test]
    fn deserialize_too_short_fails() {
        let result = deserialize_leaf_proof(&[0u8; 10]);
        assert!(result.is_err());
    }

    #[test]
    fn deserialize_bad_magic_fails() {
        let mut data = vec![0u8; 176];
        data[0..4].copy_from_slice(b"XXXX");
        let result = deserialize_leaf_proof(&data);
        assert!(result.is_err());
    }

    // -- Dep prover tests --

    fn make_leaf(seed: u32) -> [Val; DIGEST_WIDTH] {
        let mut leaf = [Val::ZERO; DIGEST_WIDTH];
        leaf[0] = Val::from_u32(seed);
        leaf
    }

    #[test]
    fn dep_prove_two_leaf_tree() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let witness = generate_dep_witness(&leaves, 0).unwrap();
        let tx_commit = B256::repeat_byte(0x01);
        let producer_id = B256::repeat_byte(0x02);

        let proof = DepProver::prove(&witness, &tx_commit, 100, &producer_id).unwrap();
        assert!(!proof.data.is_empty());

        // Deserialize and check public values
        let deserialized = deserialize_dep_proof(&proof.data).unwrap();
        let decoded = decode_dep_public_values(&deserialized.public_values);

        assert_eq!(decoded.tx_commit, tx_commit);
        assert_eq!(decoded.epoch_id, 100);
        assert_eq!(decoded.producer_id, producer_id);
        assert_eq!(decoded.tree_depth, 1);
        assert_eq!(decoded.ref_digest, witness.root);
    }

    #[test]
    fn dep_prove_four_leaf_tree() {
        let leaves: Vec<_> = (0..4).map(|i| make_leaf(i + 10)).collect();
        let witness = generate_dep_witness(&leaves, 2).unwrap();
        let tx_commit = B256::repeat_byte(0xAA);
        let producer_id = B256::ZERO;

        let proof = DepProver::prove(&witness, &tx_commit, 42, &producer_id).unwrap();
        let deserialized = deserialize_dep_proof(&proof.data).unwrap();
        let decoded = decode_dep_public_values(&deserialized.public_values);

        assert_eq!(decoded.tree_depth, 2);
        assert_eq!(decoded.epoch_id, 42);
    }

    #[test]
    fn dep_prove_invalid_witness_fails() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let mut witness = generate_dep_witness(&leaves, 0).unwrap();
        witness.root = [Val::from_u32(999); DIGEST_WIDTH];

        let result = DepProver::prove(&witness, &B256::ZERO, 0, &B256::ZERO);
        assert!(result.is_err());
    }

    #[test]
    fn dep_proof_gp02_format() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let witness = generate_dep_witness(&leaves, 0).unwrap();

        let proof = DepProver::prove(&witness, &B256::ZERO, 0, &B256::ZERO).unwrap();

        // Check GP03 magic
        assert_eq!(&proof.data[0..4], b"GP03");
        // Check proof type = dep (0x02)
        assert_eq!(proof.data[4], 0x02);
    }

    #[test]
    fn dep_deserialize_wrong_type_fails() {
        let leaves = vec![make_leaf(1), make_leaf(2)];
        let witness = generate_dep_witness(&leaves, 0).unwrap();

        let proof = DepProver::prove(&witness, &B256::ZERO, 0, &B256::ZERO).unwrap();
        let mut data: Vec<u8> = proof.data.to_vec();
        data[4] = 0x01; // Change to leaf type
        let result = deserialize_dep_proof(&data);
        assert!(result.is_err());
    }
}
