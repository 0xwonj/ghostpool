//! Trace builder for the leaf circuit.
//!
//! Converts a `LeafWitness` into per-chip traces, ready for composition
//! via `LeafCircuit::compose()`.
//!
//! Each chip operates independently (no cross-chip LogUp buses yet).
//! The builder generates the correct requests for each chip based on
//! the leaf proof's 7 constraints.

use alloy_primitives::B256;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::Permutation;

use ghostpool_primitives::PurposeTag;
use ghostpool_primitives::poseidon2::{self, bytes_to_elements, digest_to_b256};

use crate::plonky3::config::Val;

use crate::plonky3::chips::ecdsa::trace::{EcdsaRequest, generate_ecdsa_trace};
use crate::plonky3::chips::ecdsa::witness::EcdsaWitness;
use crate::plonky3::chips::keccak::KeccakChip;
use crate::plonky3::chips::keccak::sponge_trace::{SpongeRequest, generate_sponge_trace};
use crate::plonky3::chips::mpt::trace::{MptTraceNode, generate_mpt_trace};
use crate::plonky3::chips::nonnative::trace::generate_nonnative_trace;
use crate::plonky3::chips::poseidon2::trace::{Poseidon2Request, generate_poseidon2_trace};
use crate::plonky3::chips::range_check::trace::generate_range_check_trace;
use crate::plonky3::chips::secp256k1::trace::generate_secp256k1_trace;
use crate::plonky3::chips::secp256k1::witness::{AffinePoint, scalar_mul};

use super::witness::LeafWitness;

/// Per-chip traces generated from a `LeafWitness`.
pub struct LeafChipTraces {
    pub range_check: RowMajorMatrix<Val>,
    pub keccak_sponge: RowMajorMatrix<Val>,
    pub nonnative: RowMajorMatrix<Val>,
    pub secp256k1: RowMajorMatrix<Val>,
    pub ecdsa: RowMajorMatrix<Val>,
    pub mpt: RowMajorMatrix<Val>,
    pub poseidon2: RowMajorMatrix<Val>,
}

impl LeafChipTraces {
    /// Get all traces as named tuples for `LeafCircuit::compose()`.
    pub fn as_named_traces(&self) -> Vec<(&str, &RowMajorMatrix<Val>)> {
        vec![
            ("range_check", &self.range_check),
            ("keccak_sponge", &self.keccak_sponge),
            ("nonnative", &self.nonnative),
            ("secp256k1", &self.secp256k1),
            ("ecdsa", &self.ecdsa),
            ("mpt", &self.mpt),
            ("poseidon2", &self.poseidon2),
        ]
    }
}

/// Build all chip traces from a `LeafWitness`.
///
/// Decomposes the leaf proof's 7 constraints into per-chip trace requests,
/// generates each chip trace independently, and returns them ready for
/// composition.
pub fn build_leaf_traces(witness: &LeafWitness, min_log_rows: usize) -> LeafChipTraces {
    // 1. ECDSA: nullifier signature verification
    let ecdsa_requests = build_ecdsa_requests(witness);
    let ecdsa = generate_ecdsa_trace(&ecdsa_requests, min_log_rows);

    // 2. Keccak sponge: address derivation (+ MPT node hashing)
    let sponge_requests = build_keccak_requests(witness);
    let keccak_sponge = generate_sponge_trace(&sponge_requests, min_log_rows);

    // 3. Poseidon2: all protocol-internal commitments
    let p2_requests = build_poseidon2_requests(witness);
    let poseidon2 = generate_poseidon2_trace(&p2_requests, min_log_rows);

    // 4. MPT: account inclusion proof (empty if no proof nodes)
    let mpt_nodes = build_mpt_nodes(witness);
    let mpt = generate_mpt_trace(&mpt_nodes, min_log_rows);

    // 5. Chips without direct witness data (cross-chip links deferred)
    let range_check = generate_range_check_trace(&[], min_log_rows);
    let nonnative = generate_nonnative_trace(&[], min_log_rows);
    let secp256k1 = generate_secp256k1_trace(&[], min_log_rows);

    LeafChipTraces {
        range_check,
        keccak_sponge,
        nonnative,
        secp256k1,
        ecdsa,
        mpt,
        poseidon2,
    }
}

/// Build ECDSA verification request from the nullifier signature.
fn build_ecdsa_requests(witness: &LeafWitness) -> Vec<EcdsaRequest> {
    let pub_key = scalar_mul(witness.secret_key, &AffinePoint::generator());
    if pub_key.infinity {
        return vec![];
    }

    // Derive address: Keccak256(pubkey_x || pubkey_y)[12..]
    let mut pubkey_bytes = [0u8; 64];
    pubkey_bytes[..32].copy_from_slice(&pub_key.x.to_be_bytes::<32>());
    pubkey_bytes[32..].copy_from_slice(&pub_key.y.to_be_bytes::<32>());
    let (addr_hash, _) = KeccakChip::keccak256(&pubkey_bytes);

    let mut address_b256 = [0u8; 32];
    address_b256[12..].copy_from_slice(&addr_hash[12..]);
    let address_b256 = B256::from(address_b256);

    // Message hash: Poseidon2("NULLIFIER", address || nonce)
    let mut msg_data = Vec::with_capacity(32 + 8);
    msg_data.extend_from_slice(address_b256.as_slice());
    msg_data.extend_from_slice(&witness.nonce.to_be_bytes());
    let msg_digest = poseidon2::poseidon2_hash(PurposeTag::Nullifier.domain_tag(), &msg_data);
    let msg_hash = digest_to_b256(&msg_digest);

    vec![EcdsaRequest {
        witness: EcdsaWitness {
            message_hash: msg_hash,
            signature: witness.nullifier_sig,
            public_key: pub_key,
        },
    }]
}

/// Build Keccak sponge requests for address derivation.
///
/// A 64-byte pubkey requires ceil(64 / 136) = 1 Keccak-f permutation
/// (136 = Keccak256 rate in bytes).
fn build_keccak_requests(witness: &LeafWitness) -> Vec<SpongeRequest> {
    let pub_key = scalar_mul(witness.secret_key, &AffinePoint::generator());
    if pub_key.infinity {
        return vec![];
    }

    // Address derivation: 64-byte pubkey → 1 Keccak-f call
    vec![SpongeRequest { num_perms: 1 }]
}

/// Build Poseidon2 permutation requests for all sponge hash operations.
///
/// The leaf circuit uses Poseidon2 for:
/// 1. Nullifier message hash: Poseidon2(0x01, address || nonce)
/// 2. Nullifier derivation: Poseidon2(0x10, r || s)
/// 3. Ciphertext commit: Poseidon2(0x08, domain_prefix || tx_data)
/// 4. Meta commit: Poseidon2(0x09, domain_prefix || gas_price || gas_limit || version)
/// 5. Tx commit: Poseidon2(0x02, domain_prefix || tx_data || nullifier || meta_commit || anchor || ref_digest)
fn build_poseidon2_requests(witness: &LeafWitness) -> Vec<Poseidon2Request> {
    let mut requests = Vec::new();

    // 1. Nullifier message hash
    let pub_key = scalar_mul(witness.secret_key, &AffinePoint::generator());
    if !pub_key.infinity {
        let mut pubkey_bytes = [0u8; 64];
        pubkey_bytes[..32].copy_from_slice(&pub_key.x.to_be_bytes::<32>());
        pubkey_bytes[32..].copy_from_slice(&pub_key.y.to_be_bytes::<32>());
        let (addr_hash, _) = KeccakChip::keccak256(&pubkey_bytes);
        let mut address_b256 = [0u8; 32];
        address_b256[12..].copy_from_slice(&addr_hash[12..]);

        let mut msg_data = Vec::with_capacity(32 + 8);
        msg_data.extend_from_slice(&address_b256);
        msg_data.extend_from_slice(&witness.nonce.to_be_bytes());
        sponge_requests(PurposeTag::Nullifier.domain_tag(), &msg_data, &mut requests);
    }

    // 2. Nullifier derivation: Poseidon2(NULL_DERIVE_TAG, r || s)
    let mut rs_data = Vec::with_capacity(64);
    rs_data.extend_from_slice(&witness.nullifier_sig.r.to_be_bytes::<32>());
    rs_data.extend_from_slice(&witness.nullifier_sig.s.to_be_bytes::<32>());
    sponge_requests(
        ghostpool_primitives::NULL_DERIVE_TAG,
        &rs_data,
        &mut requests,
    );

    // 3. Ciphertext commit
    let mut ct_data = Vec::new();
    ct_data.extend_from_slice(&witness.domain_prefix);
    ct_data.extend_from_slice(&witness.tx_data);
    sponge_requests(
        PurposeTag::CiphertextCommit.domain_tag(),
        &ct_data,
        &mut requests,
    );

    // 4. Meta commit
    let mut meta_data = Vec::new();
    meta_data.extend_from_slice(&witness.domain_prefix);
    meta_data.extend_from_slice(&witness.gas_price.to_be_bytes::<32>());
    meta_data.extend_from_slice(&witness.gas_limit.to_be_bytes());
    meta_data.push(witness.version as u8);
    sponge_requests(
        PurposeTag::MetaCommit.domain_tag(),
        &meta_data,
        &mut requests,
    );

    // 5. Tx commit
    let mut tx_data = Vec::new();
    tx_data.extend_from_slice(&witness.domain_prefix);
    tx_data.extend_from_slice(&witness.tx_data);
    tx_data.extend_from_slice(witness.nullifier.as_slice());
    tx_data.extend_from_slice(&witness.meta_commit.0);
    tx_data.extend_from_slice(&witness.anchor_hash.0);
    tx_data.extend_from_slice(&witness.ref_digest.0);
    sponge_requests(PurposeTag::TxCommit.domain_tag(), &tx_data, &mut requests);

    requests
}

/// Generate Poseidon2 permutation requests that replicate the sponge hash.
///
/// Mirrors the sponge logic in `ghostpool_primitives::poseidon2::poseidon2_hash_fields`:
/// 1. Init state with domain tag in capacity
/// 2. Absorb elements in chunks of 8 (rate)
/// 3. Each absorption + permutation = one Poseidon2Request
fn sponge_requests(tag: u64, data: &[u8], out: &mut Vec<Poseidon2Request>) {
    const STATE_WIDTH: usize = 16;
    const RATE: usize = 8;

    let elements = bytes_to_elements(data);
    let mut state = [Val::ZERO; STATE_WIDTH];

    // Domain separation in capacity region
    state[RATE] = Val::from_u64(tag);

    if elements.is_empty() {
        // Padding permutation for empty input
        state[0] += Val::ONE;
        out.push(Poseidon2Request { input: state });
        return;
    }

    let mut absorbed = 0;
    for chunk in elements.chunks(RATE) {
        for (i, &elem) in chunk.iter().enumerate() {
            state[i] += elem;
        }
        out.push(Poseidon2Request { input: state });
        // Compute output for next iteration's state
        let output = crate::plonky3::config::default_perm().permute(state);
        state = output;
        absorbed += chunk.len();
    }

    // Padding if input exactly filled all blocks
    if elements.len().is_multiple_of(RATE) {
        state[0] += Val::ONE;
        out.push(Poseidon2Request { input: state });
    }
    let _ = absorbed;
}

/// Build MPT trace nodes from account proof.
///
/// If the witness has no account proof nodes, returns empty (no MPT constraints).
fn build_mpt_nodes(witness: &LeafWitness) -> Vec<MptTraceNode> {
    // Account proof is a list of RLP-encoded trie nodes.
    // For now, we don't decompose raw proof nodes into MptTraceNode entries
    // because it requires full RLP parsing and hash verification.
    // This will be implemented when real Ethereum state proofs are used.
    if witness.account_proof.is_empty() {
        return vec![];
    }

    // Placeholder: each proof node becomes a trace entry with matching hashes.
    // A real implementation would walk the trie path and compute Keccak hashes.
    witness
        .account_proof
        .iter()
        .enumerate()
        .map(|(i, _node)| MptTraceNode {
            depth: i as u32,
            node_type: if i + 1 == witness.account_proof.len() {
                2 // leaf
            } else {
                0 // branch
            },
            expected_hash: witness.anchor_hash,
            computed_hash: witness.anchor_hash,
            key_nibble: 0,
            key_offset: i as u32,
            is_terminal: i + 1 == witness.account_proof.len(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U256;
    use p3_matrix::Matrix;

    use ghostpool_primitives::poseidon2::poseidon2_hash;

    use super::*;
    use crate::plonky3::chips::ecdsa::EcdsaSignature;
    use crate::plonky3::chips::nonnative::witness::{SECP256K1_N, modinv_witness, mulmod};
    use crate::plonky3::circuits::leaf::LeafCircuit;
    use crate::plonky3::circuits::leaf::air::LEAF_TOTAL_WIDTH;

    /// Create a valid leaf witness for testing.
    fn test_witness() -> LeafWitness {
        let secret_key = U256::from(12345);
        let nonce = 1u64;
        let tx_data = b"test tx data".to_vec();
        let chain_id = 1u64;
        let protocol_hash = B256::repeat_byte(0xAA);
        let version = 1u32;
        let gas_price = U256::from(20_000_000_000u64);
        let gas_limit = 21000u64;
        let value = U256::from(1_000_000_000_000_000_000u64);

        let domain_prefix = {
            let mut p = Vec::new();
            p.extend_from_slice(b"ghostpool");
            p.push(version as u8);
            p.extend_from_slice(&chain_id.to_be_bytes());
            p
        };

        // Derive address
        let g = AffinePoint::generator();
        let pub_key = scalar_mul(secret_key, &g);
        let mut pubkey_bytes = [0u8; 64];
        pubkey_bytes[..32].copy_from_slice(&pub_key.x.to_be_bytes::<32>());
        pubkey_bytes[32..].copy_from_slice(&pub_key.y.to_be_bytes::<32>());
        let (addr_hash, _) = KeccakChip::keccak256(&pubkey_bytes);
        let mut address_b256 = [0u8; 32];
        address_b256[12..].copy_from_slice(&addr_hash[12..]);
        let address_b256 = B256::from(address_b256);

        // Nullifier: ECDSA sign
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
        let nullifier = digest_to_b256(&null_digest);

        // Commitments
        let mut ct_data = Vec::new();
        ct_data.extend_from_slice(&domain_prefix);
        ct_data.extend_from_slice(&tx_data);
        let ciphertext_commit = digest_to_b256(&poseidon2_hash(
            PurposeTag::CiphertextCommit.domain_tag(),
            &ct_data,
        ));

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

    #[test]
    fn build_traces_from_witness() {
        let witness = test_witness();
        let traces = build_leaf_traces(&witness, 3);

        // All traces should have power-of-two heights
        assert!(traces.ecdsa.height().is_power_of_two());
        assert!(traces.keccak_sponge.height().is_power_of_two());
        assert!(traces.poseidon2.height().is_power_of_two());
        assert!(traces.mpt.height().is_power_of_two());
        assert!(traces.range_check.height().is_power_of_two());
        assert!(traces.nonnative.height().is_power_of_two());
        assert!(traces.secp256k1.height().is_power_of_two());
    }

    #[test]
    fn compose_traces_produces_correct_width() {
        let witness = test_witness();
        let traces = build_leaf_traces(&witness, 3);
        let circuit = LeafCircuit::new();
        let named = traces.as_named_traces();
        let composed = circuit.compose(&named, 3);

        assert_eq!(composed.width(), LEAF_TOTAL_WIDTH);
        assert!(composed.height().is_power_of_two());
    }

    #[test]
    fn poseidon2_requests_generated() {
        let witness = test_witness();
        let requests = build_poseidon2_requests(&witness);

        // At minimum: 5 hash operations, each needs at least 1 permutation
        assert!(
            requests.len() >= 5,
            "expected at least 5 Poseidon2 requests, got {}",
            requests.len()
        );
    }

    #[test]
    fn ecdsa_request_generated() {
        let witness = test_witness();
        let requests = build_ecdsa_requests(&witness);
        assert_eq!(requests.len(), 1, "should have 1 ECDSA verification");
    }
}
