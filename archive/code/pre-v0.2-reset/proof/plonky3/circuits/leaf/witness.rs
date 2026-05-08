//! Leaf proof witness verification.
//!
//! Uses Poseidon2 for protocol-internal commitments (nullifier, ct, meta, tx).
//! Uses Keccak256 only for Ethereum-specific operations (address derivation, MPT).
//!
//! The leaf circuit proves 7 constraints:
//! 1. Nullifier binding: ECDSA-signed message → `nullifier = Poseidon2(r ∥ s)`
//! 2. Ciphertext commitment: `ct_commit = Poseidon2("CT_COMMIT", binding ∥ ciphertext)`
//! 3. Address derivation: `address = Keccak256(pubkey)[12:]`
//! 4. Account (balance, nonce) is in the state trie at anchor_hash (MPT/Keccak)
//! 5. Balance sufficient: `balance >= value + gas_limit * price`
//! 6. Meta commitment: `meta_commit = Poseidon2("META_COMMIT", binding ∥ meta_bytes)`
//! 7. Tx commitment: `tx_commit = Poseidon2("TX_COMMIT", binding ∥ ...)`

use alloy_primitives::{Address, B256, U256};
use ghostpool_primitives::poseidon2::{digest_to_b256, poseidon2_hash};
use ghostpool_primitives::{NULL_DERIVE_TAG, PurposeTag};

use crate::plonky3::chips::ecdsa::{EcdsaSignature, EcdsaWitness, ecdsa_verify};
use crate::plonky3::chips::keccak::KeccakChip;
use crate::plonky3::chips::mpt::{MptVerifyResult, MptWitness, verify_mpt_proof};
use crate::plonky3::chips::secp256k1::{AffinePoint, scalar_mul};

/// Complete witness for the leaf proof circuit.
#[derive(Debug, Clone)]
pub struct LeafWitness {
    // --- Private inputs (not revealed) ---
    /// Sender's secret key (scalar on secp256k1).
    pub secret_key: U256,
    /// Transaction nonce.
    pub nonce: u64,
    /// Raw transaction data (encrypted in the envelope).
    pub tx_data: Vec<u8>,
    /// ECDSA signature (r, s) from nullifier derivation.
    pub nullifier_sig: EcdsaSignature,
    /// Transaction value (wei).
    pub value: U256,
    /// Gas limit.
    pub gas_limit: u64,
    /// Gas price (wei).
    pub gas_price: U256,
    /// MPT account proof against anchor state root.
    pub account_proof: Vec<Vec<u8>>,

    // --- Domain binding ---
    /// Domain binding prefix bytes (protocol_id || version || chain_id).
    pub domain_prefix: Vec<u8>,

    // --- Public inputs (revealed in the envelope) ---
    /// The nullifier (public).
    pub nullifier: B256,
    /// Commitment to the ciphertext (public).
    pub ciphertext_commit: B256,
    /// Anchor state root hash (public).
    pub anchor_hash: B256,
    /// Chain ID for domain separation (public).
    pub chain_id: u64,
    /// Protocol parameters hash (public).
    pub protocol_hash: B256,
    /// Protocol version (public).
    pub version: u32,
    /// Meta-commitment (public).
    pub meta_commit: B256,
    /// Transaction commitment (public).
    pub tx_commit: B256,
    /// Reference epoch digest (public).
    pub ref_digest: B256,
}

/// Result of leaf witness verification.
#[derive(Debug)]
pub struct LeafVerifyResult {
    pub nullifier_valid: bool,
    pub ciphertext_commit_valid: bool,
    pub signature_valid: bool,
    pub account_exists: bool,
    pub balance_sufficient: bool,
    pub meta_commit_valid: bool,
    pub tx_commit_valid: bool,
}

impl LeafVerifyResult {
    /// Returns true if all checks pass.
    pub fn is_valid(&self) -> bool {
        self.nullifier_valid
            && self.ciphertext_commit_valid
            && self.signature_valid
            && self.account_exists
            && self.balance_sufficient
            && self.meta_commit_valid
            && self.tx_commit_valid
    }
}

/// Verify a leaf witness (all constraint checks).
pub fn verify_leaf_witness(witness: &LeafWitness) -> LeafVerifyResult {
    // 1. Nullifier binding: verify ECDSA sig and Poseidon2(r || s)
    let (nullifier_valid, signature_valid) = check_nullifier_and_signature(witness);

    // 2. Ciphertext commitment (Poseidon2)
    let ciphertext_commit_valid = check_ciphertext_commit(witness);

    // 3-5. Address derivation + MPT account + balance
    let (account_exists, balance_sufficient) = check_account_and_balance(witness);

    // 6. Meta-commitment (Poseidon2)
    let meta_commit_valid = check_meta_commit(witness);

    // 7. Tx-commitment (Poseidon2)
    let tx_commit_valid = check_tx_commit(witness);

    LeafVerifyResult {
        nullifier_valid,
        ciphertext_commit_valid,
        signature_valid,
        account_exists,
        balance_sufficient,
        meta_commit_valid,
        tx_commit_valid,
    }
}

/// Generate a STARK proof for the Keccak operations in the leaf circuit.
///
/// With Poseidon2 migration, only address derivation and MPT use Keccak.
pub fn prove_leaf_keccak(witness: &LeafWitness) -> LeafKeccakProof {
    let mut all_inputs = Vec::new();

    // Address derivation: Keccak256(pubkey)
    let pub_key = scalar_mul(witness.secret_key, &AffinePoint::generator());
    if !pub_key.infinity {
        let mut pubkey_bytes = [0u8; 64];
        pubkey_bytes[..32].copy_from_slice(&pub_key.x.to_be_bytes::<32>());
        pubkey_bytes[32..].copy_from_slice(&pub_key.y.to_be_bytes::<32>());
        let (_, inputs) = KeccakChip::keccak256(&pubkey_bytes);
        all_inputs.extend(inputs);
    }

    let trace = KeccakChip::generate_trace(all_inputs.clone(), 3);

    LeafKeccakProof {
        num_hashes: all_inputs.len(),
        trace_height: {
            use p3_matrix::Matrix;
            trace.height()
        },
    }
}

/// Metadata about the Keccak STARK proof in the leaf circuit.
#[derive(Debug)]
pub struct LeafKeccakProof {
    /// Number of Keccak-f permutations proved.
    pub num_hashes: usize,
    /// Trace height (rows in the proof).
    pub trace_height: usize,
}

// --- Internal constraint check functions ---

/// Check nullifier binding and ECDSA signature together.
///
/// 1. Derive address from pubkey: `Keccak256(pubkey)[12:]`
/// 2. Compute message: `msg = Poseidon2("NULLIFIER", address || nonce)`
/// 3. Verify ECDSA: `verify(pubkey, msg, (r, s))`
/// 4. Check nullifier: `nullifier == Poseidon2(NULL_DERIVE_TAG, r || s)`
fn check_nullifier_and_signature(witness: &LeafWitness) -> (bool, bool) {
    // Derive public key
    let pub_key = scalar_mul(witness.secret_key, &AffinePoint::generator());
    if pub_key.infinity {
        return (false, false);
    }

    // Derive Ethereum address: Keccak256(pubkey_x || pubkey_y)[12..]
    let mut pubkey_bytes = [0u8; 64];
    pubkey_bytes[..32].copy_from_slice(&pub_key.x.to_be_bytes::<32>());
    pubkey_bytes[32..].copy_from_slice(&pub_key.y.to_be_bytes::<32>());
    let (addr_hash, _) = KeccakChip::keccak256(&pubkey_bytes);

    // Build address as B256 (12 zero bytes + 20 address bytes)
    let mut address_b256 = [0u8; 32];
    address_b256[12..].copy_from_slice(&addr_hash[12..]);
    let address_b256 = B256::from(address_b256);

    // Compute message: Poseidon2("NULLIFIER", address || nonce)
    let mut msg_data = Vec::with_capacity(32 + 8);
    msg_data.extend_from_slice(address_b256.as_slice());
    msg_data.extend_from_slice(&witness.nonce.to_be_bytes());
    let msg_digest = poseidon2_hash(PurposeTag::Nullifier.domain_tag(), &msg_data);
    let msg_hash = digest_to_b256(&msg_digest);

    // Verify ECDSA signature
    let ecdsa_witness = EcdsaWitness {
        message_hash: msg_hash,
        signature: witness.nullifier_sig,
        public_key: pub_key,
    };
    let signature_valid = ecdsa_verify(&ecdsa_witness);

    // Check nullifier = Poseidon2(NULL_DERIVE_TAG, r || s)
    let r = witness.nullifier_sig.r;
    let s = witness.nullifier_sig.s;
    let mut rs_data = Vec::with_capacity(64);
    rs_data.extend_from_slice(&r.to_be_bytes::<32>());
    rs_data.extend_from_slice(&s.to_be_bytes::<32>());
    let null_digest = poseidon2_hash(NULL_DERIVE_TAG, &rs_data);
    let expected_nullifier = digest_to_b256(&null_digest);
    let nullifier_valid = expected_nullifier == witness.nullifier;

    (nullifier_valid, signature_valid)
}

/// Check ciphertext commitment using Poseidon2.
fn check_ciphertext_commit(witness: &LeafWitness) -> bool {
    let mut data = Vec::with_capacity(witness.domain_prefix.len() + witness.tx_data.len());
    data.extend_from_slice(&witness.domain_prefix);
    data.extend_from_slice(&witness.tx_data);
    let digest = poseidon2_hash(PurposeTag::CiphertextCommit.domain_tag(), &data);
    digest_to_b256(&digest) == witness.ciphertext_commit
}

/// Check account inclusion in MPT and balance sufficiency.
fn check_account_and_balance(witness: &LeafWitness) -> (bool, bool) {
    // Derive sender address from secret key
    let pub_key = scalar_mul(witness.secret_key, &AffinePoint::generator());
    if pub_key.infinity {
        return (false, false);
    }

    let mut pubkey_bytes = [0u8; 64];
    pubkey_bytes[..32].copy_from_slice(&pub_key.x.to_be_bytes::<32>());
    pubkey_bytes[32..].copy_from_slice(&pub_key.y.to_be_bytes::<32>());
    let (addr_hash, _) = KeccakChip::keccak256(&pubkey_bytes);
    let address = Address::from_slice(&addr_hash[12..]);

    let mpt_witness = MptWitness {
        state_root: witness.anchor_hash,
        address,
        proof_nodes: witness.account_proof.clone(),
    };

    match verify_mpt_proof(&mpt_witness) {
        MptVerifyResult::AccountExists(account) => {
            let gas_cost = U256::from(witness.gas_limit)
                .checked_mul(witness.gas_price)
                .unwrap_or(U256::MAX);
            let total_cost = witness.value.checked_add(gas_cost).unwrap_or(U256::MAX);
            let balance_ok = account.balance >= total_cost;
            (true, balance_ok)
        }
        _ => (false, false),
    }
}

/// Check meta-commitment using Poseidon2.
///
/// Encodes version as 1 byte (u8), matching `PublicMeta::to_bytes()`.
fn check_meta_commit(witness: &LeafWitness) -> bool {
    let mut data = Vec::new();
    data.extend_from_slice(&witness.domain_prefix);
    data.extend_from_slice(&witness.gas_price.to_be_bytes::<32>());
    data.extend_from_slice(&witness.gas_limit.to_be_bytes());
    data.push(witness.version as u8);
    let digest = poseidon2_hash(PurposeTag::MetaCommit.domain_tag(), &data);
    digest_to_b256(&digest) == witness.meta_commit
}

/// Check tx-commitment using Poseidon2.
fn check_tx_commit(witness: &LeafWitness) -> bool {
    let mut data = Vec::new();
    data.extend_from_slice(&witness.domain_prefix);
    data.extend_from_slice(&witness.tx_data);
    data.extend_from_slice(witness.nullifier.as_slice());
    data.extend_from_slice(&witness.meta_commit.0);
    data.extend_from_slice(&witness.anchor_hash.0);
    data.extend_from_slice(&witness.ref_digest.0);
    let digest = poseidon2_hash(PurposeTag::TxCommit.domain_tag(), &data);
    digest_to_b256(&digest) == witness.tx_commit
}

// Tests for witness verification are in the parent mod.rs.
