use alloy_consensus::{SignableTransaction, TxEip1559, crypto::secp256k1::sign_message};
use alloy_eips::{Encodable2718, eip2930::AccessList};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address, keccak256};
use alloy_trie::{EMPTY_ROOT_HASH, HashBuilder, Nibbles, TrieAccount, proof::ProofRetainer};
use ghostpool_commitments::{
    CiphertextCommitmentInput, CommitmentSuite, Keccak256WireV1, TxCommitInput,
};
use ghostpool_crypto::{
    NullifierH2cSuite, Rfc9380Secp256k1Sha256V1, SigningScalar, SlotId, derive_gamma,
};
use ghostpool_primitives::{
    AdmissionDomainId, CanonicalEncode, EncryptionBindingSuiteId, EncryptionHeader, LeafProof,
    LeafPublicInputs, ProtocolBinding, PublicMeta, encode_bytes, encode_u8, encode_u64,
    encode_u256,
};
use ghostpool_proof_types::{ProofBackendKind, ProofMode};
use ghostpool_statement::{
    AccountProofWitness, EncryptionBindingWitness, LeafWitness, NullifierWitness, StatementConfig,
};
use ghostpool_verifier::{LeafVerifier, VerifyError};

use super::witness_codec::{decode_native_witness, encode_native_witness};
use super::*;

const FIXTURE_ENCRYPTION_SCHEME_ID: u16 = u16::MAX;
const FIXTURE_ENCRYPTION_SCHEME_WITNESS: &[u8] =
    b"ghostpool/insecure-fixture-encryption-witness/v1";
const DOMAIN_FIXTURE_ENCRYPTION_BINDING: &[u8] =
    b"ghostpool/insecure-fixture-encryption-binding/v1";

fn secret() -> SigningScalar {
    SigningScalar::from_bytes([7u8; 32]).unwrap()
}

fn test_tx() -> TxEip1559 {
    TxEip1559 {
        chain_id: 31337,
        nonce: 7,
        gas_limit: 50_000,
        max_fee_per_gas: 100,
        max_priority_fee_per_gas: 2,
        to: TxKind::Call(address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6")),
        value: U256::from(10),
        access_list: AccessList::default(),
        input: Bytes::from(vec![0, 1, 2, 0]),
    }
}

fn sign_tx(tx: TxEip1559, secret: &SigningScalar) -> Bytes {
    let signature =
        sign_message(B256::from(*secret.to_bytes()), tx.signature_hash()).expect("sign tx");
    tx.into_signed(signature).encoded_2718().into()
}

fn fixture_encryption_ciphertext(
    header: &EncryptionHeader,
    payload: &[u8],
    scheme_witness: &[u8],
) -> Bytes {
    let mut input = Vec::new();
    input.extend_from_slice(DOMAIN_FIXTURE_ENCRYPTION_BINDING);
    header.encode(&mut input);
    encode_bytes(&mut input, payload);
    encode_bytes(&mut input, scheme_witness);
    Bytes::from(keccak256(input).to_vec())
}

fn account_proof(
    sender: Address,
    nonce: u64,
    balance: U256,
    code_hash: B256,
) -> (B256, AccountProofWitness) {
    let key = Nibbles::unpack(alloy_primitives::keccak256(sender));
    let account = TrieAccount {
        nonce,
        balance,
        storage_root: EMPTY_ROOT_HASH,
        code_hash,
    };
    let account_rlp = alloy_rlp::encode(account).to_vec();
    let retainer = ProofRetainer::from_iter([key]);
    let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
    hash_builder.add_leaf(key, &account_rlp);
    let root = hash_builder.root();
    let proof_nodes = hash_builder
        .take_proof_nodes()
        .into_nodes_sorted()
        .into_iter()
        .map(|(_, node)| node)
        .collect();

    (
        root,
        AccountProofWitness {
            account_rlp: Some(account_rlp),
            proof_nodes,
        },
    )
}

fn valid_case() -> (NativeReferenceVerifier, LeafWitness, LeafPublicInputs) {
    let secret = secret();
    let tx = test_tx();
    let signed_tx = sign_tx(tx.clone(), &secret);
    let sender = secret.ethereum_address();
    let (state_root, account_proof) = account_proof(
        sender,
        tx.nonce,
        U256::from(1_000_000_000u64),
        alloy_trie::KECCAK_EMPTY,
    );
    let admission_domain_id = AdmissionDomainId::default();
    let chain_id = tx.chain_id;
    let protocol_version = 1;
    let base_binding = ProtocolBinding {
        admission_domain_id,
        encryption_binding_suite_id: EncryptionBindingSuiteId::insecure_fixture_test_only_v1(),
        ..ProtocolBinding::default()
    };
    let verifier = NativeReferenceVerifier::new(StatementConfig {
        admission_domain_id,
        chain_id,
        protocol_version,
        protocol_binding: base_binding,
        allow_insecure_fixture_encryption_binding: true,
        limits: ghostpool_statement::StatementLimits::default(),
    })
    .unwrap();
    let (anchor, anchor_header_rlp) =
        ghostpool_statement::test_utils::anchor_with_header(100, state_root, 10);
    let public_meta = PublicMeta::new(
        tx.gas_limit,
        U256::from(tx.max_fee_per_gas),
        U256::from(tx.max_priority_fee_per_gas),
    );
    let commitment_suite = Keccak256WireV1;
    let h2c_suite = Rfc9380Secp256k1Sha256V1;
    let payload_commitment =
        commitment_suite.payload_commitment(chain_id, protocol_version, &signed_tx);
    let public_meta_commitment = commitment_suite.public_meta_commitment(&public_meta);
    let slot = SlotId {
        admission_domain_id,
        chain_id,
        protocol_version,
        address: sender,
        nonce: tx.nonce,
    };
    let base = h2c_suite.hash_slot_to_base(&slot).unwrap();
    let gamma = derive_gamma(&secret, &base);
    let gamma_sec1 = gamma.to_compressed_sec1();
    let nullifier = commitment_suite.nullifier_index_from_sec1_gamma(gamma_sec1.as_bytes());
    let encryption_header = EncryptionHeader::new(
        FIXTURE_ENCRYPTION_SCHEME_ID,
        B256::repeat_byte(0xE1),
        vec![0x01, 0x02],
        vec![0x03, 0x04, 0x05],
    );
    let scheme_witness = Bytes::from_static(FIXTURE_ENCRYPTION_SCHEME_WITNESS);
    let ciphertext = fixture_encryption_ciphertext(&encryption_header, &signed_tx, &scheme_witness);
    let ciphertext_commitment = commitment_suite.ciphertext_commitment(CiphertextCommitmentInput {
        chain_id,
        protocol_version,
        encryption_header: &encryption_header,
        anchor: &anchor,
        public_meta_commitment,
        nullifier,
        payload_commitment,
        ciphertext: &ciphertext,
    });
    let protocol_hash = verifier.protocol_hash().unwrap();
    let tx_commit = commitment_suite.tx_commit(TxCommitInput {
        chain_id,
        protocol_version,
        protocol_hash,
        payload_commitment,
        ciphertext_commitment,
        nullifier,
        public_meta_commitment,
        anchor: &anchor,
    });
    let inputs = LeafPublicInputs::new(
        nullifier,
        payload_commitment,
        ciphertext_commitment,
        public_meta_commitment,
        tx_commit,
        anchor,
        chain_id,
        protocol_hash,
        protocol_version,
    );
    let witness = LeafWitness {
        signed_eip1559_tx: signed_tx.clone(),
        public_meta,
        account_proof,
        anchor_header_rlp,
        nullifier_witness: NullifierWitness {
            signing_scalar: secret,
        },
        encryption_binding: EncryptionBindingWitness {
            encryption_header,
            ciphertext,
            scheme_witness,
        },
    };

    (verifier, witness, inputs)
}

fn encode_old_payload_opening_witness(witness: &LeafWitness) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(NATIVE_WITNESS_DOMAIN);
    encode_bytes(&mut out, &witness.signed_eip1559_tx);
    encode_u64(&mut out, witness.public_meta.gas_limit);
    encode_u256(&mut out, witness.public_meta.max_fee_per_gas);
    encode_u256(&mut out, witness.public_meta.max_priority_fee_per_gas);
    match &witness.account_proof.account_rlp {
        Some(account_rlp) => {
            encode_u8(&mut out, 1);
            encode_bytes(&mut out, account_rlp);
        }
        None => encode_u8(&mut out, 0),
    }
    encode_u64(&mut out, witness.account_proof.proof_nodes.len() as u64);
    for node in &witness.account_proof.proof_nodes {
        encode_bytes(&mut out, node);
    }
    out.extend_from_slice(witness.nullifier_witness.signing_scalar.to_bytes().as_ref());
    encode_bytes(&mut out, &witness.signed_eip1559_tx);
    out
}

#[test]
fn native_manifest_is_reference_only() {
    let (verifier, _, _) = valid_case();
    let manifest = verifier.manifest();
    assert_eq!(manifest.backend_kind, ProofBackendKind::Native);
    assert_eq!(manifest.proof_mode, ProofMode::NativeReference);
    assert!(!manifest.security.zero_knowledge);
    assert!(manifest.security.private_witness_to_validator);
    assert!(!manifest.security.admission_eligible);
}

#[tokio::test]
async fn native_verifier_accepts_valid_statement() {
    let (verifier, witness, inputs) = valid_case();
    let proof = LeafProof::new(encode_native_witness(&witness));

    let report = verifier.verify(&proof, &inputs).await.unwrap();

    assert_eq!(report.backend_kind, ProofBackendKind::Native);
    assert_eq!(report.protocol_hash, verifier.protocol_hash().unwrap());
    assert!(!report.privacy_profile.zero_knowledge);
}

#[tokio::test]
async fn native_verifier_rejects_tampered_witness() {
    let (verifier, mut witness, inputs) = valid_case();
    witness.public_meta.gas_limit += 1;
    let proof = LeafProof::new(encode_native_witness(&witness));

    let err = verifier.verify(&proof, &inputs).await.unwrap_err();

    assert!(matches!(err, VerifyError::GuestRejectedStatement(_)));
}

#[tokio::test]
async fn native_verifier_rejects_protocol_hash_mismatch() {
    let (verifier, witness, mut inputs) = valid_case();
    inputs.protocol_hash = ghostpool_primitives::ProtocolHash::from_raw(B256::repeat_byte(0x11));
    let proof = LeafProof::new(encode_native_witness(&witness));

    let err = verifier.verify(&proof, &inputs).await.unwrap_err();

    assert!(matches!(err, VerifyError::ProtocolHashMismatch { .. }));
}

#[test]
fn native_witness_codec_round_trips_encryption_binding() {
    let (verifier, witness, _) = valid_case();
    let encoded = encode_native_witness(&witness);
    let decoded = decode_native_witness(&encoded, verifier.limits).unwrap();

    assert_eq!(decoded.signed_eip1559_tx, witness.signed_eip1559_tx);
    assert_eq!(decoded.public_meta, witness.public_meta);
    assert_eq!(decoded.account_proof, witness.account_proof);
    assert_eq!(decoded.encryption_binding, witness.encryption_binding);
    assert_eq!(
        *decoded.nullifier_witness.signing_scalar.to_bytes(),
        *witness.nullifier_witness.signing_scalar.to_bytes()
    );
}

#[test]
fn old_payload_opening_witness_encoding_is_not_supported() {
    let (verifier, witness, _) = valid_case();
    let old = encode_old_payload_opening_witness(&witness);

    let Err(err) = decode_native_witness(&old, verifier.limits) else {
        panic!("old native payload-opening witness encoding unexpectedly decoded");
    };

    assert!(matches!(err, VerifyError::MalformedProof(_)));
}

#[tokio::test]
async fn native_verifier_rejects_huge_node_count_before_allocation() {
    let (verifier, _, inputs) = valid_case();
    let mut proof = Vec::new();
    proof.extend_from_slice(NATIVE_WITNESS_DOMAIN);
    encode_bytes(&mut proof, &[]);
    proof.extend_from_slice(&[0u8; 72]);
    proof.push(0);
    proof.extend_from_slice(&u64::MAX.to_be_bytes());

    let err = verifier
        .verify(&LeafProof::new(proof), &inputs)
        .await
        .unwrap_err();

    assert!(matches!(err, VerifyError::MalformedProof(_)));
}

#[tokio::test]
async fn native_verifier_rejects_truncated_proof() {
    let (verifier, _, inputs) = valid_case();
    let err = verifier
        .verify(&LeafProof::new(NATIVE_WITNESS_DOMAIN.to_vec()), &inputs)
        .await
        .unwrap_err();

    assert!(matches!(err, VerifyError::MalformedProof(_)));
}
