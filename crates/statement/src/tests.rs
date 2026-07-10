use alloy_consensus::{SignableTransaction, TxEip1559, crypto::secp256k1::sign_message};
use alloy_eips::{Encodable2718, eip2930::AccessList};
use alloy_primitives::{Address, B256, Bytes, Signature, TxKind, U256, address, b256, uint};
use alloy_trie::{EMPTY_ROOT_HASH, HashBuilder, KECCAK_EMPTY, TrieAccount, proof::ProofRetainer};
use ghostpool_commitments::{
    CiphertextCommitmentInput, CommitmentSuite, Keccak256WireV1, TxCommitInput,
};
use ghostpool_crypto::{
    ECIES_NONCE_LEN, NullifierH2cSuite, Rfc9380Secp256k1Sha256V1,
    SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID, SigningScalar, SlotId, derive_gamma,
    ecies_encrypt, ecies_key_provider_id, ecies_transcript,
};
use ghostpool_primitives::{
    AdmissionDomainId, CiphertextCommitment, CommitmentSuiteId, EncryptionBindingContext,
    EncryptionBindingSuiteId, EncryptionHeader, LeafPublicInputs, NullifierH2cSuiteId,
    NullifierIndex, PayloadCommitment, ProtocolBinding, ProtocolHash, PublicMeta,
    PublicMetaCommitment, TxCommit,
};

use crate::account::ethereum_account_trie_key;

use super::*;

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

fn sign_tx_with_signature(tx: TxEip1559, signature: Signature) -> Bytes {
    tx.into_signed(signature).encoded_2718().into()
}

fn account_proof(
    sender: Address,
    nonce: u64,
    balance: U256,
    code_hash: B256,
) -> (B256, AccountProofWitness) {
    let key = ethereum_account_trie_key(sender);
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

fn account_proof_with_raw(sender: Address, account_rlp: Vec<u8>) -> (B256, AccountProofWitness) {
    let key = ethereum_account_trie_key(sender);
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

struct StatementCase {
    secret: SigningScalar,
    tx: TxEip1559,
    account_nonce: u64,
    account_balance: U256,
    account_code_hash: B256,
    anchor_base_fee_per_gas: U256,
    /// Override the anchor/header state root away from the account-trie root.
    state_root_override: Option<B256>,
    admission_domain_id: AdmissionDomainId,
    chain_id: u64,
    protocol_version: u8,
    protocol_binding: ProtocolBinding,
}

impl StatementCase {
    fn new() -> Self {
        let tx = test_tx();
        let protocol_binding = ProtocolBinding {
            encryption_binding_suite_id: EncryptionBindingSuiteId::insecure_fixture_test_only_v1(),
            ..ProtocolBinding::default()
        };
        Self {
            secret: secret(),
            account_nonce: tx.nonce,
            tx,
            account_balance: U256::from(1_000_000_000u64),
            account_code_hash: KECCAK_EMPTY,
            anchor_base_fee_per_gas: U256::from(10),
            state_root_override: None,
            admission_domain_id: AdmissionDomainId::default(),
            chain_id: 31337,
            protocol_version: 1,
            protocol_binding,
        }
    }

    fn build(&self) -> (NativeChecker, LeafWitness, LeafPublicInputs) {
        let signed_tx = sign_tx(self.tx.clone(), &self.secret);
        let sender = self.secret.ethereum_address();
        let (state_root, account_proof) = account_proof(
            sender,
            self.account_nonce,
            self.account_balance,
            self.account_code_hash,
        );
        let (anchor, anchor_header_rlp) = crate::test_utils::anchor_with_header(
            100,
            self.state_root_override.unwrap_or(state_root),
            self.anchor_base_fee_per_gas.to::<u64>(),
        );
        let public_meta = PublicMeta::new(
            self.tx.gas_limit,
            U256::from(self.tx.max_fee_per_gas),
            U256::from(self.tx.max_priority_fee_per_gas),
        );
        let commitment_suite = Keccak256WireV1;
        let h2c_suite = Rfc9380Secp256k1Sha256V1;
        let payload_commitment =
            commitment_suite.payload_commitment(self.chain_id, self.protocol_version, &signed_tx);
        let public_meta_commitment = commitment_suite.public_meta_commitment(&public_meta);
        let slot = SlotId {
            admission_domain_id: self.admission_domain_id,
            chain_id: self.chain_id,
            protocol_version: self.protocol_version,
            address: sender,
            nonce: self.tx.nonce,
        };
        let base = h2c_suite.hash_slot_to_base(&slot).unwrap();
        let gamma = derive_gamma(&self.secret, &base);
        let gamma_sec1 = gamma.to_compressed_sec1();
        let nullifier = commitment_suite.nullifier_index_from_sec1_gamma(gamma_sec1.as_bytes());
        let (
            encryption_header,
            scheme_witness,
            ciphertext,
            allow_insecure_fixture_encryption_binding,
        ) = if self
            .protocol_binding
            .encryption_binding_suite_id
            .is_secp256k1_ecies_chacha20poly1305_sha256_v1()
        {
            let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
            let ephemeral = SigningScalar::from_bytes([9u8; 32]).unwrap();
            let nonce = [5u8; ECIES_NONCE_LEN];
            let transcript = ecies_transcript(recipient, &ephemeral, nonce);
            let encryption_header = EncryptionHeader::new(
                SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
                ecies_key_provider_id(&recipient),
                Bytes::from_static(b"statement-test-epoch-1"),
                transcript.encode(),
            );
            let ciphertext = ecies_encrypt(
                EncryptionBindingContext {
                    chain_id: self.chain_id,
                    protocol_version: self.protocol_version,
                    encryption_header: &encryption_header,
                    anchor: &anchor,
                    public_meta_commitment,
                    nullifier,
                    payload_commitment,
                },
                &signed_tx,
                recipient,
                &ephemeral,
                nonce,
            )
            .unwrap();
            let ciphertext = Bytes::from(ciphertext.to_vec());
            (
                encryption_header,
                Bytes::from(ephemeral.to_bytes().to_vec()),
                ciphertext,
                false,
            )
        } else {
            let encryption_header = EncryptionHeader::new(
                crate::native::FIXTURE_ENCRYPTION_SCHEME_ID,
                B256::repeat_byte(0xE1),
                vec![0x01, 0x02],
                vec![0x03, 0x04, 0x05],
            );
            let scheme_witness =
                Bytes::from_static(crate::native::FIXTURE_ENCRYPTION_SCHEME_WITNESS);
            let ciphertext = crate::native::fixture_encryption_ciphertext(
                &encryption_header,
                &signed_tx,
                &scheme_witness,
            );
            (encryption_header, scheme_witness, ciphertext, true)
        };
        let ciphertext_commitment =
            commitment_suite.ciphertext_commitment(CiphertextCommitmentInput {
                chain_id: self.chain_id,
                protocol_version: self.protocol_version,
                encryption_header: &encryption_header,
                anchor: &anchor,
                public_meta_commitment,
                nullifier,
                payload_commitment,
                ciphertext: &ciphertext,
            });
        let protocol_hash = commitment_suite.protocol_hash(&self.protocol_binding);
        let tx_commit = commitment_suite.tx_commit(TxCommitInput {
            chain_id: self.chain_id,
            protocol_version: self.protocol_version,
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
            self.chain_id,
            protocol_hash,
            self.protocol_version,
        );
        let checker = NativeChecker::new(StatementConfig {
            admission_domain_id: self.admission_domain_id,
            chain_id: self.chain_id,
            protocol_version: self.protocol_version,
            protocol_binding: self.protocol_binding.clone(),
            allow_insecure_fixture_encryption_binding,
            limits: StatementLimits::default(),
        });
        let witness = LeafWitness {
            signed_eip1559_tx: signed_tx.clone(),
            public_meta,
            account_proof,
            anchor_header_rlp,
            nullifier_witness: NullifierWitness {
                signing_scalar: self.secret.clone(),
            },
            encryption_binding: EncryptionBindingWitness {
                encryption_header,
                ciphertext,
                scheme_witness,
            },
        };

        (checker, witness, inputs)
    }
}

fn valid_case() -> (NativeChecker, LeafWitness, LeafPublicInputs) {
    StatementCase::new().build()
}

fn production_case() -> (NativeChecker, LeafWitness, LeafPublicInputs) {
    let mut case = StatementCase::new();
    case.protocol_binding.encryption_binding_suite_id =
        EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1();
    case.build()
}

#[test]
fn valid_statement_checks() {
    let (checker, witness, inputs) = valid_case();
    let report = checker.check(&witness, &inputs).unwrap();
    assert_eq!(report.intrinsic_gas, 21_000 + 8 + 32);
}

#[test]
fn production_ecies_encryption_binding_checks_without_fixture_gate() {
    let (checker, witness, inputs) = production_case();
    assert!(!checker.config.allow_insecure_fixture_encryption_binding);

    let report = checker.check(&witness, &inputs).unwrap();
    assert_eq!(report.intrinsic_gas, 21_000 + 8 + 32);
}

#[test]
fn non_eip1559_transaction_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    let mut tx = witness.signed_eip1559_tx.to_vec();
    tx[0] = 0x01;
    witness.signed_eip1559_tx = tx.into();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::NonEip1559Transaction
    );
}

#[test]
fn invalid_transaction_encoding_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    witness.signed_eip1559_tx = Bytes::from_static(&[0x02, 0x80]);

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::InvalidTransactionEncoding
    );
}

#[test]
fn trailing_transaction_bytes_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    let mut tx = witness.signed_eip1559_tx.to_vec();
    tx.push(0);
    witness.signed_eip1559_tx = tx.into();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::TrailingTransactionBytes
    );
}

#[test]
fn metadata_mismatch_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    witness.public_meta.gas_limit += 1;
    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::PublicMetadataMismatch
    );
}

#[test]
fn protocol_hash_mismatch_rejected() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.protocol_hash = ProtocolHash::from_raw(b256!(
        "1111111111111111111111111111111111111111111111111111111111111111"
    ));
    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::ProtocolBindingMismatch
    );
}

#[test]
fn protocol_binding_domain_mismatch_rejected() {
    let (mut checker, witness, inputs) = valid_case();
    checker.config.admission_domain_id = AdmissionDomainId::from_raw(B256::repeat_byte(0xA1));
    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::ProtocolBindingMismatch
    );
}

#[test]
fn unsupported_commitment_suite_is_typed() {
    let mut case = StatementCase::new();
    case.protocol_binding.commitment_suite_id =
        CommitmentSuiteId::from_bytes(Bytes::from_static(b"unsupported-commitment-suite/v1"));
    let (checker, witness, inputs) = case.build();

    assert!(matches!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::Commitment(_)
    ));
}

#[test]
fn unsupported_nullifier_h2c_suite_is_typed() {
    let mut case = StatementCase::new();
    case.protocol_binding.nullifier_h2c_suite_id =
        NullifierH2cSuiteId::from_bytes(Bytes::from_static(b"unsupported-h2c-suite/v1"));
    let (checker, witness, inputs) = case.build();

    assert!(matches!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::Crypto(_)
    ));
}

#[test]
fn chain_id_mismatch_rejected() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.chain_id = 1;

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::ChainIdMismatch
    );
}

#[test]
fn signed_tx_limit_rejected() {
    let (mut checker, witness, inputs) = valid_case();
    checker.config.limits.max_signed_tx_bytes = witness.signed_eip1559_tx.len() - 1;

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::LimitExceeded("signed_eip1559_tx")
    );
}

#[test]
fn nonce_mismatch_rejected() {
    let mut case = StatementCase::new();
    case.account_nonce = 99;
    let (checker, witness, inputs) = case.build();
    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::NonceMismatch
    );
}

#[test]
fn nonce_limit_rejected() {
    let mut case = StatementCase::new();
    case.tx.nonce = u64::MAX;
    case.account_nonce = u64::MAX;
    let (checker, witness, inputs) = case.build();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::NonceLimitExceeded
    );
}

#[test]
fn invalid_signature_scalar_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    witness.signed_eip1559_tx = sign_tx_with_signature(
        test_tx(),
        Signature::new(U256::ZERO, U256::from(1u64), false),
    );

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::InvalidSignatureScalar
    );
}

#[test]
fn high_s_signature_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    let high_s = uint!(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141_U256)
        - U256::from(1u64);
    witness.signed_eip1559_tx =
        sign_tx_with_signature(test_tx(), Signature::new(U256::from(1u64), high_s, false));

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::HighSSignature
    );
}

#[test]
fn signature_recovery_failure_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    let r = uint!(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364140_U256);
    witness.signed_eip1559_tx =
        sign_tx_with_signature(test_tx(), Signature::new(r, U256::from(1u64), false));

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::SignatureRecoveryFailed
    );
}

#[test]
fn sender_secret_mismatch_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes[31] = 11;
    witness.nullifier_witness.signing_scalar = SigningScalar::from_bytes(scalar_bytes).unwrap();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::SenderAddressMismatch
    );
}

#[test]
fn invalid_account_proof_rejected() {
    // Header and anchor agree on a state root that is NOT the account-trie
    // root, so the header binding passes and the account proof fails.
    let mut case = StatementCase::new();
    case.state_root_override = Some(B256::repeat_byte(0x44));
    let (checker, witness, inputs) = case.build();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::AccountProofInvalid
    );
}

#[test]
fn anchor_state_root_mismatch_rejected_by_header_binding() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.anchor.state_root = B256::repeat_byte(0x44);

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::AnchorStateRootMismatch
    );
}

#[test]
fn anchor_block_number_mismatch_rejected_by_header_binding() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.anchor.block_number += 1;

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::AnchorBlockNumberMismatch
    );
}

#[test]
fn anchor_base_fee_mismatch_rejected_by_header_binding() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.anchor.base_fee_per_gas += U256::from(1);

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::AnchorBaseFeeMismatch
    );
}

#[test]
fn anchor_header_without_base_fee_rejected() {
    let (checker, mut witness, mut inputs) = valid_case();
    let header = alloy_consensus::Header {
        number: inputs.anchor.block_number,
        state_root: inputs.anchor.state_root,
        base_fee_per_gas: None,
        ..Default::default()
    };
    inputs.anchor.block_hash = header.hash_slow();
    witness.anchor_header_rlp = Bytes::from(alloy_rlp::encode(&header));

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::AnchorBaseFeeMissing
    );
}

#[test]
fn non_header_bytes_with_matching_hash_rejected() {
    let (checker, mut witness, mut inputs) = valid_case();
    let garbage = Bytes::from_static(b"not a header");
    inputs.anchor.block_hash = alloy_primitives::keccak256(&garbage);
    witness.anchor_header_rlp = garbage;

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::AnchorHeaderRlpInvalid
    );
}

#[test]
fn anchor_header_with_trailing_bytes_rejected() {
    let (checker, mut witness, mut inputs) = valid_case();
    let mut padded = witness.anchor_header_rlp.to_vec();
    padded.push(0x00);
    inputs.anchor.block_hash = alloy_primitives::keccak256(&padded);
    witness.anchor_header_rlp = padded.into();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::AnchorHeaderRlpInvalid
    );
}

#[test]
fn oversized_anchor_header_rejected() {
    let (mut checker, witness, inputs) = valid_case();
    checker.config.limits.max_anchor_header_bytes = witness.anchor_header_rlp.len() - 1;

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::LimitExceeded("anchor_header_rlp")
    );
}

#[test]
fn invalid_account_rlp_rejected() {
    // Rebuild the case so anchor and header both carry the raw-proof root.
    let mut case = StatementCase::new();
    let sender = case.secret.ethereum_address();
    let (state_root, account_proof) = account_proof_with_raw(sender, vec![0xFF]);
    case.state_root_override = Some(state_root);
    let (checker, mut witness, inputs) = case.build();
    witness.account_proof = account_proof;

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::AccountRlpInvalid
    );
}

#[test]
fn contract_creation_rejected() {
    let mut case = StatementCase::new();
    case.tx.to = TxKind::Create;
    let (checker, witness, inputs) = case.build();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::ContractCreationUnsupported
    );
}

#[test]
fn sender_code_hash_rejected() {
    let mut case = StatementCase::new();
    case.account_code_hash = B256::repeat_byte(0x99);
    let (checker, witness, inputs) = case.build();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::SenderHasCode
    );
}

#[test]
fn base_fee_failure_rejected() {
    let mut case = StatementCase::new();
    case.anchor_base_fee_per_gas = U256::from(101);
    let (checker, witness, inputs) = case.build();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::FeeCapBelowBaseFee
    );
}

#[test]
fn fee_cap_below_tip_cap_rejected() {
    let mut case = StatementCase::new();
    case.tx.max_fee_per_gas = 1;
    case.tx.max_priority_fee_per_gas = 2;
    let (checker, witness, inputs) = case.build();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::FeeCapBelowTipCap
    );
}

#[test]
fn cost_overflow_rejected() {
    let mut case = StatementCase::new();
    case.tx.value = U256::MAX;
    let (checker, witness, inputs) = case.build();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::CostOverflow
    );
}

#[test]
fn insufficient_balance_rejected() {
    let mut case = StatementCase::new();
    case.account_balance = U256::from(1);
    let (checker, witness, inputs) = case.build();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::InsufficientBalance
    );
}

#[test]
fn below_intrinsic_gas_rejected() {
    let mut case = StatementCase::new();
    case.tx.gas_limit = 21_039;
    let (checker, witness, inputs) = case.build();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::IntrinsicGasTooLow
    );
}

#[test]
fn payload_commitment_mismatch_rejected() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.payload_commitment = PayloadCommitment::from_raw(B256::repeat_byte(0xDE));

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::PayloadCommitmentMismatch
    );
}

#[test]
fn public_meta_commitment_mismatch_rejected() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.public_meta_commitment = PublicMetaCommitment::from_raw(B256::repeat_byte(0xAB));
    let suite = Keccak256WireV1;
    inputs.ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
        chain_id: inputs.chain_id,
        protocol_version: inputs.protocol_version,
        encryption_header: &witness.encryption_binding.encryption_header,
        anchor: &inputs.anchor,
        public_meta_commitment: inputs.public_meta_commitment,
        nullifier: inputs.nullifier,
        payload_commitment: inputs.payload_commitment,
        ciphertext: &witness.encryption_binding.ciphertext,
    });

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::PublicMetaCommitmentMismatch
    );
}

#[test]
fn nullifier_mismatch_rejected() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.nullifier = NullifierIndex::from_raw(B256::repeat_byte(0xBC));
    let suite = Keccak256WireV1;
    inputs.ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
        chain_id: inputs.chain_id,
        protocol_version: inputs.protocol_version,
        encryption_header: &witness.encryption_binding.encryption_header,
        anchor: &inputs.anchor,
        public_meta_commitment: inputs.public_meta_commitment,
        nullifier: inputs.nullifier,
        payload_commitment: inputs.payload_commitment,
        ciphertext: &witness.encryption_binding.ciphertext,
    });

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::NullifierMismatch
    );
}

#[test]
fn unrelated_ciphertext_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    witness.encryption_binding.ciphertext = Bytes::from_static(b"unrelated ciphertext");

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::EncryptionBindingMismatch
    );
}

#[test]
fn production_ecies_encryption_binding_rejects_unrelated_ciphertext() {
    let (checker, mut witness, inputs) = production_case();
    witness.encryption_binding.ciphertext = Bytes::from_static(b"unrelated production ciphertext");

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::EncryptionBindingMismatch
    );
}

#[test]
fn production_ecies_encryption_binding_rejects_wrong_witness() {
    let (checker, mut witness, inputs) = production_case();
    witness.encryption_binding.scheme_witness = SigningScalar::from_bytes([10u8; 32])
        .unwrap()
        .to_bytes()
        .to_vec()
        .into();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::InvalidEncryptionWitness
    );
}

#[test]
fn changed_encryption_header_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    let mut key_id = witness
        .encryption_binding
        .encryption_header
        .key_id_or_epoch
        .to_vec();
    key_id.extend_from_slice(b"-changed");
    witness.encryption_binding.encryption_header.key_id_or_epoch = key_id.into();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::EncryptionBindingMismatch
    );
}

#[test]
fn invalid_encryption_witness_rejected() {
    let (checker, mut witness, inputs) = valid_case();
    witness.encryption_binding.scheme_witness = Bytes::from_static(b"wrong witness");

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::InvalidEncryptionWitness
    );
}

#[test]
fn ciphertext_commitment_mismatch_rejected() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.ciphertext_commitment = CiphertextCommitment::from_raw(B256::repeat_byte(0xCA));

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::CiphertextCommitmentMismatch
    );
}

#[test]
fn changed_anchor_block_hash_rejected_by_header_binding() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.anchor.block_hash = B256::repeat_byte(0xFE);

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::AnchorHeaderHashMismatch
    );
}

#[test]
fn changed_nullifier_causes_ciphertext_binding_rejection() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.nullifier = NullifierIndex::from_raw(B256::repeat_byte(0xAC));

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::CiphertextCommitmentMismatch
    );
}

#[test]
fn changed_public_meta_commitment_causes_ciphertext_binding_rejection() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.public_meta_commitment = PublicMetaCommitment::from_raw(B256::repeat_byte(0xAD));

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::CiphertextCommitmentMismatch
    );
}

#[test]
fn unsupported_production_encryption_binding_suite_rejected() {
    let mut case = StatementCase::new();
    case.protocol_binding.encryption_binding_suite_id = EncryptionBindingSuiteId::default();
    let (checker, witness, inputs) = case.build();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::UnsupportedEncryptionBindingSuite
    );
}

#[test]
fn fixture_encryption_binding_requires_explicit_test_gate() {
    let (mut checker, witness, inputs) = valid_case();
    checker.config.allow_insecure_fixture_encryption_binding = false;

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::UnsupportedEncryptionBindingSuite
    );
}

#[test]
fn unsupported_encryption_binding_suite_rejects_before_malformed_witness() {
    let mut case = StatementCase::new();
    case.protocol_binding.encryption_binding_suite_id = EncryptionBindingSuiteId::default();
    let (checker, mut witness, inputs) = case.build();
    witness.signed_eip1559_tx = Bytes::from_static(&[0x02, 0x80]);

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::UnsupportedEncryptionBindingSuite
    );
}

#[test]
fn tx_commit_mismatch_rejected() {
    let (checker, witness, mut inputs) = valid_case();
    inputs.tx_commit = TxCommit::from_raw(B256::repeat_byte(0xCD));

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::TxCommitMismatch
    );
}

#[test]
fn tx_level_chain_id_mismatch_rejected() {
    // The public chain_id matches the config (so the §9.2.1 config check passes),
    // but the signed transaction carries a different chain_id. This must trip the
    // §9.3 tx-level chain-id equality check, not the earlier config check.
    let mut case = StatementCase::new();
    case.tx.chain_id = 1;
    let (checker, witness, inputs) = case.build();
    assert_eq!(inputs.chain_id, case.chain_id);
    assert_eq!(inputs.chain_id, checker.config.chain_id);

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::ChainIdMismatch
    );
}

#[test]
fn public_protocol_version_mismatch_rejected() {
    // Mutating only the public protocol_version (leaving protocol_hash intact)
    // must be rejected by the §9.2.1 protocol-binding check.
    let (checker, witness, mut inputs) = valid_case();
    inputs.protocol_version = checker.config.protocol_version.wrapping_add(1);

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::ProtocolBindingMismatch
    );
}

#[test]
fn access_list_intrinsic_gas_is_counted() {
    use alloy_eips::eip2930::AccessListItem;

    // One access-list address and two storage keys add 2400 + 2*1900 gas on top
    // of the base + calldata terms (§9.6).
    let expected_intrinsic = 21_000 + 8 + 32 + 2_400 + 2 * 1_900;

    // Positive direction: the report reflects the access-list terms.
    let mut case = StatementCase::new();
    case.tx.access_list = AccessList(vec![AccessListItem {
        address: address!("00000000000000000000000000000000000000aa"),
        storage_keys: vec![B256::repeat_byte(0x11), B256::repeat_byte(0x22)],
    }]);
    case.tx.gas_limit = expected_intrinsic;
    let (checker, witness, inputs) = case.build();
    let report = checker.check(&witness, &inputs).unwrap();
    assert_eq!(report.intrinsic_gas, expected_intrinsic);

    // Negative direction: one gas unit below the access-list-inclusive intrinsic
    // is rejected, proving the 2400/1900 terms are enforced.
    let mut case = StatementCase::new();
    case.tx.access_list = AccessList(vec![AccessListItem {
        address: address!("00000000000000000000000000000000000000aa"),
        storage_keys: vec![B256::repeat_byte(0x11), B256::repeat_byte(0x22)],
    }]);
    case.tx.gas_limit = expected_intrinsic - 1;
    let (checker, witness, inputs) = case.build();
    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::IntrinsicGasTooLow
    );
}

#[test]
fn y_parity_above_one_rejected() {
    // The signed EIP-1559 tx encodes y_parity as the byte immediately after the
    // access-list header (0xc0 for the empty list here) and before the r/s
    // 32-byte strings: `... 0xc0 <y_parity> 0xa0 <32B r> 0xa0 <32B s>`. Force
    // y_parity to 2 and require the decode boundary to reject it.
    let (checker, witness, inputs) = valid_case();
    let mut tx = witness.signed_eip1559_tx.to_vec();
    let parity_index = tx.len() - 67;
    assert_eq!(tx[parity_index - 1], 0xc0, "empty access-list header");
    assert!(
        matches!(tx[parity_index], 0x01 | 0x80),
        "canonical y_parity"
    );
    tx[parity_index] = 0x02;
    let mut witness = witness;
    witness.signed_eip1559_tx = tx.into();

    assert_eq!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::InvalidTransactionEncoding
    );
}

#[test]
fn non_minimal_rlp_list_header_rejected() {
    // The canonical tx uses a single-byte-length long list header (0xf8 LL).
    // Re-express the same length as a non-minimal two-byte length (0xf9 00 LL).
    // alloy's strict decoder catches this at decode as InvalidTransactionEncoding
    // rather than reaching the re-encode equality check; either encoding-boundary
    // rejection is acceptable, the point is that the malleated form never admits.
    let (checker, witness, inputs) = valid_case();
    let original = witness.signed_eip1559_tx.to_vec();
    assert_eq!(original[0], 0x02, "eip-2718 type byte");
    assert_eq!(original[1], 0xf8, "single-byte-length long list header");
    let payload_len = original[2];
    let mut tx = Vec::with_capacity(original.len() + 1);
    tx.push(0x02);
    tx.extend_from_slice(&[0xf9, 0x00, payload_len]);
    tx.extend_from_slice(&original[3..]);
    let mut witness = witness;
    witness.signed_eip1559_tx = tx.into();

    assert!(matches!(
        checker.check(&witness, &inputs).unwrap_err(),
        StatementError::InvalidTransactionEncoding
            | StatementError::NonCanonicalTransactionEncoding
    ));
}
