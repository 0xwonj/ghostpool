//! Test fixtures for statement-compatible leaf witnesses.

use alloy_consensus::{Header, SignableTransaction, TxEip1559, crypto::secp256k1::sign_message};
use alloy_eips::{Encodable2718, eip2930::AccessList};
use alloy_primitives::{Address, B256, Bytes, TxKind, U256, address};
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
    AdmissionDomainId, ChainAnchor, EncryptionBindingContext, EncryptionBindingSuiteId,
    EncryptionHeader, LeafPublicInputs, ProtocolBinding, PublicMeta,
};

use crate::account::ethereum_account_trie_key;
use crate::{
    AccountProofWitness, EncryptionBindingWitness, LeafWitness, NativeChecker, NullifierWitness,
    StatementConfig, StatementLimits,
};

/// Complete statement fixture used by integration tests.
pub struct StatementFixture {
    /// Checker configured for the witness and inputs.
    pub checker: NativeChecker,
    /// Private leaf witness.
    pub witness: LeafWitness,
    /// Public leaf inputs.
    pub inputs: LeafPublicInputs,
    /// Exact statement config used by `checker`.
    pub config: StatementConfig,
}

/// Build a consistent `(anchor, header_rlp)` pair whose anchor block hash is
/// the keccak hash of the returned header bytes.
pub fn anchor_with_header(number: u64, state_root: B256, base_fee: u64) -> (ChainAnchor, Bytes) {
    let header = Header {
        number,
        state_root,
        base_fee_per_gas: Some(base_fee),
        ..Default::default()
    };
    let hash = header.hash_slow();
    let rlp = alloy_rlp::encode(&header);
    (
        ChainAnchor::new(hash, number, state_root, U256::from(base_fee)),
        Bytes::from(rlp),
    )
}

/// Build a production ECIES statement fixture for an explicit protocol binding.
pub fn production_fixture_with_protocol_binding(
    protocol_binding: ProtocolBinding,
) -> StatementFixture {
    StatementCase {
        protocol_binding,
        ..StatementCase::new()
    }
    .build()
}

/// Build a production ECIES statement fixture using the default protocol binding.
pub fn production_fixture() -> StatementFixture {
    let protocol_binding = ProtocolBinding {
        encryption_binding_suite_id:
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
        ..ProtocolBinding::default()
    };
    production_fixture_with_protocol_binding(protocol_binding)
}

struct StatementCase {
    secret: SigningScalar,
    tx: TxEip1559,
    account_nonce: u64,
    account_balance: U256,
    account_code_hash: B256,
    anchor_base_fee_per_gas: U256,
    admission_domain_id: AdmissionDomainId,
    chain_id: u64,
    protocol_version: u8,
    protocol_binding: ProtocolBinding,
}

impl StatementCase {
    fn new() -> Self {
        let tx = TxEip1559 {
            chain_id: 31337,
            nonce: 7,
            gas_limit: 50_000,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 2,
            to: TxKind::Call(address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6")),
            value: U256::from(10),
            access_list: AccessList::default(),
            input: Bytes::from(vec![0, 1, 2, 0]),
        };
        let protocol_binding = ProtocolBinding {
            encryption_binding_suite_id:
                EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
            ..ProtocolBinding::default()
        };
        Self {
            secret: SigningScalar::from_bytes([7u8; 32]).unwrap(),
            account_nonce: tx.nonce,
            tx,
            account_balance: U256::from(1_000_000_000u64),
            account_code_hash: KECCAK_EMPTY,
            anchor_base_fee_per_gas: U256::from(10),
            admission_domain_id: AdmissionDomainId::default(),
            chain_id: 31337,
            protocol_version: 1,
            protocol_binding,
        }
    }

    fn build(&self) -> StatementFixture {
        let signed_tx = self.sign_tx();
        let sender = self.secret.ethereum_address();
        let (state_root, account_proof) = account_proof(
            sender,
            self.account_nonce,
            self.account_balance,
            self.account_code_hash,
        );
        let (anchor, anchor_header_rlp) =
            anchor_with_header(100, state_root, self.anchor_base_fee_per_gas.to::<u64>());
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
        let nullifier =
            commitment_suite.nullifier_index_from_sec1_gamma(gamma.to_compressed_sec1().as_bytes());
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
        let ciphertext = Bytes::from(
            ecies_encrypt(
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
            .unwrap()
            .to_vec(),
        );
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
        let config = StatementConfig {
            admission_domain_id: self.admission_domain_id,
            chain_id: self.chain_id,
            protocol_version: self.protocol_version,
            protocol_binding: self.protocol_binding.clone(),
            allow_insecure_fixture_encryption_binding: false,
            limits: StatementLimits::default(),
        };
        let checker = NativeChecker::new(config.clone());
        let witness = LeafWitness {
            signed_eip1559_tx: signed_tx,
            public_meta,
            account_proof,
            anchor_header_rlp,
            nullifier_witness: NullifierWitness {
                signing_scalar: self.secret.clone(),
            },
            encryption_binding: EncryptionBindingWitness {
                encryption_header,
                ciphertext,
                scheme_witness: Bytes::from(ephemeral.to_bytes().to_vec()),
            },
        };

        StatementFixture {
            checker,
            witness,
            inputs,
            config,
        }
    }

    fn sign_tx(&self) -> Bytes {
        let signature = sign_message(
            B256::from(*self.secret.to_bytes()),
            self.tx.signature_hash(),
        )
        .expect("fixture transaction signs");
        self.tx.clone().into_signed(signature).encoded_2718().into()
    }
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

#[cfg(test)]
mod tests {
    use crate::NativeStatementChecker;

    use super::*;

    #[test]
    fn production_fixture_satisfies_native_checker() {
        let fixture = production_fixture();
        fixture
            .checker
            .check(&fixture.witness, &fixture.inputs)
            .unwrap();
    }
}
