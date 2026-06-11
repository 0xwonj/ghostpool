use alloy_primitives::{Bytes, TxKind, U256, keccak256};
use alloy_trie::KECCAK_EMPTY;
use ghostpool_commitments::{
    CiphertextCommitmentInput, CommitmentSuite, TxCommitInput, resolve_commitment_suite,
};
use ghostpool_crypto::{
    CryptoError, NullifierH2cSuite, SlotId, derive_gamma, resolve_nullifier_h2c_suite,
    verify_ecies_binding,
};
use ghostpool_primitives::{
    CanonicalEncode, EncryptionBindingContext, LeafPublicInputs, PublicMeta, encode_bytes,
};

use crate::account::verify_account_proof;
use crate::config::StatementConfig;
use crate::error::StatementError;
use crate::header::verify_anchor_header;
use crate::report::StatementReport;
use crate::tx::{check_signature_scalars, decode_signed_eip1559, intrinsic_gas};
use crate::witness::{EncryptionBindingWitness, LeafWitness};

/// Fixture-only encryption scheme marker used by native relation tests.
pub(crate) const FIXTURE_ENCRYPTION_SCHEME_ID: u16 = u16::MAX;
/// Fixture-only scheme witness bytes.
pub(crate) const FIXTURE_ENCRYPTION_SCHEME_WITNESS: &[u8] =
    b"ghostpool/insecure-fixture-encryption-witness/v1";
const DOMAIN_FIXTURE_ENCRYPTION_BINDING: &[u8] =
    b"ghostpool/insecure-fixture-encryption-binding/v1";

/// Native statement checker trait.
pub trait NativeStatementChecker: Send + Sync {
    /// Check one leaf statement.
    fn check(
        &self,
        witness: &LeafWitness,
        inputs: &LeafPublicInputs,
    ) -> Result<StatementReport, StatementError>;
}

/// Default native statement checker implementation.
#[derive(Debug, Clone)]
pub struct NativeChecker {
    pub(crate) config: StatementConfig,
}

impl NativeChecker {
    /// Create a new checker.
    pub const fn new(config: StatementConfig) -> Self {
        Self { config }
    }

    fn check_encryption_suite(&self) -> Result<(), StatementError> {
        let suite_id = &self.config.protocol_binding.encryption_binding_suite_id;
        if suite_id.is_admission_supported()
            || (suite_id.is_insecure_fixture_test_only_v1()
                && self.config.allow_insecure_fixture_encryption_binding)
        {
            Ok(())
        } else {
            Err(StatementError::UnsupportedEncryptionBindingSuite)
        }
    }

    fn check_fixture_encryption_binding(
        &self,
        encryption: &EncryptionBindingWitness,
        payload: &[u8],
    ) -> Result<(), StatementError> {
        if encryption.encryption_header.scheme_id != FIXTURE_ENCRYPTION_SCHEME_ID
            || encryption.scheme_witness.as_ref() != FIXTURE_ENCRYPTION_SCHEME_WITNESS
        {
            return Err(StatementError::InvalidEncryptionWitness);
        }
        let expected = fixture_encryption_ciphertext(
            &encryption.encryption_header,
            payload,
            &encryption.scheme_witness,
        );
        if encryption.ciphertext != expected {
            return Err(StatementError::EncryptionBindingMismatch);
        }
        Ok(())
    }

    fn check_encryption_binding(
        &self,
        encryption: &EncryptionBindingWitness,
        context: EncryptionBindingContext<'_>,
        payload: &[u8],
    ) -> Result<(), StatementError> {
        self.check_encryption_suite()?;
        let suite_id = &self.config.protocol_binding.encryption_binding_suite_id;
        if suite_id.is_insecure_fixture_test_only_v1()
            && self.config.allow_insecure_fixture_encryption_binding
        {
            self.check_fixture_encryption_binding(encryption, payload)
        } else if suite_id.is_secp256k1_ecies_chacha20poly1305_sha256_v1() {
            verify_ecies_binding(
                context,
                payload,
                &encryption.ciphertext,
                &encryption.scheme_witness,
            )
            .map_err(map_encryption_binding_error)
        } else {
            Err(StatementError::UnsupportedEncryptionBindingSuite)
        }
    }
}

fn map_encryption_binding_error(err: CryptoError) -> StatementError {
    match err {
        CryptoError::InvalidEncryptionTranscript | CryptoError::InvalidEncryptionWitness => {
            StatementError::InvalidEncryptionWitness
        }
        CryptoError::EncryptionBindingFailed => StatementError::EncryptionBindingMismatch,
        other => StatementError::Crypto(other),
    }
}

impl NativeChecker {
    fn check_protocol_binding(&self, inputs: &LeafPublicInputs) -> Result<(), StatementError> {
        if inputs.chain_id != self.config.chain_id {
            return Err(StatementError::ChainIdMismatch);
        }
        if self.config.protocol_binding.admission_domain_id != self.config.admission_domain_id {
            return Err(StatementError::ProtocolBindingMismatch);
        }
        let commitment_suite =
            resolve_commitment_suite(&self.config.protocol_binding.commitment_suite_id)?;
        let expected_protocol_hash = commitment_suite.protocol_hash(&self.config.protocol_binding);
        if inputs.protocol_version != self.config.protocol_version
            || inputs.protocol_hash != expected_protocol_hash
        {
            return Err(StatementError::ProtocolBindingMismatch);
        }
        Ok(())
    }

    fn check_limits(&self, witness: &LeafWitness) -> Result<(), StatementError> {
        let limits = self.config.limits;

        if witness.signed_eip1559_tx.len() > limits.max_signed_tx_bytes {
            return Err(StatementError::LimitExceeded("signed_eip1559_tx"));
        }

        let encryption = &witness.encryption_binding;
        if encryption.ciphertext.len() > limits.max_ciphertext_bytes {
            return Err(StatementError::LimitExceeded("ciphertext"));
        }
        if encryption.encryption_header.key_id_or_epoch.len()
            > limits.max_encryption_header_component_bytes
        {
            return Err(StatementError::LimitExceeded(
                "encryption_header_key_id_or_epoch",
            ));
        }
        if encryption
            .encryption_header
            .public_encryption_transcript
            .len()
            > limits.max_encryption_header_component_bytes
        {
            return Err(StatementError::LimitExceeded(
                "encryption_header_public_transcript",
            ));
        }
        if encryption.scheme_witness.len() > limits.max_encryption_scheme_witness_bytes {
            return Err(StatementError::LimitExceeded("encryption_scheme_witness"));
        }

        if witness.anchor_header_rlp.len() > limits.max_anchor_header_bytes {
            return Err(StatementError::LimitExceeded("anchor_header_rlp"));
        }

        let proof_nodes = &witness.account_proof.proof_nodes;
        if proof_nodes.len() > limits.max_account_proof_nodes {
            return Err(StatementError::LimitExceeded("account_proof_nodes"));
        }

        let mut total = 0usize;
        for node in proof_nodes {
            if node.len() > limits.max_account_proof_node_bytes {
                return Err(StatementError::LimitExceeded("account_proof_node_bytes"));
            }
            total = total
                .checked_add(node.len())
                .ok_or(StatementError::LimitExceeded("account_proof_total_bytes"))?;
        }
        if total > limits.max_account_proof_total_bytes {
            return Err(StatementError::LimitExceeded("account_proof_total_bytes"));
        }

        Ok(())
    }
}

pub(crate) fn fixture_encryption_ciphertext(
    header: &ghostpool_primitives::EncryptionHeader,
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

impl NativeStatementChecker for NativeChecker {
    fn check(
        &self,
        witness: &LeafWitness,
        inputs: &LeafPublicInputs,
    ) -> Result<StatementReport, StatementError> {
        self.check_protocol_binding(inputs)?;
        self.check_encryption_suite()?;
        self.check_limits(witness)?;
        verify_anchor_header(&witness.anchor_header_rlp, inputs)?;
        let commitment_suite =
            resolve_commitment_suite(&self.config.protocol_binding.commitment_suite_id)?;
        let nullifier_h2c_suite =
            resolve_nullifier_h2c_suite(&self.config.protocol_binding.nullifier_h2c_suite_id)?;

        let signed = decode_signed_eip1559(&witness.signed_eip1559_tx)?;
        let tx = signed.tx();
        let signature = signed.signature();

        if tx.chain_id != inputs.chain_id || tx.chain_id != self.config.chain_id {
            return Err(StatementError::ChainIdMismatch);
        }

        if matches!(tx.to, TxKind::Create) {
            return Err(StatementError::ContractCreationUnsupported);
        }

        check_signature_scalars(signature)?;

        let sender = signed
            .recover_signer()
            .map_err(|_| StatementError::SignatureRecoveryFailed)?;

        if witness.nullifier_witness.signing_scalar.ethereum_address() != sender {
            return Err(StatementError::SenderAddressMismatch);
        }

        if tx.input.len() > self.config.limits.max_calldata_bytes {
            return Err(StatementError::LimitExceeded("calldata"));
        }
        if tx.access_list.len() > self.config.limits.max_access_list_addresses {
            return Err(StatementError::LimitExceeded("access_list_addresses"));
        }
        if tx.access_list.storage_keys_count() > self.config.limits.max_access_list_storage_keys {
            return Err(StatementError::LimitExceeded("access_list_storage_keys"));
        }

        let account = verify_account_proof(sender, &witness.account_proof, inputs)?;

        if account.nonce != tx.nonce {
            return Err(StatementError::NonceMismatch);
        }
        if tx.nonce == u64::MAX {
            return Err(StatementError::NonceLimitExceeded);
        }
        if account.code_hash != KECCAK_EMPTY {
            return Err(StatementError::SenderHasCode);
        }

        let intrinsic_gas = intrinsic_gas(tx)?;
        if tx.gas_limit < intrinsic_gas {
            return Err(StatementError::IntrinsicGasTooLow);
        }

        let max_fee_per_gas = U256::from(tx.max_fee_per_gas);
        let max_priority_fee_per_gas = U256::from(tx.max_priority_fee_per_gas);

        if max_fee_per_gas < max_priority_fee_per_gas {
            return Err(StatementError::FeeCapBelowTipCap);
        }
        if max_fee_per_gas < inputs.anchor.base_fee_per_gas {
            return Err(StatementError::FeeCapBelowBaseFee);
        }

        let max_cost = U256::from(tx.gas_limit)
            .checked_mul(max_fee_per_gas)
            .and_then(|gas_cost| gas_cost.checked_add(tx.value))
            .ok_or(StatementError::CostOverflow)?;

        if account.balance < max_cost {
            return Err(StatementError::InsufficientBalance);
        }

        let expected_meta =
            PublicMeta::new(tx.gas_limit, max_fee_per_gas, max_priority_fee_per_gas);
        if witness.public_meta != expected_meta {
            return Err(StatementError::PublicMetadataMismatch);
        }

        let payload_commitment = commitment_suite.payload_commitment(
            inputs.chain_id,
            inputs.protocol_version,
            &witness.signed_eip1559_tx,
        );
        if payload_commitment != inputs.payload_commitment {
            return Err(StatementError::PayloadCommitmentMismatch);
        }

        let public_meta_commitment = commitment_suite.public_meta_commitment(&witness.public_meta);

        let slot = SlotId {
            admission_domain_id: self.config.admission_domain_id,
            chain_id: inputs.chain_id,
            protocol_version: inputs.protocol_version,
            address: sender,
            nonce: tx.nonce,
        };
        let base = nullifier_h2c_suite.hash_slot_to_base(&slot)?;
        let gamma = derive_gamma(&witness.nullifier_witness.signing_scalar, &base);
        let gamma_sec1 = gamma.to_compressed_sec1();
        let nullifier = commitment_suite.nullifier_index_from_sec1_gamma(gamma_sec1.as_bytes());

        self.check_encryption_binding(
            &witness.encryption_binding,
            EncryptionBindingContext {
                chain_id: inputs.chain_id,
                protocol_version: inputs.protocol_version,
                encryption_header: &witness.encryption_binding.encryption_header,
                anchor: &inputs.anchor,
                public_meta_commitment,
                nullifier: inputs.nullifier,
                payload_commitment: inputs.payload_commitment,
            },
            &witness.signed_eip1559_tx,
        )?;
        let ciphertext_commitment =
            commitment_suite.ciphertext_commitment(CiphertextCommitmentInput {
                chain_id: inputs.chain_id,
                protocol_version: inputs.protocol_version,
                encryption_header: &witness.encryption_binding.encryption_header,
                anchor: &inputs.anchor,
                public_meta_commitment: inputs.public_meta_commitment,
                nullifier: inputs.nullifier,
                payload_commitment: inputs.payload_commitment,
                ciphertext: &witness.encryption_binding.ciphertext,
            });
        if ciphertext_commitment != inputs.ciphertext_commitment {
            return Err(StatementError::CiphertextCommitmentMismatch);
        }

        if public_meta_commitment != inputs.public_meta_commitment {
            return Err(StatementError::PublicMetaCommitmentMismatch);
        }

        if nullifier != inputs.nullifier {
            return Err(StatementError::NullifierMismatch);
        }

        let tx_commit = commitment_suite.tx_commit(TxCommitInput {
            chain_id: inputs.chain_id,
            protocol_version: inputs.protocol_version,
            protocol_hash: inputs.protocol_hash,
            payload_commitment: inputs.payload_commitment,
            ciphertext_commitment: inputs.ciphertext_commitment,
            nullifier: inputs.nullifier,
            public_meta_commitment: inputs.public_meta_commitment,
            anchor: &inputs.anchor,
        });
        if tx_commit != inputs.tx_commit {
            return Err(StatementError::TxCommitMismatch);
        }

        Ok(StatementReport {
            sender,
            tx_hash: *signed.hash(),
            tx_signing_hash: signed.signature_hash(),
            intrinsic_gas,
            max_cost,
            payload_commitment,
            public_meta_commitment,
            tx_commit,
        })
    }
}
