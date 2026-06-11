//! Ethereum plaintext DLEQ compatibility adapter.
//!
//! This module verifies visible Ethereum transactions plus GhostPool DLEQ
//! certificates and emits the same confirmed-nullifier artifact shape consumed
//! by the mempool. It deliberately sits outside `ghostpool-crypto`: Ethereum
//! transaction decoding and public inclusion policy are chain-adapter concerns,
//! while the DLEQ primitive remains in `ghostpool-crypto`.

use alloy_consensus::{TxEip1559, transaction::RlpEcdsaDecodableTx};
use alloy_eips::Encodable2718;
use alloy_primitives::B256;
use bytes::Bytes;
use ghostpool_commitments::{CommitmentError, CommitmentSuite, resolve_commitment_suite};
use ghostpool_crypto::{
    CompressedSec1Point, CryptoError, DleqProof, DleqStatement, PlaintextNullifierCertificate,
    SlotId, SlotNullifierGamma, resolve_nullifier_h2c_suite, verify_dleq,
};
use ghostpool_primitives::{
    ConfirmedNullifierArtifact, DomainBinding, PlaintextDleqCertificateArtifact,
};
use thiserror::Error;

const EIP1559_TX_TYPE: u8 = 0x02;

/// Result type for plaintext DLEQ verification.
pub type Result<T> = std::result::Result<T, Error>;

/// Plaintext DLEQ adapter errors.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// Transaction is not EIP-1559 typed.
    #[error("not an EIP-1559 transaction")]
    NonEip1559Transaction,

    /// Transaction encoding is invalid.
    #[error("invalid transaction encoding")]
    InvalidTransactionEncoding,

    /// Transaction bytes contain trailing data.
    #[error("trailing transaction bytes")]
    TrailingTransactionBytes,

    /// Transaction encoding is not canonical.
    #[error("non-canonical transaction encoding")]
    NonCanonicalTransactionEncoding,

    /// Signature recovery failed.
    #[error("signature recovery failed")]
    SignatureRecoveryFailed,

    /// Certificate targets the wrong chain.
    #[error("certificate chain mismatch: expected {expected}, got {got}")]
    ChainIdMismatch {
        /// Expected chain ID.
        expected: u64,
        /// Certificate chain ID.
        got: u64,
    },

    /// Signed transaction targets the wrong chain.
    #[error("transaction chain mismatch: expected {expected}, got {got}")]
    TransactionChainIdMismatch {
        /// Expected chain ID.
        expected: u64,
        /// Transaction chain ID.
        got: u64,
    },

    /// Certificate targets the wrong protocol version.
    #[error("certificate protocol version mismatch: expected {expected}, got {got}")]
    ProtocolVersionMismatch {
        /// Expected protocol version.
        expected: u8,
        /// Certificate protocol version.
        got: u8,
    },

    /// Certificate targets the wrong admission domain.
    #[error("certificate admission-domain mismatch: expected {expected}, got {got}")]
    AdmissionDomainMismatch {
        /// Expected admission-domain ID.
        expected: B256,
        /// Certificate admission-domain ID.
        got: B256,
    },

    /// Certificate commitment-suite ID does not match the verification context.
    #[error("certificate commitment-suite mismatch: expected {expected:?}, got {got:?}")]
    CommitmentSuiteMismatch {
        /// Expected suite ID.
        expected: bytes::Bytes,
        /// Certificate suite ID.
        got: bytes::Bytes,
    },

    /// Certificate H2C suite ID does not match the verification context.
    #[error("certificate H2C-suite mismatch: expected {expected:?}, got {got:?}")]
    NullifierH2cSuiteMismatch {
        /// Expected suite ID.
        expected: bytes::Bytes,
        /// Certificate suite ID.
        got: bytes::Bytes,
    },

    /// Certificate transaction type does not match the signed transaction.
    #[error("certificate transaction type mismatch: expected {expected}, got {got}")]
    TxTypeMismatch {
        /// Expected transaction type.
        expected: u8,
        /// Certificate transaction type.
        got: u8,
    },

    /// Certificate signing hash does not match the signed transaction.
    #[error("certificate signing hash mismatch: expected {expected}, got {got}")]
    TxSigningHashMismatch {
        /// Expected signing hash.
        expected: B256,
        /// Certificate signing hash.
        got: B256,
    },

    /// Certificate address does not match the recovered transaction signer.
    #[error("certificate sender mismatch: expected {expected}, got {got}")]
    SenderAddressMismatch {
        /// Recovered signer address.
        expected: alloy_primitives::Address,
        /// Certificate address.
        got: alloy_primitives::Address,
    },

    /// Certificate nonce does not match the signed transaction nonce.
    #[error("certificate nonce mismatch: expected {expected}, got {got}")]
    NonceMismatch {
        /// Transaction nonce.
        expected: u64,
        /// Certificate nonce.
        got: u64,
    },

    /// Commitment suite operation failed.
    #[error("commitment error: {0}")]
    Commitment(#[from] CommitmentError),

    /// DLEQ or H2C verification failed.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
}

/// Verification context for plaintext DLEQ certificates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaintextVerificationContext {
    /// Active admission domain.
    pub domain: DomainBinding,
    /// Expected commitment suite.
    pub commitment_suite_id: ghostpool_primitives::CommitmentSuiteId,
    /// Expected nullifier H2C suite.
    pub nullifier_h2c_suite_id: ghostpool_primitives::NullifierH2cSuiteId,
}

impl PlaintextVerificationContext {
    /// Create a new plaintext verification context.
    pub fn new(
        domain: DomainBinding,
        commitment_suite_id: ghostpool_primitives::CommitmentSuiteId,
        nullifier_h2c_suite_id: ghostpool_primitives::NullifierH2cSuiteId,
    ) -> Self {
        Self {
            domain,
            commitment_suite_id,
            nullifier_h2c_suite_id,
        }
    }
}

/// Verify a signed EIP-1559 transaction and plaintext DLEQ certificate.
///
/// On success this returns a confirmed-nullifier artifact suitable for the
/// shared chain-event and mempool confirmation path.
pub fn verify_plaintext_dleq_inclusion(
    context: &PlaintextVerificationContext,
    signed_tx: &[u8],
    certificate: &PlaintextDleqCertificateArtifact,
) -> Result<ConfirmedNullifierArtifact> {
    validate_certificate_context(context, certificate)?;

    let signed = decode_signed_eip1559(signed_tx)?;
    let tx = signed.tx();
    if tx.chain_id != context.domain.chain_id {
        return Err(Error::TransactionChainIdMismatch {
            expected: context.domain.chain_id,
            got: tx.chain_id,
        });
    }

    let tx_signing_hash = signed.signature_hash();
    let signer = signed
        .recover_signer()
        .map_err(|_| Error::SignatureRecoveryFailed)?;

    if certificate.tx_type != EIP1559_TX_TYPE {
        return Err(Error::TxTypeMismatch {
            expected: EIP1559_TX_TYPE,
            got: certificate.tx_type,
        });
    }
    if certificate.tx_signing_hash != tx_signing_hash {
        return Err(Error::TxSigningHashMismatch {
            expected: tx_signing_hash,
            got: certificate.tx_signing_hash,
        });
    }
    if certificate.address != signer {
        return Err(Error::SenderAddressMismatch {
            expected: signer,
            got: certificate.address,
        });
    }
    if certificate.nonce != tx.nonce {
        return Err(Error::NonceMismatch {
            expected: tx.nonce,
            got: certificate.nonce,
        });
    }

    let h2c_suite = resolve_nullifier_h2c_suite(&context.nullifier_h2c_suite_id)?;
    let crypto_certificate = crypto_certificate(certificate)?;
    verify_dleq(&h2c_suite, &crypto_certificate)?;

    let commitment_suite = resolve_commitment_suite(&context.commitment_suite_id)?;
    let gamma_sec1 = sec1_array("gamma_sec1", &certificate.gamma_sec1)?;
    let nullifier_index = commitment_suite.nullifier_index_from_sec1_gamma(&gamma_sec1);

    Ok(ConfirmedNullifierArtifact::plaintext_dleq(
        certificate,
        nullifier_index,
        Some(*signed.hash()),
    ))
}

fn validate_certificate_context(
    context: &PlaintextVerificationContext,
    certificate: &PlaintextDleqCertificateArtifact,
) -> Result<()> {
    if certificate.chain_id != context.domain.chain_id {
        return Err(Error::ChainIdMismatch {
            expected: context.domain.chain_id,
            got: certificate.chain_id,
        });
    }
    if certificate.protocol_version != context.domain.version {
        return Err(Error::ProtocolVersionMismatch {
            expected: context.domain.version,
            got: certificate.protocol_version,
        });
    }
    if certificate.admission_domain_id != context.domain.admission_domain_id {
        return Err(Error::AdmissionDomainMismatch {
            expected: context.domain.admission_domain_id.into_inner(),
            got: certificate.admission_domain_id.into_inner(),
        });
    }
    if certificate.commitment_suite_id.as_bytes() != context.commitment_suite_id.as_bytes() {
        return Err(Error::CommitmentSuiteMismatch {
            expected: context.commitment_suite_id.to_bytes(),
            got: certificate.commitment_suite_id.to_bytes(),
        });
    }
    if certificate.nullifier_h2c_suite_id.as_bytes() != context.nullifier_h2c_suite_id.as_bytes() {
        return Err(Error::NullifierH2cSuiteMismatch {
            expected: context.nullifier_h2c_suite_id.to_bytes(),
            got: certificate.nullifier_h2c_suite_id.to_bytes(),
        });
    }
    Ok(())
}

fn decode_signed_eip1559(bytes: &[u8]) -> Result<alloy_consensus::Signed<TxEip1559>> {
    if bytes.first().copied() != Some(EIP1559_TX_TYPE) {
        return Err(Error::NonEip1559Transaction);
    }

    let mut raw = bytes;
    let signed =
        TxEip1559::eip2718_decode(&mut raw).map_err(|_| Error::InvalidTransactionEncoding)?;

    if !raw.is_empty() {
        return Err(Error::TrailingTransactionBytes);
    }

    if signed.encoded_2718().as_slice() != bytes {
        return Err(Error::NonCanonicalTransactionEncoding);
    }

    Ok(signed)
}

fn crypto_certificate(
    certificate: &PlaintextDleqCertificateArtifact,
) -> Result<PlaintextNullifierCertificate> {
    let public_key = CompressedSec1Point::from_bytes(sec1_array(
        "public_key_sec1",
        &certificate.public_key_sec1,
    )?)?;
    let gamma_sec1 =
        CompressedSec1Point::from_bytes(sec1_array("gamma_sec1", &certificate.gamma_sec1)?)?;
    let gamma = SlotNullifierGamma::from_compressed_sec1(gamma_sec1)?;
    Ok(PlaintextNullifierCertificate {
        statement: DleqStatement {
            slot: SlotId {
                admission_domain_id: certificate.admission_domain_id,
                chain_id: certificate.chain_id,
                protocol_version: certificate.protocol_version,
                address: certificate.address,
                nonce: certificate.nonce,
            },
            tx_type: certificate.tx_type,
            tx_signing_hash: certificate.tx_signing_hash,
            public_key,
            gamma,
        },
        proof: DleqProof {
            challenge: certificate.challenge,
            response: certificate.response,
        },
    })
}

fn sec1_array(_field: &'static str, bytes: &Bytes) -> Result<[u8; 33]> {
    bytes
        .as_ref()
        .try_into()
        .map_err(|_| Error::Crypto(CryptoError::InvalidSec1Encoding))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_consensus::{SignableTransaction, crypto::secp256k1::sign_message};
    use alloy_eips::eip2930::AccessList;
    use alloy_primitives::{Bytes as AlloyBytes, TxKind, U256, address};
    use ghostpool_crypto::{
        NullifierH2cSuite, Rfc9380Secp256k1Sha256V1, SigningScalar, prove_dleq_with_nonce,
    };
    use ghostpool_primitives::{
        AdmissionDomainId, CommitmentSuiteId, NullifierH2cSuiteId, PlaintextDleqCertificateInput,
    };

    fn secret() -> SigningScalar {
        SigningScalar::from_u64(7).unwrap()
    }

    fn nonce_secret() -> SigningScalar {
        SigningScalar::from_u64(11).unwrap()
    }

    fn test_tx(secret: &SigningScalar) -> AlloyBytes {
        test_tx_on_chain(secret, 31337)
    }

    fn test_tx_on_chain(secret: &SigningScalar, chain_id: u64) -> AlloyBytes {
        let tx = TxEip1559 {
            chain_id,
            nonce: 3,
            gas_limit: 21_000,
            max_fee_per_gas: 100,
            max_priority_fee_per_gas: 2,
            to: TxKind::Call(address!("6069a6c32cf691f5982febae4faf8a6f3ab2f0f6")),
            value: U256::ZERO,
            access_list: AccessList::default(),
            input: AlloyBytes::new(),
        };
        let signature =
            sign_message(B256::from(*secret.to_bytes()), tx.signature_hash()).expect("sign tx");
        tx.into_signed(signature).encoded_2718().into()
    }

    fn context() -> PlaintextVerificationContext {
        PlaintextVerificationContext::new(
            DomainBinding::local(),
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
        )
    }

    fn certificate(signed_tx: &[u8], secret: &SigningScalar) -> PlaintextDleqCertificateArtifact {
        let signed = decode_signed_eip1559(signed_tx).unwrap();
        certificate_for_chain(signed_tx, secret, signed.tx().chain_id)
    }

    fn certificate_for_chain(
        signed_tx: &[u8],
        secret: &SigningScalar,
        certificate_chain_id: u64,
    ) -> PlaintextDleqCertificateArtifact {
        let signed = decode_signed_eip1559(signed_tx).unwrap();
        let tx = signed.tx();
        let slot = SlotId {
            admission_domain_id: AdmissionDomainId::default(),
            chain_id: certificate_chain_id,
            protocol_version: 1,
            address: secret.ethereum_address(),
            nonce: tx.nonce,
        };
        let suite = Rfc9380Secp256k1Sha256V1;
        let cert = prove_dleq_with_nonce(
            &suite,
            secret,
            slot,
            EIP1559_TX_TYPE,
            signed.signature_hash(),
            &nonce_secret(),
        )
        .unwrap();

        PlaintextDleqCertificateArtifact::new(PlaintextDleqCertificateInput {
            protocol_version: 1,
            chain_id: certificate_chain_id,
            admission_domain_id: AdmissionDomainId::default(),
            commitment_suite_id: CommitmentSuiteId::default(),
            nullifier_h2c_suite_id: suite.id(),
            tx_type: EIP1559_TX_TYPE,
            tx_signing_hash: signed.signature_hash(),
            address: secret.ethereum_address(),
            nonce: tx.nonce,
            public_key_sec1: Bytes::copy_from_slice(cert.statement.public_key.as_ref()),
            gamma_sec1: Bytes::copy_from_slice(cert.statement.gamma.to_compressed_sec1().as_ref()),
            challenge: cert.proof.challenge,
            response: cert.proof.response,
        })
        .unwrap()
    }

    #[test]
    fn valid_plaintext_certificate_yields_confirmed_artifact() {
        let secret = secret();
        let signed_tx = test_tx(&secret);
        let certificate = certificate(&signed_tx, &secret);

        let artifact =
            verify_plaintext_dleq_inclusion(&context(), &signed_tx, &certificate).unwrap();

        assert_eq!(
            artifact.source_kind,
            ghostpool_primitives::ConfirmedNullifierSourceKind::PlaintextDleq
        );
        assert_eq!(artifact.chain_id, 31337);
        assert!(artifact.gamma_sec1.is_some());
        assert_eq!(
            artifact.plaintext_certificate_hash,
            Some(certificate.artifact_hash())
        );
    }

    #[test]
    fn cross_domain_certificate_rejected() {
        let secret = secret();
        let signed_tx = test_tx(&secret);
        let mut certificate = certificate(&signed_tx, &secret);
        certificate.admission_domain_id = AdmissionDomainId::from_raw(B256::repeat_byte(0xAA));

        assert!(matches!(
            verify_plaintext_dleq_inclusion(&context(), &signed_tx, &certificate),
            Err(Error::AdmissionDomainMismatch { .. })
        ));
    }

    #[test]
    fn foreign_chain_signed_transaction_rejected() {
        let secret = secret();
        let signed_tx = test_tx_on_chain(&secret, 1);
        let certificate = certificate_for_chain(&signed_tx, &secret, 31337);

        assert!(matches!(
            verify_plaintext_dleq_inclusion(&context(), &signed_tx, &certificate),
            Err(Error::TransactionChainIdMismatch {
                expected: 31337,
                got: 1
            })
        ));
    }

    #[test]
    fn replay_with_different_signed_tx_rejected() {
        let secret = secret();
        let signed_tx = test_tx(&secret);
        let certificate = certificate(&signed_tx, &secret);
        let other_secret = SigningScalar::from_u64(13).unwrap();
        let other_tx = test_tx(&other_secret);

        assert!(matches!(
            verify_plaintext_dleq_inclusion(&context(), &other_tx, &certificate),
            Err(Error::TxSigningHashMismatch { .. }) | Err(Error::SenderAddressMismatch { .. })
        ));
    }
}
