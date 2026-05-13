//! Protocol-visible inclusion and nullifier artifacts.

use alloy_primitives::{Address, B256, keccak256};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::{
    AdmissionDomainId, CanonicalEncode, CommitmentSuiteId, DomainBinding, NullifierH2cSuiteId,
    NullifierIndex, TxCommit, encode_b256, encode_bytes, encode_u8, encode_u64,
};

/// Canonical confirmed-nullifier artifact identifier.
pub const CONFIRMED_NULLIFIER_ARTIFACT_ID: &[u8] = b"ghostpool/confirmed-nullifier-artifact/v1";
/// Canonical confirmed-nullifier block batch identifier.
pub const CONFIRMED_NULLIFIER_BLOCK_BATCH_ID: &[u8] =
    b"ghostpool/confirmed-nullifier-block-batch/v1";
/// Canonical artifact hash domain identifier.
pub const CONFIRMED_NULLIFIER_ARTIFACT_HASH_ID: &[u8] =
    b"ghostpool/confirmed-nullifier-artifact-hash/v1";
/// Canonical plaintext DLEQ certificate identifier.
pub const PLAINTEXT_DLEQ_CERTIFICATE_ID: &[u8] = b"ghostpool/plaintext-dleq-certificate/v1";

/// Result type for protocol artifact helpers.
pub type ArtifactResult<T> = std::result::Result<T, ArtifactError>;

/// Protocol artifact validation errors.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ArtifactError {
    /// A plaintext certificate or artifact carried malformed SEC1 bytes.
    #[error("{field} must be canonical compressed SEC1 bytes")]
    InvalidCompressedSec1 {
        /// Field name.
        field: &'static str,
    },

    /// A confirmed-nullifier artifact is missing fields required by its source kind.
    #[error("invalid confirmed-nullifier artifact shape: {reason}")]
    InvalidConfirmedNullifierShape {
        /// Static validation reason.
        reason: &'static str,
    },
}

/// Source kind for a confirmed nullifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum ConfirmedNullifierSourceKind {
    /// Included encrypted GhostPool envelope.
    EncryptedEnvelope,
    /// Included plaintext transaction with a DLEQ certificate.
    PlaintextDleq,
    /// Reserved future external-domain artifact.
    ExternalDomainArtifact,
}

impl ConfirmedNullifierSourceKind {
    /// Return the canonical tag.
    pub const fn tag(self) -> u8 {
        match self {
            Self::EncryptedEnvelope => 1,
            Self::PlaintextDleq => 2,
            Self::ExternalDomainArtifact => 3,
        }
    }
}

/// Plaintext DLEQ certificate artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaintextDleqCertificateArtifact {
    /// GhostPool protocol version.
    pub protocol_version: u8,
    /// EVM chain ID.
    pub chain_id: u64,
    /// Configured GhostPool admission domain.
    pub admission_domain_id: AdmissionDomainId,
    /// GhostPool public commitment suite.
    pub commitment_suite_id: CommitmentSuiteId,
    /// Slot hash-to-curve suite.
    pub nullifier_h2c_suite_id: NullifierH2cSuiteId,
    /// EIP-2718 transaction type.
    pub tx_type: u8,
    /// Typed transaction signing hash.
    pub tx_signing_hash: B256,
    /// Recovered sender address.
    pub address: Address,
    /// Sender account nonce consumed by the transaction.
    pub nonce: u64,
    /// Sender public key in compressed SEC1 encoding.
    pub public_key_sec1: Bytes,
    /// Slot nullifier Gamma in compressed SEC1 encoding.
    pub gamma_sec1: Bytes,
    /// Fiat-Shamir challenge scalar bytes.
    pub challenge: [u8; 32],
    /// DLEQ response scalar bytes.
    pub response: [u8; 32],
}

impl PlaintextDleqCertificateArtifact {
    /// Create a plaintext DLEQ certificate artifact.
    pub fn new(input: PlaintextDleqCertificateInput) -> ArtifactResult<Self> {
        ensure_compressed_sec1("public_key_sec1", &input.public_key_sec1)?;
        ensure_compressed_sec1("gamma_sec1", &input.gamma_sec1)?;
        Ok(Self {
            protocol_version: input.protocol_version,
            chain_id: input.chain_id,
            admission_domain_id: input.admission_domain_id,
            commitment_suite_id: input.commitment_suite_id,
            nullifier_h2c_suite_id: input.nullifier_h2c_suite_id,
            tx_type: input.tx_type,
            tx_signing_hash: input.tx_signing_hash,
            address: input.address,
            nonce: input.nonce,
            public_key_sec1: input.public_key_sec1,
            gamma_sec1: input.gamma_sec1,
            challenge: input.challenge,
            response: input.response,
        })
    }

    /// Hash this certificate under the confirmed-nullifier artifact hash domain.
    pub fn artifact_hash(&self) -> B256 {
        artifact_hash(self)
    }
}

impl CanonicalEncode for PlaintextDleqCertificateArtifact {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_bytes(out, PLAINTEXT_DLEQ_CERTIFICATE_ID);
        encode_u8(out, self.protocol_version);
        encode_u64(out, self.chain_id);
        encode_b256(out, self.admission_domain_id.into_inner());
        encode_bytes(out, self.commitment_suite_id.as_bytes());
        encode_bytes(out, self.nullifier_h2c_suite_id.as_bytes());
        encode_u8(out, self.tx_type);
        encode_b256(out, self.tx_signing_hash);
        encode_bytes(out, self.address.as_slice());
        encode_u64(out, self.nonce);
        encode_bytes(out, &self.public_key_sec1);
        encode_bytes(out, &self.gamma_sec1);
        out.extend_from_slice(&self.challenge);
        out.extend_from_slice(&self.response);
    }
}

/// Input for building a plaintext DLEQ certificate artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaintextDleqCertificateInput {
    /// GhostPool protocol version.
    pub protocol_version: u8,
    /// EVM chain ID.
    pub chain_id: u64,
    /// Configured GhostPool admission domain.
    pub admission_domain_id: AdmissionDomainId,
    /// GhostPool public commitment suite.
    pub commitment_suite_id: CommitmentSuiteId,
    /// Slot hash-to-curve suite.
    pub nullifier_h2c_suite_id: NullifierH2cSuiteId,
    /// EIP-2718 transaction type.
    pub tx_type: u8,
    /// Typed transaction signing hash.
    pub tx_signing_hash: B256,
    /// Recovered sender address.
    pub address: Address,
    /// Sender account nonce consumed by the transaction.
    pub nonce: u64,
    /// Sender public key in compressed SEC1 encoding.
    pub public_key_sec1: Bytes,
    /// Slot nullifier Gamma in compressed SEC1 encoding.
    pub gamma_sec1: Bytes,
    /// Fiat-Shamir challenge scalar bytes.
    pub challenge: [u8; 32],
    /// DLEQ response scalar bytes.
    pub response: [u8; 32],
}

/// Confirmed nullifier artifact for one slot-consuming inclusion.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedNullifierArtifact {
    /// GhostPool protocol version.
    pub protocol_version: u8,
    /// EVM chain ID.
    pub chain_id: u64,
    /// Configured GhostPool admission domain.
    pub admission_domain_id: AdmissionDomainId,
    /// GhostPool public commitment suite.
    pub commitment_suite_id: CommitmentSuiteId,
    /// Slot hash-to-curve suite.
    pub nullifier_h2c_suite_id: NullifierH2cSuiteId,
    /// Confirmed pool key.
    pub nullifier_index: NullifierIndex,
    /// Inclusion source kind.
    pub source_kind: ConfirmedNullifierSourceKind,
    /// Ethereum transaction hash or source-specific inclusion hash.
    pub source_tx_hash: Option<B256>,
    /// Encrypted envelope transaction commitment, when available.
    pub tx_commit: Option<TxCommit>,
    /// Slot nullifier Gamma for plaintext DLEQ inclusions.
    pub gamma_sec1: Option<Bytes>,
    /// Hash of the plaintext DLEQ certificate artifact.
    pub plaintext_certificate_hash: Option<B256>,
}

impl ConfirmedNullifierArtifact {
    /// Build an encrypted-envelope confirmation artifact.
    pub fn encrypted_envelope(
        domain: &DomainBinding,
        commitment_suite_id: CommitmentSuiteId,
        nullifier_h2c_suite_id: NullifierH2cSuiteId,
        nullifier_index: NullifierIndex,
        source_tx_hash: Option<B256>,
        tx_commit: Option<TxCommit>,
    ) -> Self {
        Self {
            protocol_version: domain.version,
            chain_id: domain.chain_id,
            admission_domain_id: domain.admission_domain_id,
            commitment_suite_id,
            nullifier_h2c_suite_id,
            nullifier_index,
            source_kind: ConfirmedNullifierSourceKind::EncryptedEnvelope,
            source_tx_hash,
            tx_commit,
            gamma_sec1: None,
            plaintext_certificate_hash: None,
        }
    }

    /// Build a plaintext DLEQ confirmation artifact from a verified certificate.
    pub fn plaintext_dleq(
        certificate: &PlaintextDleqCertificateArtifact,
        nullifier_index: NullifierIndex,
        source_tx_hash: Option<B256>,
    ) -> Self {
        Self {
            protocol_version: certificate.protocol_version,
            chain_id: certificate.chain_id,
            admission_domain_id: certificate.admission_domain_id,
            commitment_suite_id: certificate.commitment_suite_id.clone(),
            nullifier_h2c_suite_id: certificate.nullifier_h2c_suite_id.clone(),
            nullifier_index,
            source_kind: ConfirmedNullifierSourceKind::PlaintextDleq,
            source_tx_hash,
            tx_commit: None,
            gamma_sec1: Some(certificate.gamma_sec1.clone()),
            plaintext_certificate_hash: Some(certificate.artifact_hash()),
        }
    }

    /// Validate source-kind-specific required fields.
    pub fn validate_shape(&self) -> ArtifactResult<()> {
        match self.source_kind {
            ConfirmedNullifierSourceKind::EncryptedEnvelope => {
                if self.gamma_sec1.is_some() || self.plaintext_certificate_hash.is_some() {
                    return Err(ArtifactError::InvalidConfirmedNullifierShape {
                        reason: "encrypted artifact must not carry plaintext DLEQ fields",
                    });
                }
            }
            ConfirmedNullifierSourceKind::PlaintextDleq => {
                let Some(gamma_sec1) = &self.gamma_sec1 else {
                    return Err(ArtifactError::InvalidConfirmedNullifierShape {
                        reason: "plaintext DLEQ artifact missing gamma_sec1",
                    });
                };
                ensure_compressed_sec1("gamma_sec1", gamma_sec1)?;
                if self.plaintext_certificate_hash.is_none() {
                    return Err(ArtifactError::InvalidConfirmedNullifierShape {
                        reason: "plaintext DLEQ artifact missing certificate hash",
                    });
                }
            }
            ConfirmedNullifierSourceKind::ExternalDomainArtifact => {
                return Err(ArtifactError::InvalidConfirmedNullifierShape {
                    reason: "external-domain artifact source kind is unsupported",
                });
            }
        }
        Ok(())
    }

    /// Hash this confirmed-nullifier artifact under the artifact hash domain.
    pub fn artifact_hash(&self) -> B256 {
        artifact_hash(self)
    }
}

impl CanonicalEncode for ConfirmedNullifierArtifact {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_bytes(out, CONFIRMED_NULLIFIER_ARTIFACT_ID);
        encode_u8(out, self.protocol_version);
        encode_u64(out, self.chain_id);
        encode_b256(out, self.admission_domain_id.into_inner());
        encode_bytes(out, self.commitment_suite_id.as_bytes());
        encode_bytes(out, self.nullifier_h2c_suite_id.as_bytes());
        self.nullifier_index.encode(out);
        encode_u8(out, self.source_kind.tag());
        encode_optional_b256(out, self.source_tx_hash);
        encode_optional_tx_commit(out, self.tx_commit);
        encode_optional_bytes(out, self.gamma_sec1.as_deref());
        encode_optional_b256(out, self.plaintext_certificate_hash);
    }
}

/// Block-scoped batch of confirmed nullifier artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfirmedNullifierBlockBatch {
    /// EVM chain ID.
    pub chain_id: u64,
    /// Configured GhostPool admission domain.
    pub admission_domain_id: AdmissionDomainId,
    /// Canonical block hash.
    pub block_hash: B256,
    /// Canonical block number.
    pub block_number: u64,
    /// Parent block hash.
    pub parent_hash: B256,
    /// Deterministic event source identifier.
    pub event_source_id: Bytes,
    /// Confirmed nullifier artifacts in deterministic block/event order.
    pub artifacts: Vec<ConfirmedNullifierArtifact>,
}

impl ConfirmedNullifierBlockBatch {
    /// Create a confirmed-nullifier block batch.
    pub fn new(
        domain: &DomainBinding,
        block_hash: B256,
        block_number: u64,
        parent_hash: B256,
        event_source_id: impl Into<Bytes>,
        artifacts: Vec<ConfirmedNullifierArtifact>,
    ) -> Self {
        Self {
            chain_id: domain.chain_id,
            admission_domain_id: domain.admission_domain_id,
            block_hash,
            block_number,
            parent_hash,
            event_source_id: event_source_id.into(),
            artifacts,
        }
    }
}

impl CanonicalEncode for ConfirmedNullifierBlockBatch {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_bytes(out, CONFIRMED_NULLIFIER_BLOCK_BATCH_ID);
        encode_u64(out, self.chain_id);
        encode_b256(out, self.admission_domain_id.into_inner());
        encode_b256(out, self.block_hash);
        encode_u64(out, self.block_number);
        encode_b256(out, self.parent_hash);
        encode_bytes(out, &self.event_source_id);
        let len = u32::try_from(self.artifacts.len()).expect("artifact list too large");
        out.extend_from_slice(&len.to_be_bytes());
        for artifact in &self.artifacts {
            artifact.encode(out);
        }
    }
}

fn artifact_hash(value: &impl CanonicalEncode) -> B256 {
    let mut input = Vec::new();
    encode_bytes(&mut input, CONFIRMED_NULLIFIER_ARTIFACT_HASH_ID);
    value.encode(&mut input);
    keccak256(input)
}

fn ensure_compressed_sec1(field: &'static str, value: &[u8]) -> ArtifactResult<()> {
    if value.len() == 33 && matches!(value[0], 0x02 | 0x03) {
        Ok(())
    } else {
        Err(ArtifactError::InvalidCompressedSec1 { field })
    }
}

fn encode_optional_b256(out: &mut Vec<u8>, value: Option<B256>) {
    match value {
        Some(value) => {
            encode_u8(out, 1);
            encode_b256(out, value);
        }
        None => encode_u8(out, 0),
    }
}

fn encode_optional_tx_commit(out: &mut Vec<u8>, value: Option<TxCommit>) {
    match value {
        Some(value) => {
            encode_u8(out, 1);
            value.encode(out);
        }
        None => encode_u8(out, 0),
    }
}

fn encode_optional_bytes(out: &mut Vec<u8>, value: Option<&[u8]>) {
    match value {
        Some(value) => {
            encode_u8(out, 1);
            encode_bytes(out, value);
        }
        None => encode_u8(out, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AdmissionDomainId, DomainBinding};

    fn certificate() -> PlaintextDleqCertificateArtifact {
        PlaintextDleqCertificateArtifact::new(PlaintextDleqCertificateInput {
            protocol_version: 1,
            chain_id: 31337,
            admission_domain_id: AdmissionDomainId::default(),
            commitment_suite_id: CommitmentSuiteId::default(),
            nullifier_h2c_suite_id: NullifierH2cSuiteId::default(),
            tx_type: 0x02,
            tx_signing_hash: B256::repeat_byte(0x11),
            address: Address::repeat_byte(0x22),
            nonce: 7,
            public_key_sec1: Bytes::from([0x02; 33].to_vec()),
            gamma_sec1: Bytes::from([0x03; 33].to_vec()),
            challenge: [0x44; 32],
            response: [0x55; 32],
        })
        .unwrap()
    }

    #[test]
    fn plaintext_certificate_hash_is_stable() {
        let cert = certificate();
        assert_eq!(cert.artifact_hash(), certificate().artifact_hash());
    }

    #[test]
    fn plaintext_artifact_shape_requires_certificate_fields() {
        let cert = certificate();
        let mut artifact = ConfirmedNullifierArtifact::plaintext_dleq(
            &cert,
            NullifierIndex::from_raw(B256::ZERO),
            None,
        );
        artifact.validate_shape().unwrap();
        artifact.gamma_sec1 = None;

        assert!(matches!(
            artifact.validate_shape(),
            Err(ArtifactError::InvalidConfirmedNullifierShape { .. })
        ));
    }

    #[test]
    fn encrypted_artifact_shape_rejects_plaintext_fields() {
        let domain = DomainBinding::local();
        let mut artifact = ConfirmedNullifierArtifact::encrypted_envelope(
            &domain,
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            NullifierIndex::from_raw(B256::ZERO),
            None,
            None,
        );
        artifact.gamma_sec1 = Some(Bytes::from_static(&[0x02; 33]));

        assert!(matches!(
            artifact.validate_shape(),
            Err(ArtifactError::InvalidConfirmedNullifierShape { .. })
        ));
    }

    #[test]
    fn external_domain_artifact_shape_is_unsupported() {
        let domain = DomainBinding::local();
        let mut artifact = ConfirmedNullifierArtifact::encrypted_envelope(
            &domain,
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            NullifierIndex::from_raw(B256::ZERO),
            None,
            None,
        );
        artifact.source_kind = ConfirmedNullifierSourceKind::ExternalDomainArtifact;

        assert!(matches!(
            artifact.validate_shape(),
            Err(ArtifactError::InvalidConfirmedNullifierShape {
                reason: "external-domain artifact source kind is unsupported"
            })
        ));
    }
}
