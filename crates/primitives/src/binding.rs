//! Domain and protocol binding identifiers.

use alloy_primitives::B256;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

/// Protocol identifier.
pub const PROTOCOL_ID: &str = "ghostpool";

/// Current protocol version.
pub const PROTOCOL_VERSION: u8 = 1;

/// Default Ethereum fork ruleset identifier for tests and local fixtures.
pub const DEFAULT_FORK_RULESET_ID: &[u8] = b"ethereum-execution-current/v1";
/// Default admission domain identifier for local test fixtures.
pub const DEFAULT_ADMISSION_DOMAIN_ID: AdmissionDomainId = AdmissionDomainId::ZERO;
/// Default statement identifier used by the current fixture/native-reference boundary.
pub const DEFAULT_STATEMENT_ID: &[u8] = b"ghostpool/leaf-statement/v1";
/// Default canonical encoding identifier.
pub const DEFAULT_ENCODING_ID: &[u8] = b"ghostpool/canonical-encoding/v1";
/// Default GhostPool public commitment suite identifier.
pub const DEFAULT_COMMITMENT_SUITE_ID: &[u8] = b"keccak256-wire/v1";
/// Default slot hash-to-curve suite identifier.
pub const DEFAULT_NULLIFIER_H2C_SUITE_ID: &[u8] = b"secp256k1-rfc9380-xmd-sha256/v1";
/// Default encryption binding suite identifier. This suite is intentionally
/// fail-closed until a production verifiable encryption relation is available.
pub const DEFAULT_ENCRYPTION_BINDING_SUITE_ID: &[u8] =
    b"ghostpool/encryption-binding/fail-closed/v1";
/// Explicit fixture-only encryption binding suite identifier.
pub const FIXTURE_ENCRYPTION_BINDING_SUITE_ID: &[u8] =
    b"ghostpool/encryption-binding/insecure-fixture-test-only/v1";
/// Production secp256k1 ECIES encrypted-envelope binding suite.
pub const SECP256K1_ECIES_CHACHA20POLY1305_SHA256_ENCRYPTION_BINDING_SUITE_ID: &[u8] =
    b"ghostpool/encryption-binding/secp256k1-ecies-chacha20poly1305-sha256/v1";

/// Configured GhostPool admission-domain identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AdmissionDomainId(B256);

impl AdmissionDomainId {
    /// Zero admission-domain identifier used by local fixtures.
    pub const ZERO: Self = Self(B256::ZERO);

    /// Create from raw bytes.
    #[inline]
    pub const fn from_raw(value: B256) -> Self {
        Self(value)
    }

    /// Return the raw domain ID.
    #[inline]
    pub const fn into_inner(self) -> B256 {
        self.0
    }

    /// Borrow the raw domain ID.
    #[inline]
    pub const fn as_b256(&self) -> &B256 {
        &self.0
    }

    /// Borrow the raw domain ID as bytes.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl Default for AdmissionDomainId {
    fn default() -> Self {
        Self::ZERO
    }
}

impl From<AdmissionDomainId> for B256 {
    fn from(value: AdmissionDomainId) -> Self {
        value.0
    }
}

impl core::fmt::Display for AdmissionDomainId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Identifier for a GhostPool public commitment suite.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CommitmentSuiteId(Bytes);

impl CommitmentSuiteId {
    /// Active v1 public commitment suite.
    pub fn keccak256_wire_v1() -> Self {
        Self(Bytes::from_static(DEFAULT_COMMITMENT_SUITE_ID))
    }

    /// Create an identifier from bytes.
    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        Self(bytes.into())
    }

    /// Borrow the identifier bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Clone the identifier bytes.
    pub fn to_bytes(&self) -> Bytes {
        self.0.clone()
    }

    /// Consume into raw bytes.
    pub fn into_bytes(self) -> Bytes {
        self.0
    }

    /// Whether this is the active Keccak v1 suite.
    pub fn is_keccak256_wire_v1(&self) -> bool {
        self.as_bytes() == DEFAULT_COMMITMENT_SUITE_ID
    }
}

impl Default for CommitmentSuiteId {
    fn default() -> Self {
        Self::keccak256_wire_v1()
    }
}

impl AsRef<[u8]> for CommitmentSuiteId {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Bytes> for CommitmentSuiteId {
    fn from(value: Bytes) -> Self {
        Self(value)
    }
}

impl From<CommitmentSuiteId> for Bytes {
    fn from(value: CommitmentSuiteId) -> Self {
        value.0
    }
}

/// Identifier for the slot hash-to-curve suite used in nullifier derivation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct NullifierH2cSuiteId(Bytes);

impl NullifierH2cSuiteId {
    /// Active v1 secp256k1 RFC 9380 XMD:SHA-256 suite.
    pub fn secp256k1_rfc9380_xmd_sha256_v1() -> Self {
        Self(Bytes::from_static(DEFAULT_NULLIFIER_H2C_SUITE_ID))
    }

    /// Create an identifier from bytes.
    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        Self(bytes.into())
    }

    /// Borrow the identifier bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Clone the identifier bytes.
    pub fn to_bytes(&self) -> Bytes {
        self.0.clone()
    }

    /// Consume into raw bytes.
    pub fn into_bytes(self) -> Bytes {
        self.0
    }

    /// Whether this is the active secp256k1 RFC 9380 XMD:SHA-256 v1 suite.
    pub fn is_secp256k1_rfc9380_xmd_sha256_v1(&self) -> bool {
        self.as_bytes() == DEFAULT_NULLIFIER_H2C_SUITE_ID
    }
}

impl Default for NullifierH2cSuiteId {
    fn default() -> Self {
        Self::secp256k1_rfc9380_xmd_sha256_v1()
    }
}

impl AsRef<[u8]> for NullifierH2cSuiteId {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Bytes> for NullifierH2cSuiteId {
    fn from(value: Bytes) -> Self {
        Self(value)
    }
}

impl From<NullifierH2cSuiteId> for Bytes {
    fn from(value: NullifierH2cSuiteId) -> Self {
        value.0
    }
}

/// Identifier for the encrypted-envelope binding relation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EncryptionBindingSuiteId(Bytes);

impl EncryptionBindingSuiteId {
    /// Default fail-closed binding suite.
    pub fn fail_closed_v1() -> Self {
        Self(Bytes::from_static(DEFAULT_ENCRYPTION_BINDING_SUITE_ID))
    }

    /// Explicit test-only fixture binding suite.
    pub fn insecure_fixture_test_only_v1() -> Self {
        Self(Bytes::from_static(FIXTURE_ENCRYPTION_BINDING_SUITE_ID))
    }

    /// Production secp256k1 ECIES encrypted-envelope binding suite.
    pub fn secp256k1_ecies_chacha20poly1305_sha256_v1() -> Self {
        Self(Bytes::from_static(
            SECP256K1_ECIES_CHACHA20POLY1305_SHA256_ENCRYPTION_BINDING_SUITE_ID,
        ))
    }

    /// Create an identifier from bytes.
    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        Self(bytes.into())
    }

    /// Borrow the identifier bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Clone the identifier bytes.
    pub fn to_bytes(&self) -> Bytes {
        self.0.clone()
    }

    /// Consume into raw bytes.
    pub fn into_bytes(self) -> Bytes {
        self.0
    }

    /// Whether this is the default fail-closed suite.
    pub fn is_fail_closed_v1(&self) -> bool {
        self.as_bytes() == DEFAULT_ENCRYPTION_BINDING_SUITE_ID
    }

    /// Whether this is the explicit fixture/test-only suite.
    pub fn is_insecure_fixture_test_only_v1(&self) -> bool {
        self.as_bytes() == FIXTURE_ENCRYPTION_BINDING_SUITE_ID
    }

    /// Whether this is the production secp256k1 ECIES suite.
    pub fn is_secp256k1_ecies_chacha20poly1305_sha256_v1(&self) -> bool {
        self.as_bytes() == SECP256K1_ECIES_CHACHA20POLY1305_SHA256_ENCRYPTION_BINDING_SUITE_ID
    }

    /// Whether this suite is supported for production admission.
    pub fn is_admission_supported(&self) -> bool {
        self.is_secp256k1_ecies_chacha20poly1305_sha256_v1()
    }
}

impl Default for EncryptionBindingSuiteId {
    fn default() -> Self {
        Self::fail_closed_v1()
    }
}

impl AsRef<[u8]> for EncryptionBindingSuiteId {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<Bytes> for EncryptionBindingSuiteId {
    fn from(value: Bytes) -> Self {
        Self(value)
    }
}

impl From<EncryptionBindingSuiteId> for Bytes {
    fn from(value: EncryptionBindingSuiteId) -> Self {
        value.0
    }
}

/// Domain binding configuration for protocol operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainBinding {
    /// Protocol identifier.
    pub protocol_id: &'static str,

    /// Protocol version.
    pub version: u8,

    /// EVM chain ID.
    pub chain_id: u64,

    /// Configured GhostPool admission-domain identifier.
    pub admission_domain_id: AdmissionDomainId,

    /// Execution fork ruleset identifier.
    pub fork_ruleset_id: Bytes,
}

impl DomainBinding {
    /// Create a new domain binding.
    pub fn new(chain_id: u64) -> Self {
        Self {
            protocol_id: PROTOCOL_ID,
            version: PROTOCOL_VERSION,
            chain_id,
            admission_domain_id: DEFAULT_ADMISSION_DOMAIN_ID,
            fork_ruleset_id: Bytes::from_static(DEFAULT_FORK_RULESET_ID),
        }
    }

    /// Create a binding with explicit protocol and manifest-domain context.
    pub fn with_context(
        chain_id: u64,
        version: u8,
        admission_domain_id: AdmissionDomainId,
        fork_ruleset_id: impl Into<Bytes>,
    ) -> Self {
        Self {
            protocol_id: PROTOCOL_ID,
            version,
            chain_id,
            admission_domain_id,
            fork_ruleset_id: fork_ruleset_id.into(),
        }
    }

    /// Create binding for Ethereum mainnet.
    pub fn mainnet() -> Self {
        Self::new(1)
    }

    /// Create binding for Sepolia.
    pub fn sepolia() -> Self {
        Self::new(11155111)
    }

    /// Create binding for local development.
    pub fn local() -> Self {
        Self::new(31337)
    }

    /// Compute binding prefix bytes.
    ///
    /// Format:
    /// `protocol_id || version || chain_id || admission_domain_id || fork_ruleset_id`.
    pub fn prefix_bytes(&self) -> Vec<u8> {
        let mut prefix =
            Vec::with_capacity(self.protocol_id.len() + 1 + 8 + 32 + self.fork_ruleset_id.len());
        prefix.extend_from_slice(self.protocol_id.as_bytes());
        prefix.push(self.version);
        prefix.extend_from_slice(&self.chain_id.to_be_bytes());
        prefix.extend_from_slice(self.admission_domain_id.as_slice());
        prefix.extend_from_slice(&self.fork_ruleset_id);
        prefix
    }
}

/// Binding inputs for `protocol_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtocolBinding {
    /// Statement identifier.
    pub statement_id: Bytes,

    /// Canonical public-input encoding identifier.
    pub encoding_id: Bytes,

    /// GhostPool public commitment suite.
    pub commitment_suite_id: CommitmentSuiteId,

    /// Slot hash-to-curve suite for nullifier derivation.
    pub nullifier_h2c_suite_id: NullifierH2cSuiteId,

    /// Encrypted-envelope binding suite.
    pub encryption_binding_suite_id: EncryptionBindingSuiteId,

    /// Proof backend binding hash.
    pub proof_binding_hash: B256,

    /// Execution fork ruleset identifier.
    pub fork_ruleset_id: Bytes,

    /// Configured GhostPool admission-domain identifier.
    pub admission_domain_id: AdmissionDomainId,
}

impl Default for ProtocolBinding {
    fn default() -> Self {
        Self {
            statement_id: Bytes::from_static(DEFAULT_STATEMENT_ID),
            encoding_id: Bytes::from_static(DEFAULT_ENCODING_ID),
            commitment_suite_id: CommitmentSuiteId::default(),
            nullifier_h2c_suite_id: NullifierH2cSuiteId::default(),
            encryption_binding_suite_id: EncryptionBindingSuiteId::default(),
            proof_binding_hash: B256::ZERO,
            fork_ruleset_id: Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            admission_domain_id: DEFAULT_ADMISSION_DOMAIN_ID,
        }
    }
}

impl Default for DomainBinding {
    fn default() -> Self {
        Self::mainnet()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_binding_prefix() {
        let binding = DomainBinding::mainnet();
        let prefix = binding.prefix_bytes();

        assert_eq!(prefix.len(), 9 + 1 + 8 + 32 + DEFAULT_FORK_RULESET_ID.len());
        assert!(prefix.starts_with(b"ghostpool"));
    }

    #[test]
    fn different_chains_different_hashes() {
        let mainnet = DomainBinding::mainnet();
        let sepolia = DomainBinding::sepolia();

        assert_ne!(mainnet.prefix_bytes(), sepolia.prefix_bytes());
    }
}
