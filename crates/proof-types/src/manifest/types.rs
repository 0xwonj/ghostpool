use alloy_primitives::B256;
use bytes::Bytes;
use ghostpool_commitments::{CommitmentSuite, Keccak256WireV1};
use ghostpool_primitives::{
    AdmissionDomainId, CommitmentSuiteId, DEFAULT_ADMISSION_DOMAIN_ID, DEFAULT_ENCODING_ID,
    DEFAULT_FORK_RULESET_ID, DEFAULT_STATEMENT_ID, EncryptionBindingSuiteId, NullifierH2cSuiteId,
};
use serde::{Deserialize, Serialize};

/// Canonical domain for proof backend manifest hashes.
pub const DOMAIN_PROOF_BACKEND_MANIFEST: &[u8] = b"ghostpool/proof-backend-manifest/v1";

/// Current manifest schema version.
pub const PROOF_BACKEND_MANIFEST_SCHEMA_VERSION: u16 = 1;

/// Proof backend family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProofBackendKind {
    /// Deterministic fixture backend.
    Fixture,
    /// Native reference statement checker.
    Native,
    /// Succinct SP1 backend.
    Sp1,
    /// RISC Zero backend.
    Risc0,
    /// Externally defined backend.
    Custom(Bytes),
}

/// Concrete proof mode exposed by a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProofMode {
    /// Insecure deterministic fixture proof.
    Fixture,
    /// Native non-ZK reference check.
    NativeReference,
    /// SP1 core proof.
    Sp1Core,
    /// SP1 compressed proof.
    Sp1Compressed,
    /// SP1 Groth16 proof.
    Sp1Groth16,
    /// SP1 PLONK proof.
    Sp1Plonk,
    /// RISC Zero composite receipt.
    Risc0Composite,
    /// RISC Zero succinct receipt.
    Risc0Succinct,
    /// RISC Zero Groth16 receipt.
    Risc0Groth16,
    /// RISC Zero fake/dev receipt.
    Risc0DevFake,
    /// Externally defined proof mode.
    Custom(Bytes),
}

impl ProofMode {
    pub(super) fn is_sp1(&self) -> bool {
        matches!(
            self,
            Self::Sp1Core | Self::Sp1Compressed | Self::Sp1Groth16 | Self::Sp1Plonk
        )
    }

    pub(super) fn is_risc0(&self) -> bool {
        matches!(
            self,
            Self::Risc0Composite | Self::Risc0Succinct | Self::Risc0Groth16
        )
    }
}

/// Trusted setup class disclosed by a backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum TrustedSetupKind {
    /// No trusted setup is required by this proof mode.
    None,
    /// A universal or updatable setup is required.
    Universal,
    /// A circuit-specific setup is required.
    CircuitSpecific,
    /// The setup model is backend-specific and must be disclosed in assumptions.
    Other(Bytes),
}

/// Remote prover witness-disclosure profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum RemoteProverProfile {
    /// Proving is local-only.
    LocalOnly,
    /// A remote prover may be used and sees witness material as described.
    Remote {
        /// Remote prover or network identifier.
        provider_id: Bytes,
        /// Human-readable witness-disclosure statement.
        witness_disclosure: String,
    },
    /// Remote proving status is not known.
    Unknown,
}

/// Backend program or circuit identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProgramIdentity {
    /// Insecure fixed fixture identity.
    Fixture {
        /// Fixed ID used only to make fixture manifests deterministic.
        fixed_insecure_id: B256,
    },
    /// Native reference checker identity.
    Native {
        /// Statement checker crate name.
        statement_checker_crate: String,
        /// Statement checker crate version.
        statement_checker_version: String,
        /// Hash of statement configuration and limits.
        statement_config_hash: B256,
        /// Native witness encoding identifier.
        witness_encoding_id: Bytes,
    },
    /// SP1 guest identity.
    Sp1 {
        /// SP1 version.
        sp1_version: String,
        /// Guest ELF hash.
        guest_elf_hash: B256,
        /// Program verifying-key hash.
        program_vkey_hash: B256,
        /// Circuit verifier-key hash for SNARK modes.
        circuit_vk_hash: Option<B256>,
    },
    /// RISC Zero guest identity.
    Risc0 {
        /// `risc0-zkvm` version.
        risc0_zkvm_version: String,
        /// Guest image ID used for receipt verification.
        guest_image_id: B256,
        /// Guest ELF hash.
        guest_elf_hash: B256,
        /// GhostPool journal schema hash.
        journal_schema_hash: B256,
        /// Optional verifier parameter digest.
        verifier_parameters_digest: Option<B256>,
    },
    /// Custom proof-system identity.
    Custom {
        /// Proof-system identifier.
        proof_system_id: Bytes,
        /// Circuit identifier.
        circuit_id: Bytes,
        /// Constraint-system hash.
        constraint_system_hash: B256,
        /// Public-input map hash.
        public_input_map_hash: B256,
        /// Curve or field identifier.
        curve_or_field_id: Bytes,
    },
}

/// Verifier implementation identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierIdentity {
    /// Verifier implementation identifier.
    pub verifier_id: Bytes,
    /// Verifier implementation version.
    pub verifier_version: String,
    /// Optional verifier binary or crate hash.
    pub verifier_binary_hash: Option<B256>,
}

impl VerifierIdentity {
    /// Create a verifier identity.
    pub fn new(verifier_id: impl Into<Bytes>, verifier_version: impl Into<String>) -> Self {
        Self {
            verifier_id: verifier_id.into(),
            verifier_version: verifier_version.into(),
            verifier_binary_hash: None,
        }
    }
}

/// Security profile disclosed by a proof backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityProfile {
    /// Whether this manifest is eligible for production admission.
    pub admission_eligible: bool,
    /// Whether the proof mode is a zero-knowledge proof system.
    pub zero_knowledge: bool,
    /// Whether validator-side verification receives private witness material.
    pub private_witness_to_validator: bool,
    /// Trusted setup class.
    pub trusted_setup: TrustedSetupKind,
    /// Remote prover witness-disclosure profile.
    pub remote_prover: RemoteProverProfile,
    /// Whether dev/fake/mock proof modes are disabled.
    pub dev_or_fake_modes_disabled: bool,
    /// Human-readable trust assumptions.
    pub assumptions: String,
}

impl SecurityProfile {
    /// Profile for insecure local fixtures.
    pub fn fixture() -> Self {
        Self {
            admission_eligible: false,
            zero_knowledge: false,
            private_witness_to_validator: false,
            trusted_setup: TrustedSetupKind::None,
            remote_prover: RemoteProverProfile::LocalOnly,
            dev_or_fake_modes_disabled: false,
            assumptions: "insecure deterministic fixture backend; tests only".into(),
        }
    }

    /// Profile for native reference checking.
    pub fn native_reference(private_witness_to_validator: bool) -> Self {
        Self {
            admission_eligible: false,
            zero_knowledge: false,
            private_witness_to_validator,
            trusted_setup: TrustedSetupKind::None,
            remote_prover: RemoteProverProfile::LocalOnly,
            dev_or_fake_modes_disabled: true,
            assumptions: "native reference checker; not a zero-knowledge proof system".into(),
        }
    }
}

/// Versioned manifest for one proof backend configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProofBackendManifest {
    /// Manifest schema version.
    pub schema_version: u16,
    /// Backend family.
    pub backend_kind: ProofBackendKind,
    /// Concrete proof mode.
    pub proof_mode: ProofMode,
    /// Statement identifier.
    pub statement_id: Bytes,
    /// GhostPool protocol version.
    pub protocol_version: u8,
    /// Public-input encoding identifier.
    pub public_input_encoding_id: Bytes,
    /// Hash of the public-input encoding definition.
    pub public_input_encoding_hash: B256,
    /// GhostPool public commitment suite identifier.
    pub commitment_suite_id: CommitmentSuiteId,
    /// Slot hash-to-curve suite identifier.
    pub nullifier_h2c_suite_id: NullifierH2cSuiteId,
    /// Encrypted-envelope binding suite identifier.
    pub encryption_binding_suite_id: EncryptionBindingSuiteId,
    /// Execution fork ruleset identifier.
    pub fork_ruleset_id: Bytes,
    /// Configured admission-domain identifier.
    pub admission_domain_id: AdmissionDomainId,
    /// Backend-specific program identity.
    pub program_identity: ProgramIdentity,
    /// Verifier implementation identity.
    pub verifier_identity: VerifierIdentity,
    /// Proof serialization identifier.
    pub proof_serialization_id: Bytes,
    /// Hash of statement limits used by the backend.
    pub statement_limits_hash: B256,
    /// Security and trust profile.
    pub security: SecurityProfile,
    /// Non-critical human-readable notes. This field is not hashed.
    pub notes: Option<String>,
}

impl ProofBackendManifest {
    /// Create the deterministic insecure fixture manifest.
    pub fn insecure_fixture() -> Self {
        Self {
            schema_version: PROOF_BACKEND_MANIFEST_SCHEMA_VERSION,
            backend_kind: ProofBackendKind::Fixture,
            proof_mode: ProofMode::Fixture,
            statement_id: Bytes::from_static(DEFAULT_STATEMENT_ID),
            protocol_version: ghostpool_primitives::PROTOCOL_VERSION,
            public_input_encoding_id: Bytes::from_static(DEFAULT_ENCODING_ID),
            public_input_encoding_hash: Keccak256WireV1.leaf_public_input_encoding_hash(),
            commitment_suite_id: CommitmentSuiteId::default(),
            nullifier_h2c_suite_id: NullifierH2cSuiteId::default(),
            encryption_binding_suite_id: EncryptionBindingSuiteId::default(),
            fork_ruleset_id: Bytes::from_static(DEFAULT_FORK_RULESET_ID),
            admission_domain_id: DEFAULT_ADMISSION_DOMAIN_ID,
            program_identity: ProgramIdentity::Fixture {
                fixed_insecure_id: B256::ZERO,
            },
            verifier_identity: VerifierIdentity::new(
                "ghostpool-verifier-backends/insecure-fixture",
                env!("CARGO_PKG_VERSION"),
            ),
            proof_serialization_id: Bytes::from_static(b"ghostpool/fixture-proof/v1"),
            statement_limits_hash: B256::ZERO,
            security: SecurityProfile::fixture(),
            notes: Some("fixture-only manifest; never production admissible".into()),
        }
    }

    /// Whether this backend is explicitly unsafe for production admission.
    pub fn is_insecure_fixture(&self) -> bool {
        matches!(self.backend_kind, ProofBackendKind::Fixture)
            || matches!(
                self.proof_mode,
                ProofMode::Fixture | ProofMode::Risc0DevFake
            )
    }

    /// Whether the current built-in backend is known to be unsuitable for
    /// production admission regardless of self-reported security flags.
    pub fn is_known_non_production_backend(&self) -> bool {
        self.is_insecure_fixture()
            || matches!(self.backend_kind, ProofBackendKind::Native)
            || matches!(
                self.proof_mode,
                ProofMode::NativeReference
                    | ProofMode::Sp1Core
                    | ProofMode::Sp1Compressed
                    | ProofMode::Risc0Composite
            )
    }
}
