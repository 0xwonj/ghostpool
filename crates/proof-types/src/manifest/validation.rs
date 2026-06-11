use alloy_primitives::B256;
use bytes::Bytes;
use ghostpool_primitives::{
    CommitmentSuiteId, DEFAULT_ENCODING_ID, DEFAULT_STATEMENT_ID, EncryptionBindingSuiteId,
    NullifierH2cSuiteId,
};

use super::{
    PROOF_BACKEND_MANIFEST_SCHEMA_VERSION, ProgramIdentity, ProofBackendKind, ProofBackendManifest,
    ProofMode, RemoteProverProfile, SecurityProfile, TrustedSetupKind,
};
use crate::journal::{RISC0_JOURNAL_DOMAIN, backend_journal_schema_hash};
use crate::proof_data::{RISC0_RECEIPT_ENVELOPE_ID, SP1_PROOF_ENVELOPE_ID};

impl ProofBackendManifest {
    /// Validate structural invariants that must hold for all GhostPool backend
    /// manifests before runtime policy evaluates the declared trust profile.
    pub fn validate_common_invariants(&self) -> Result<(), String> {
        if self.schema_version != PROOF_BACKEND_MANIFEST_SCHEMA_VERSION {
            return Err(format!(
                "unsupported manifest schema version: expected {}, got {}",
                PROOF_BACKEND_MANIFEST_SCHEMA_VERSION, self.schema_version
            ));
        }
        if self.protocol_version != ghostpool_primitives::PROTOCOL_VERSION {
            return Err(format!(
                "unsupported protocol version: expected {}, got {}",
                ghostpool_primitives::PROTOCOL_VERSION,
                self.protocol_version
            ));
        }
        ensure_bytes_eq("statement_id", &self.statement_id, DEFAULT_STATEMENT_ID)?;
        ensure_bytes_eq(
            "public_input_encoding_id",
            &self.public_input_encoding_id,
            DEFAULT_ENCODING_ID,
        )?;
        let expected_encoding_hash = self
            .expected_public_input_encoding_hash()
            .map_err(|err| err.to_string())?;
        if self.public_input_encoding_hash != expected_encoding_hash {
            return Err("public_input_encoding_hash does not match frozen schema".into());
        }
        if self.commitment_suite_id != CommitmentSuiteId::default() {
            return Err("unsupported commitment_suite_id".into());
        }
        if self.nullifier_h2c_suite_id != NullifierH2cSuiteId::default() {
            return Err("unsupported nullifier_h2c_suite_id".into());
        }
        if self.security.admission_eligible
            && !self.encryption_binding_suite_id.is_admission_supported()
        {
            return Err(
                "admission-eligible manifests require a supported production encryption binding suite"
                    .into(),
            );
        }
        if self.encryption_binding_suite_id.as_bytes().is_empty()
            || (self.security.admission_eligible
                && self.encryption_binding_suite_id == EncryptionBindingSuiteId::default())
        {
            return Err("unsupported encryption_binding_suite_id".into());
        }
        if self.fork_ruleset_id.is_empty() {
            return Err("fork_ruleset_id must not be empty".into());
        }
        if self.proof_serialization_id.is_empty() {
            return Err("proof_serialization_id must not be empty".into());
        }
        if self.security.admission_eligible
            && (!self.security.dev_or_fake_modes_disabled
                || self.security.private_witness_to_validator)
        {
            return Err(
                "admission-eligible manifests must disable dev/fake modes and hide private witnesses"
                    .into(),
            );
        }
        if self.security.admission_eligible && !self.security.zero_knowledge {
            return Err("admission-eligible manifests must be zero-knowledge".into());
        }
        if self.security.admission_eligible && self.statement_limits_hash == B256::ZERO {
            return Err("admission-eligible manifests must bind statement limits".into());
        }

        self.validate_backend_shape()
    }

    fn validate_backend_shape(&self) -> Result<(), String> {
        match (&self.backend_kind, &self.proof_mode, &self.program_identity) {
            (ProofBackendKind::Fixture, ProofMode::Fixture, ProgramIdentity::Fixture { .. }) => {
                ensure_bytes_eq(
                    "proof_serialization_id",
                    &self.proof_serialization_id,
                    b"ghostpool/fixture-proof/v1",
                )?;
                ensure_security(
                    &self.security,
                    false,
                    false,
                    false,
                    false,
                    "fixture verifier",
                )
            }
            (
                ProofBackendKind::Native,
                ProofMode::NativeReference,
                ProgramIdentity::Native { .. },
            ) => {
                ensure_bytes_eq(
                    "proof_serialization_id",
                    &self.proof_serialization_id,
                    b"ghostpool/native-witness/v2",
                )?;
                ensure_security(&self.security, false, false, true, true, "native reference")
            }
            (
                ProofBackendKind::Sp1,
                mode,
                ProgramIdentity::Sp1 {
                    sp1_version,
                    guest_elf_hash,
                    program_vkey_hash,
                    circuit_vk_hash,
                },
            ) if mode.is_sp1() => {
                ensure_non_empty("sp1_version", sp1_version)?;
                ensure_non_zero_b256("guest_elf_hash", *guest_elf_hash)?;
                ensure_non_zero_b256("program_vkey_hash", *program_vkey_hash)?;
                validate_sp1_mode_identity(mode, *circuit_vk_hash)?;
                ensure_bytes_eq(
                    "proof_serialization_id",
                    &self.proof_serialization_id,
                    SP1_PROOF_ENVELOPE_ID,
                )?;
                ensure_sp1_mode_security(mode, &self.security)
            }
            (
                ProofBackendKind::Risc0,
                ProofMode::Risc0DevFake,
                ProgramIdentity::Risc0 {
                    risc0_zkvm_version,
                    guest_image_id,
                    guest_elf_hash,
                    journal_schema_hash,
                    verifier_parameters_digest,
                },
            ) => {
                ensure_non_empty("risc0_zkvm_version", risc0_zkvm_version)?;
                ensure_non_zero_b256("guest_image_id", *guest_image_id)?;
                ensure_non_zero_b256("guest_elf_hash", *guest_elf_hash)?;
                ensure_non_zero_b256("journal_schema_hash", *journal_schema_hash)?;
                ensure_risc0_journal_schema_hash(*journal_schema_hash)?;
                ensure_optional_non_zero_b256(
                    "verifier_parameters_digest",
                    *verifier_parameters_digest,
                )?;
                ensure_bytes_eq(
                    "proof_serialization_id",
                    &self.proof_serialization_id,
                    RISC0_RECEIPT_ENVELOPE_ID,
                )?;
                ensure_security(
                    &self.security,
                    false,
                    false,
                    false,
                    false,
                    "RISC Zero dev/fake",
                )
            }
            (
                ProofBackendKind::Risc0,
                mode,
                ProgramIdentity::Risc0 {
                    risc0_zkvm_version,
                    guest_image_id,
                    guest_elf_hash,
                    journal_schema_hash,
                    verifier_parameters_digest,
                },
            ) if mode.is_risc0() => {
                ensure_non_empty("risc0_zkvm_version", risc0_zkvm_version)?;
                ensure_non_zero_b256("guest_image_id", *guest_image_id)?;
                ensure_non_zero_b256("guest_elf_hash", *guest_elf_hash)?;
                ensure_non_zero_b256("journal_schema_hash", *journal_schema_hash)?;
                ensure_risc0_journal_schema_hash(*journal_schema_hash)?;
                validate_risc0_mode_identity(mode, *verifier_parameters_digest)?;
                ensure_bytes_eq(
                    "proof_serialization_id",
                    &self.proof_serialization_id,
                    RISC0_RECEIPT_ENVELOPE_ID,
                )?;
                ensure_risc0_mode_security(mode, &self.security)
            }
            (ProofBackendKind::Custom(_), ProofMode::Custom(_), ProgramIdentity::Custom { .. }) => {
                ensure_zk_backend_security(&self.security, "custom")
            }
            _ => Err("backend kind, proof mode, and program identity are inconsistent".into()),
        }
    }
}

fn ensure_bytes_eq(label: &str, got: &Bytes, expected: &[u8]) -> Result<(), String> {
    if got.as_ref() == expected {
        Ok(())
    } else {
        Err(format!("{label} does not match current GhostPool protocol"))
    }
}

fn ensure_security(
    security: &SecurityProfile,
    admission_eligible: bool,
    zero_knowledge: bool,
    private_witness_to_validator: bool,
    dev_or_fake_modes_disabled: bool,
    label: &str,
) -> Result<(), String> {
    if security.admission_eligible != admission_eligible
        || security.zero_knowledge != zero_knowledge
        || security.private_witness_to_validator != private_witness_to_validator
        || security.dev_or_fake_modes_disabled != dev_or_fake_modes_disabled
    {
        return Err(format!("{label} security profile is inconsistent"));
    }
    Ok(())
}

fn ensure_zk_backend_security(security: &SecurityProfile, label: &str) -> Result<(), String> {
    if !security.zero_knowledge {
        return Err(format!(
            "{label} manifest must declare zero-knowledge proof mode"
        ));
    }
    if security.private_witness_to_validator {
        return Err(format!(
            "{label} verifier manifest must not expose private witnesses to validators"
        ));
    }
    if !security.dev_or_fake_modes_disabled {
        return Err(format!(
            "{label} manifest must disable dev/fake proof modes"
        ));
    }
    Ok(())
}

fn ensure_sp1_mode_security(mode: &ProofMode, security: &SecurityProfile) -> Result<(), String> {
    match mode {
        ProofMode::Sp1Core => ensure_security(security, false, false, false, true, "SP1 core"),
        ProofMode::Sp1Compressed => {
            ensure_security(security, false, false, false, true, "SP1 compressed")
        }
        ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk => {
            ensure_zk_backend_security(security, "SP1 SNARK")?;
            match (mode, &security.trusted_setup) {
                (ProofMode::Sp1Groth16, TrustedSetupKind::CircuitSpecific)
                | (ProofMode::Sp1Plonk, TrustedSetupKind::Universal) => {}
                (ProofMode::Sp1Groth16, _) => {
                    return Err("SP1 Groth16 must declare circuit-specific trusted setup".into());
                }
                (ProofMode::Sp1Plonk, _) => {
                    return Err("SP1 PLONK must declare universal trusted setup".into());
                }
                _ => unreachable!("matched SP1 SNARK modes above"),
            }
            if security.admission_eligible
                && matches!(security.remote_prover, RemoteProverProfile::Unknown)
            {
                return Err(
                    "SP1 admission manifests must disclose local or remote prover profile".into(),
                );
            }
            Ok(())
        }
        _ => Err("invalid SP1 proof mode".into()),
    }
}

fn ensure_risc0_mode_security(mode: &ProofMode, security: &SecurityProfile) -> Result<(), String> {
    match mode {
        ProofMode::Risc0Composite => {
            ensure_security(security, false, true, false, true, "RISC Zero composite")?;
            if !matches!(security.trusted_setup, TrustedSetupKind::None) {
                return Err("RISC Zero composite must not declare trusted setup".into());
            }
            Ok(())
        }
        ProofMode::Risc0Succinct => {
            ensure_zk_backend_security(security, "RISC Zero succinct")?;
            if !matches!(security.trusted_setup, TrustedSetupKind::None) {
                return Err("RISC Zero succinct must not declare trusted setup".into());
            }
            Ok(())
        }
        ProofMode::Risc0Groth16 => {
            ensure_zk_backend_security(security, "RISC Zero Groth16")?;
            if !matches!(security.trusted_setup, TrustedSetupKind::CircuitSpecific) {
                return Err("RISC Zero Groth16 must declare circuit-specific trusted setup".into());
            }
            Ok(())
        }
        _ => Err("invalid RISC Zero proof mode".into()),
    }
}

fn ensure_non_empty(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        Err(format!("{label} must not be empty"))
    } else {
        Ok(())
    }
}

fn ensure_non_zero_b256(label: &str, value: B256) -> Result<(), String> {
    if value == B256::ZERO {
        Err(format!("{label} must not be zero"))
    } else {
        Ok(())
    }
}

fn ensure_optional_non_zero_b256(label: &str, value: Option<B256>) -> Result<(), String> {
    if matches!(value, Some(value) if value == B256::ZERO) {
        Err(format!("{label} must not be zero when present"))
    } else {
        Ok(())
    }
}

fn ensure_risc0_journal_schema_hash(value: B256) -> Result<(), String> {
    let expected = backend_journal_schema_hash(RISC0_JOURNAL_DOMAIN);
    if value == expected {
        Ok(())
    } else {
        Err(
            "RISC Zero journal_schema_hash must match the GhostPool RISC Zero journal schema"
                .into(),
        )
    }
}

fn validate_sp1_mode_identity(
    mode: &ProofMode,
    circuit_vk_hash: Option<B256>,
) -> Result<(), String> {
    ensure_optional_non_zero_b256("circuit_vk_hash", circuit_vk_hash)?;
    if matches!(mode, ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk) && circuit_vk_hash.is_none() {
        return Err("circuit_vk_hash is required for SP1 SNARK proof modes".into());
    }
    if !matches!(mode, ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk) && circuit_vk_hash.is_some() {
        return Err("circuit_vk_hash is only valid for SP1 SNARK proof modes".into());
    }
    Ok(())
}

fn validate_risc0_mode_identity(
    mode: &ProofMode,
    verifier_parameters_digest: Option<B256>,
) -> Result<(), String> {
    ensure_optional_non_zero_b256("verifier_parameters_digest", verifier_parameters_digest)?;
    if matches!(mode, ProofMode::Risc0Groth16) && verifier_parameters_digest.is_none() {
        return Err("verifier_parameters_digest is required for RISC Zero Groth16 receipts".into());
    }
    Ok(())
}
