use alloy_primitives::B256;
use ghostpool_primitives::{encode_b256, encode_bytes, encode_u8, encode_u16};

use super::{
    ProgramIdentity, ProofBackendKind, ProofBackendManifest, ProofMode, RemoteProverProfile,
    SecurityProfile, TrustedSetupKind, VerifierIdentity,
};

pub(super) fn encode_critical_fields(manifest: &ProofBackendManifest, out: &mut Vec<u8>) {
    encode_protocol_fields(manifest, out);
    manifest.verifier_identity.encode(out);
    manifest.security.encode(out);
}

pub(super) fn encode_protocol_fields(manifest: &ProofBackendManifest, out: &mut Vec<u8>) {
    encode_u16(out, manifest.schema_version);
    manifest.backend_kind.encode(out);
    manifest.proof_mode.encode(out);
    encode_bytes(out, &manifest.statement_id);
    encode_u8(out, manifest.protocol_version);
    encode_bytes(out, &manifest.public_input_encoding_id);
    encode_b256(out, manifest.public_input_encoding_hash);
    encode_bytes(out, manifest.commitment_suite_id.as_bytes());
    encode_bytes(out, manifest.nullifier_h2c_suite_id.as_bytes());
    encode_bytes(out, manifest.encryption_binding_suite_id.as_bytes());
    encode_bytes(out, &manifest.fork_ruleset_id);
    encode_b256(out, manifest.admission_domain_id.into_inner());
    manifest.program_identity.encode(out);
    encode_bytes(out, &manifest.proof_serialization_id);
    encode_b256(out, manifest.statement_limits_hash);
}

trait ManifestEncode {
    fn encode(&self, out: &mut Vec<u8>);
}

impl ManifestEncode for ProofBackendKind {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Fixture => encode_u8(out, 0),
            Self::Native => encode_u8(out, 1),
            Self::Sp1 => encode_u8(out, 2),
            Self::Risc0 => encode_u8(out, 3),
            Self::Custom(id) => {
                encode_u8(out, 255);
                encode_bytes(out, id);
            }
        }
    }
}

impl ManifestEncode for ProofMode {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Fixture => encode_u8(out, 0),
            Self::NativeReference => encode_u8(out, 1),
            Self::Sp1Core => encode_u8(out, 10),
            Self::Sp1Compressed => encode_u8(out, 11),
            Self::Sp1Groth16 => encode_u8(out, 12),
            Self::Sp1Plonk => encode_u8(out, 13),
            Self::Risc0Composite => encode_u8(out, 20),
            Self::Risc0Succinct => encode_u8(out, 21),
            Self::Risc0Groth16 => encode_u8(out, 22),
            Self::Risc0DevFake => encode_u8(out, 23),
            Self::Custom(id) => {
                encode_u8(out, 255);
                encode_bytes(out, id);
            }
        }
    }
}

impl ManifestEncode for TrustedSetupKind {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::None => encode_u8(out, 0),
            Self::Universal => encode_u8(out, 1),
            Self::CircuitSpecific => encode_u8(out, 2),
            Self::Other(id) => {
                encode_u8(out, 255);
                encode_bytes(out, id);
            }
        }
    }
}

impl ManifestEncode for RemoteProverProfile {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::LocalOnly => encode_u8(out, 0),
            Self::Remote {
                provider_id,
                witness_disclosure,
            } => {
                encode_u8(out, 1);
                encode_bytes(out, provider_id);
                encode_bytes(out, witness_disclosure.as_bytes());
            }
            Self::Unknown => encode_u8(out, 2),
        }
    }
}

impl ManifestEncode for ProgramIdentity {
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Fixture { fixed_insecure_id } => {
                encode_u8(out, 0);
                encode_b256(out, *fixed_insecure_id);
            }
            Self::Native {
                statement_checker_crate,
                statement_checker_version,
                statement_config_hash,
                witness_encoding_id,
            } => {
                encode_u8(out, 1);
                encode_bytes(out, statement_checker_crate.as_bytes());
                encode_bytes(out, statement_checker_version.as_bytes());
                encode_b256(out, *statement_config_hash);
                encode_bytes(out, witness_encoding_id);
            }
            Self::Sp1 {
                sp1_version,
                guest_elf_hash,
                program_vkey_hash,
                circuit_vk_hash,
            } => {
                encode_u8(out, 2);
                encode_bytes(out, sp1_version.as_bytes());
                encode_b256(out, *guest_elf_hash);
                encode_b256(out, *program_vkey_hash);
                encode_optional_b256(out, *circuit_vk_hash);
            }
            Self::Risc0 {
                risc0_zkvm_version,
                guest_image_id,
                guest_elf_hash,
                journal_schema_hash,
                verifier_parameters_digest,
            } => {
                encode_u8(out, 3);
                encode_bytes(out, risc0_zkvm_version.as_bytes());
                encode_b256(out, *guest_image_id);
                encode_b256(out, *guest_elf_hash);
                encode_b256(out, *journal_schema_hash);
                encode_optional_b256(out, *verifier_parameters_digest);
            }
            Self::Custom {
                proof_system_id,
                circuit_id,
                constraint_system_hash,
                public_input_map_hash,
                curve_or_field_id,
            } => {
                encode_u8(out, 255);
                encode_bytes(out, proof_system_id);
                encode_bytes(out, circuit_id);
                encode_b256(out, *constraint_system_hash);
                encode_b256(out, *public_input_map_hash);
                encode_bytes(out, curve_or_field_id);
            }
        }
    }
}

impl ManifestEncode for VerifierIdentity {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_bytes(out, &self.verifier_id);
        encode_bytes(out, self.verifier_version.as_bytes());
        encode_optional_b256(out, self.verifier_binary_hash);
    }
}

impl ManifestEncode for SecurityProfile {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_bool(out, self.admission_eligible);
        encode_bool(out, self.zero_knowledge);
        encode_bool(out, self.private_witness_to_validator);
        self.trusted_setup.encode(out);
        self.remote_prover.encode(out);
        encode_bool(out, self.dev_or_fake_modes_disabled);
        encode_bytes(out, self.assumptions.as_bytes());
    }
}

fn encode_bool(out: &mut Vec<u8>, value: bool) {
    encode_u8(out, u8::from(value));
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
