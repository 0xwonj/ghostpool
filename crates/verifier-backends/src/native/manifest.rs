use alloy_primitives::{B256, keccak256};
use bytes::Bytes as ManifestBytes;
use ghostpool_commitments::CommitmentSuite;
use ghostpool_primitives::{
    DEFAULT_ENCODING_ID, DEFAULT_FORK_RULESET_ID, DEFAULT_STATEMENT_ID, ProtocolBinding,
    encode_b256, encode_bytes, encode_u8, encode_u64,
};
use ghostpool_proof_types::{
    ProgramIdentity, ProofBackendKind, ProofBackendManifest, ProofMode, SecurityProfile,
    VerifierIdentity,
};
use ghostpool_statement::StatementConfig;
use ghostpool_verifier::VerifyResult;

use super::NATIVE_WITNESS_ENCODING_ID;
use crate::statement_limits::{
    ProofStatementLimits, encode_statement_limits, statement_limits_hash,
};

pub(super) fn native_manifest_from_config(
    config: &StatementConfig,
) -> VerifyResult<ProofBackendManifest> {
    let commitment_suite = config.protocol_binding.commitment_suite_id.clone();
    let commitment_suite = ghostpool_commitments::resolve_commitment_suite(&commitment_suite)?;

    Ok(ProofBackendManifest {
        schema_version: ghostpool_proof_types::PROOF_BACKEND_MANIFEST_SCHEMA_VERSION,
        backend_kind: ProofBackendKind::Native,
        proof_mode: ProofMode::NativeReference,
        statement_id: config.protocol_binding.statement_id.clone(),
        protocol_version: config.protocol_version,
        public_input_encoding_id: config.protocol_binding.encoding_id.clone(),
        public_input_encoding_hash: commitment_suite.leaf_public_input_encoding_hash(),
        commitment_suite_id: config.protocol_binding.commitment_suite_id.clone(),
        nullifier_h2c_suite_id: config.protocol_binding.nullifier_h2c_suite_id.clone(),
        encryption_binding_suite_id: config.protocol_binding.encryption_binding_suite_id.clone(),
        fork_ruleset_id: config.protocol_binding.fork_ruleset_id.clone(),
        admission_domain_id: config.admission_domain_id,
        program_identity: ProgramIdentity::Native {
            statement_checker_crate: "ghostpool-statement".into(),
            statement_checker_version: env!("CARGO_PKG_VERSION").into(),
            statement_config_hash: statement_config_hash(config),
            witness_encoding_id: ManifestBytes::from_static(NATIVE_WITNESS_ENCODING_ID),
        },
        verifier_identity: VerifierIdentity::new(
            "ghostpool-verifier-backends/native-reference",
            env!("CARGO_PKG_VERSION"),
        ),
        proof_serialization_id: ManifestBytes::from_static(NATIVE_WITNESS_ENCODING_ID),
        statement_limits_hash: statement_limits_hash(proof_statement_limits(config)),
        security: SecurityProfile::native_reference(true),
        notes: Some("native reference backend; private witness is verifier-visible".into()),
    })
}

fn statement_config_hash(config: &StatementConfig) -> B256 {
    let mut out = Vec::new();
    out.extend_from_slice(b"ghostpool/native-statement-config/v1");
    encode_b256(&mut out, config.admission_domain_id.into_inner());
    encode_u64(&mut out, config.chain_id);
    encode_u8(&mut out, config.protocol_version);
    encode_protocol_binding_without_backend_hash(&mut out, &config.protocol_binding);
    encode_u8(
        &mut out,
        u8::from(config.allow_insecure_fixture_encryption_binding),
    );
    encode_statement_limits(&mut out, proof_statement_limits(config));
    keccak256(out)
}

fn encode_protocol_binding_without_backend_hash(out: &mut Vec<u8>, binding: &ProtocolBinding) {
    let statement_id = if binding.statement_id.is_empty() {
        DEFAULT_STATEMENT_ID
    } else {
        &binding.statement_id
    };
    let encoding_id = if binding.encoding_id.is_empty() {
        DEFAULT_ENCODING_ID
    } else {
        &binding.encoding_id
    };
    let fork_ruleset_id = if binding.fork_ruleset_id.is_empty() {
        DEFAULT_FORK_RULESET_ID
    } else {
        &binding.fork_ruleset_id
    };

    encode_bytes(out, statement_id);
    encode_bytes(out, encoding_id);
    encode_bytes(out, binding.commitment_suite_id.as_bytes());
    encode_bytes(out, binding.nullifier_h2c_suite_id.as_bytes());
    encode_bytes(out, binding.encryption_binding_suite_id.as_bytes());
    encode_bytes(out, fork_ruleset_id);
    encode_b256(out, binding.admission_domain_id.into_inner());
}

fn proof_statement_limits(config: &StatementConfig) -> ProofStatementLimits {
    let limits = config.limits;
    ProofStatementLimits::from_usize_values(
        limits.max_signed_tx_bytes,
        limits.max_calldata_bytes,
        limits.max_access_list_addresses,
        limits.max_access_list_storage_keys,
        limits.max_account_proof_nodes,
        limits.max_account_proof_node_bytes,
        limits.max_account_proof_total_bytes,
        limits.max_ciphertext_bytes,
        limits.max_encryption_header_component_bytes,
        limits.max_encryption_scheme_witness_bytes,
    )
}
