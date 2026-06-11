use alloy_primitives::{B256, keccak256};
use ghostpool_primitives::{AdmissionDomainId, ProtocolBinding, encode_u64};
use serde::{Deserialize, Serialize};

/// Canonical domain for statement limits bound into proof backend manifests.
pub const DOMAIN_STATEMENT_LIMITS_HASH: &[u8] = b"ghostpool/native-statement-limits/v1";

/// Native statement checker configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementConfig {
    /// Configured admission domain.
    pub admission_domain_id: AdmissionDomainId,

    /// Expected EVM chain ID.
    pub chain_id: u64,

    /// Expected GhostPool protocol version.
    pub protocol_version: u8,

    /// Protocol binding used to derive the expected protocol hash.
    pub protocol_binding: ProtocolBinding,

    /// Explicitly allow the insecure fixture encryption binding suite.
    ///
    /// This must remain `false` outside tests and local relation fixtures.
    pub allow_insecure_fixture_encryption_binding: bool,

    /// Witness and parser limits.
    pub limits: StatementLimits,
}

/// Witness/parser limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementLimits {
    /// Maximum typed signed transaction byte length.
    pub max_signed_tx_bytes: usize,

    /// Maximum calldata byte length.
    pub max_calldata_bytes: usize,

    /// Maximum access-list address entries.
    pub max_access_list_addresses: usize,

    /// Maximum aggregate access-list storage keys.
    pub max_access_list_storage_keys: usize,

    /// Maximum account proof node count.
    pub max_account_proof_nodes: usize,

    /// Maximum single account proof node size.
    pub max_account_proof_node_bytes: usize,

    /// Maximum aggregate account proof bytes.
    pub max_account_proof_total_bytes: usize,

    /// Maximum encrypted ciphertext byte length.
    pub max_ciphertext_bytes: usize,

    /// Maximum byte length for each variable encryption-header component.
    pub max_encryption_header_component_bytes: usize,

    /// Maximum encryption binding scheme-witness byte length.
    pub max_encryption_scheme_witness_bytes: usize,

    /// Maximum RLP-encoded anchor header byte length.
    pub max_anchor_header_bytes: usize,
}

impl Default for StatementLimits {
    fn default() -> Self {
        Self {
            max_signed_tx_bytes: 256 * 1024,
            max_calldata_bytes: 128 * 1024,
            max_access_list_addresses: 4_096,
            max_access_list_storage_keys: 16_384,
            max_account_proof_nodes: 128,
            max_account_proof_node_bytes: 32 * 1024,
            max_account_proof_total_bytes: 512 * 1024,
            max_ciphertext_bytes: 512 * 1024,
            max_encryption_header_component_bytes: 64 * 1024,
            max_encryption_scheme_witness_bytes: 64 * 1024,
            max_anchor_header_bytes: 4_096,
        }
    }
}

/// Hash statement limits using the canonical proof-manifest encoding.
pub fn statement_limits_hash(limits: StatementLimits) -> B256 {
    let mut out = Vec::new();
    out.extend_from_slice(DOMAIN_STATEMENT_LIMITS_HASH);
    encode_statement_limits(&mut out, limits);
    keccak256(out)
}

/// Encode statement limits in the order committed by proof backend manifests.
pub fn encode_statement_limits(out: &mut Vec<u8>, limits: StatementLimits) {
    encode_u64(out, usize_to_u64(limits.max_signed_tx_bytes));
    encode_u64(out, usize_to_u64(limits.max_calldata_bytes));
    encode_u64(out, usize_to_u64(limits.max_access_list_addresses));
    encode_u64(out, usize_to_u64(limits.max_access_list_storage_keys));
    encode_u64(out, usize_to_u64(limits.max_account_proof_nodes));
    encode_u64(out, usize_to_u64(limits.max_account_proof_node_bytes));
    encode_u64(out, usize_to_u64(limits.max_account_proof_total_bytes));
    encode_u64(out, usize_to_u64(limits.max_ciphertext_bytes));
    encode_u64(
        out,
        usize_to_u64(limits.max_encryption_header_component_bytes),
    );
    encode_u64(
        out,
        usize_to_u64(limits.max_encryption_scheme_witness_bytes),
    );
    encode_u64(out, usize_to_u64(limits.max_anchor_header_bytes));
}

fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).expect("statement limit exceeds u64")
}
