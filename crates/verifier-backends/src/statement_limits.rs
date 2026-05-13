use alloy_primitives::{B256, keccak256};
use ghostpool_primitives::encode_u64;

const DOMAIN_STATEMENT_LIMITS_HASH: &[u8] = b"ghostpool/native-statement-limits/v1";

/// Canonical statement limits bound into proof backend manifests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProofStatementLimits {
    pub(crate) max_signed_tx_bytes: u64,
    pub(crate) max_calldata_bytes: u64,
    pub(crate) max_access_list_addresses: u64,
    pub(crate) max_access_list_storage_keys: u64,
    pub(crate) max_account_proof_nodes: u64,
    pub(crate) max_account_proof_node_bytes: u64,
    pub(crate) max_account_proof_total_bytes: u64,
    pub(crate) max_ciphertext_bytes: u64,
    pub(crate) max_encryption_header_component_bytes: u64,
    pub(crate) max_encryption_scheme_witness_bytes: u64,
}

impl ProofStatementLimits {
    #[cfg(any(feature = "sp1", feature = "risc0"))]
    pub(crate) const fn production_default() -> Self {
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
        }
    }

    #[cfg(feature = "native-reference")]
    pub(crate) fn from_usize_values(
        max_signed_tx_bytes: usize,
        max_calldata_bytes: usize,
        max_access_list_addresses: usize,
        max_access_list_storage_keys: usize,
        max_account_proof_nodes: usize,
        max_account_proof_node_bytes: usize,
        max_account_proof_total_bytes: usize,
        max_ciphertext_bytes: usize,
        max_encryption_header_component_bytes: usize,
        max_encryption_scheme_witness_bytes: usize,
    ) -> Self {
        Self {
            max_signed_tx_bytes: usize_to_u64(max_signed_tx_bytes),
            max_calldata_bytes: usize_to_u64(max_calldata_bytes),
            max_access_list_addresses: usize_to_u64(max_access_list_addresses),
            max_access_list_storage_keys: usize_to_u64(max_access_list_storage_keys),
            max_account_proof_nodes: usize_to_u64(max_account_proof_nodes),
            max_account_proof_node_bytes: usize_to_u64(max_account_proof_node_bytes),
            max_account_proof_total_bytes: usize_to_u64(max_account_proof_total_bytes),
            max_ciphertext_bytes: usize_to_u64(max_ciphertext_bytes),
            max_encryption_header_component_bytes: usize_to_u64(
                max_encryption_header_component_bytes,
            ),
            max_encryption_scheme_witness_bytes: usize_to_u64(max_encryption_scheme_witness_bytes),
        }
    }
}

#[cfg(any(feature = "sp1", feature = "risc0"))]
pub(crate) fn default_statement_limits_hash() -> B256 {
    statement_limits_hash(ProofStatementLimits::production_default())
}

pub(crate) fn statement_limits_hash(limits: ProofStatementLimits) -> B256 {
    let mut out = Vec::new();
    out.extend_from_slice(DOMAIN_STATEMENT_LIMITS_HASH);
    encode_statement_limits(&mut out, limits);
    keccak256(out)
}

pub(crate) fn encode_statement_limits(out: &mut Vec<u8>, limits: ProofStatementLimits) {
    encode_u64(out, limits.max_signed_tx_bytes);
    encode_u64(out, limits.max_calldata_bytes);
    encode_u64(out, limits.max_access_list_addresses);
    encode_u64(out, limits.max_access_list_storage_keys);
    encode_u64(out, limits.max_account_proof_nodes);
    encode_u64(out, limits.max_account_proof_node_bytes);
    encode_u64(out, limits.max_account_proof_total_bytes);
    encode_u64(out, limits.max_ciphertext_bytes);
    encode_u64(out, limits.max_encryption_header_component_bytes);
    encode_u64(out, limits.max_encryption_scheme_witness_bytes);
}

#[cfg(feature = "native-reference")]
fn usize_to_u64(value: usize) -> u64 {
    u64::try_from(value).expect("statement limit exceeds u64")
}
