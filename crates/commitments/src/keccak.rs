//! Active v1 Keccak wire commitment suite.

use alloy_primitives::{B256, keccak256};
use ghostpool_primitives::{
    CanonicalEncode, CiphertextCommitment, CommitmentSuiteId, LeafPublicInputs, NullifierIndex,
    PayloadCommitment, ProtocolBinding, ProtocolHash, PublicMeta, PublicMetaCommitment, TxCommit,
    encode_b256, encode_bytes, encode_u8, encode_u16, encode_u64, encode_u256,
};

use crate::{CiphertextCommitmentInput, CommitmentSuite, TxCommitInput};

/// Payload commitment domain.
pub const DOMAIN_PAYLOAD: &[u8] = b"ghostpool/payload/v1";
/// Public metadata commitment domain.
pub const DOMAIN_PUBLIC_META: &[u8] = b"ghostpool/public-meta/v1";
/// Protocol hash domain.
pub const DOMAIN_PROTOCOL_HASH: &[u8] = b"ghostpool/protocol-hash/v1";
/// Leaf public-input schema hash domain.
pub const DOMAIN_LEAF_PUBLIC_INPUT_SCHEMA: &[u8] = b"ghostpool/leaf-public-input-schema/v1";
/// Leaf public-input value hash domain.
pub const DOMAIN_LEAF_PUBLIC_INPUTS: &[u8] = b"ghostpool/leaf-public-inputs/v1";
/// Encryption binding domain.
pub const DOMAIN_ENCRYPTION_BINDING: &[u8] = b"ghostpool/encryption-binding/v1";
/// Ciphertext commitment domain.
pub const DOMAIN_CIPHERTEXT: &[u8] = b"ghostpool/ciphertext/v1";
/// Transaction commitment domain.
pub const DOMAIN_TX_COMMIT: &[u8] = b"ghostpool/tx-commit/v1";
/// Nullifier index domain.
pub const DOMAIN_NULLIFIER_INDEX: &[u8] = b"ghostpool/nullifier-index/v1";

/// Active v1 Keccak wire commitment suite.
#[derive(Debug, Clone, Copy, Default)]
pub struct Keccak256WireV1;

impl CommitmentSuite for Keccak256WireV1 {
    fn id(&self) -> CommitmentSuiteId {
        CommitmentSuiteId::keccak256_wire_v1()
    }

    fn payload_commitment(
        &self,
        chain_id: u64,
        protocol_version: u8,
        payload: &[u8],
    ) -> PayloadCommitment {
        PayloadCommitment::from_raw(keccak_domain(DOMAIN_PAYLOAD, |out| {
            encode_u64(out, chain_id);
            encode_u8(out, protocol_version);
            encode_bytes(out, payload);
        }))
    }

    fn public_meta_commitment(&self, meta: &PublicMeta) -> PublicMetaCommitment {
        PublicMetaCommitment::from_raw(keccak_domain(DOMAIN_PUBLIC_META, |out| {
            meta.encode(out);
        }))
    }

    fn ciphertext_commitment(&self, input: CiphertextCommitmentInput<'_>) -> CiphertextCommitment {
        CiphertextCommitment::from_raw(keccak_domain(DOMAIN_CIPHERTEXT, |out| {
            encode_encryption_context(out, &input);
            encode_bytes(out, &input.encryption_header.public_encryption_transcript);
            encode_bytes(out, input.ciphertext);
        }))
    }

    fn tx_commit(&self, input: TxCommitInput<'_>) -> TxCommit {
        TxCommit::from_raw(keccak_domain(DOMAIN_TX_COMMIT, |out| {
            encode_u64(out, input.chain_id);
            encode_u8(out, input.protocol_version);
            input.protocol_hash.encode(out);
            input.payload_commitment.encode(out);
            input.ciphertext_commitment.encode(out);
            input.nullifier.encode(out);
            input.public_meta_commitment.encode(out);
            encode_b256(out, input.anchor.block_hash);
            encode_u64(out, input.anchor.block_number);
            encode_b256(out, input.anchor.state_root);
            encode_u256(out, input.anchor.base_fee_per_gas);
        }))
    }

    fn nullifier_index_from_sec1_gamma(&self, sec1_gamma: &[u8; 33]) -> NullifierIndex {
        NullifierIndex::from_raw(keccak_domain(DOMAIN_NULLIFIER_INDEX, |out| {
            encode_bytes(out, sec1_gamma);
        }))
    }

    fn leaf_public_input_encoding_hash(&self) -> B256 {
        keccak_domain(DOMAIN_LEAF_PUBLIC_INPUT_SCHEMA, |out| {
            for field in [
                b"nullifier:NullifierIndex".as_slice(),
                b"payload_commitment:PayloadCommitment".as_slice(),
                b"ciphertext_commitment:CiphertextCommitment".as_slice(),
                b"public_meta_commitment:PublicMetaCommitment".as_slice(),
                b"tx_commit:TxCommit".as_slice(),
                b"anchor:ChainAnchor(block_hash,block_number,state_root,base_fee_per_gas)"
                    .as_slice(),
                b"chain_id:u64".as_slice(),
                b"protocol_hash:ProtocolHash".as_slice(),
                b"protocol_version:u8".as_slice(),
            ] {
                encode_bytes(out, field);
            }
        })
    }

    fn leaf_public_inputs_hash(&self, inputs: &LeafPublicInputs) -> B256 {
        keccak_domain(DOMAIN_LEAF_PUBLIC_INPUTS, |out| {
            inputs.encode(out);
        })
    }

    fn protocol_hash(&self, binding: &ProtocolBinding) -> ProtocolHash {
        ProtocolHash::from_raw(keccak_domain(DOMAIN_PROTOCOL_HASH, |out| {
            encode_bytes(out, &binding.statement_id);
            encode_bytes(out, &binding.encoding_id);
            encode_bytes(out, binding.commitment_suite_id.as_bytes());
            encode_bytes(out, binding.nullifier_h2c_suite_id.as_bytes());
            encode_bytes(out, binding.encryption_binding_suite_id.as_bytes());
            encode_b256(out, binding.proof_binding_hash);
            encode_bytes(out, &binding.fork_ruleset_id);
            encode_b256(out, binding.admission_domain_id.into_inner());
        }))
    }
}

fn keccak_domain(domain: &[u8], build: impl FnOnce(&mut Vec<u8>)) -> B256 {
    let mut input = Vec::new();
    input.extend_from_slice(domain);
    build(&mut input);
    keccak256(input)
}

fn encode_encryption_context(out: &mut Vec<u8>, input: &CiphertextCommitmentInput<'_>) {
    encode_bytes(out, DOMAIN_ENCRYPTION_BINDING);
    encode_u64(out, input.chain_id);
    encode_u8(out, input.protocol_version);
    encode_u16(out, input.encryption_header.scheme_id);
    encode_b256(out, input.encryption_header.key_provider_id);
    encode_bytes(out, &input.encryption_header.key_id_or_epoch);
    encode_b256(out, input.anchor.block_hash);
    encode_b256(out, input.anchor.state_root);
    input.public_meta_commitment.encode(out);
    input.nullifier.encode(out);
    input.payload_commitment.encode(out);
}
