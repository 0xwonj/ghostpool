//! Shared SP1 leaf guest input types and codec.
//!
//! The host prover and SP1 guest both use this crate so the private input
//! boundary is versioned in one place.

use alloy_primitives::{B256, Bytes, U256};
use ghostpool_crypto::SigningScalar;
use ghostpool_primitives::{
    EncryptionBindingSuiteId, LeafPublicInputs, PublicMeta, encode_b256, encode_bytes, encode_u8,
    encode_u16, encode_u64, encode_u256,
};
use ghostpool_proof_types::{ProofBackendKind, ProofBackendManifest, ProofMode};
use ghostpool_statement::{
    AccountProofWitness, EncryptionBindingWitness, LeafWitness, NullifierWitness, StatementConfig,
    StatementLimits, statement_limits_hash,
};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

/// SP1 leaf guest input encoding domain.
pub const SP1_LEAF_GUEST_INPUT_DOMAIN: &[u8] = b"ghostpool/sp1-leaf-guest-input/v1";

/// SP1 leaf guest input encoding identifier.
pub const SP1_LEAF_GUEST_INPUT_ENCODING_ID: &[u8] = SP1_LEAF_GUEST_INPUT_DOMAIN;

/// SP1 leaf witness sub-encoding domain.
///
/// v2 adds the RLP-encoded anchor header witness for in-statement anchor
/// binding. v1-encoded witnesses fail closed with a domain mismatch.
pub const SP1_LEAF_WITNESS_DOMAIN: &[u8] = b"ghostpool/sp1-leaf-witness/v2";

/// Default upper bound for an encoded SP1 leaf guest input.
pub const DEFAULT_MAX_SP1_LEAF_GUEST_INPUT_BYTES: usize = 4 * 1024 * 1024;

const RMP_MAX_DEPTH: usize = 256;
const MAX_SIGNED_TX_BYTES: usize = 256 * 1024;
const MAX_CALLDATA_BYTES: usize = 128 * 1024;
const MAX_ACCESS_LIST_ADDRESSES: usize = 4_096;
const MAX_ACCESS_LIST_STORAGE_KEYS: usize = 16_384;
const MAX_ACCOUNT_PROOF_NODES: usize = 128;
const MAX_ACCOUNT_PROOF_NODE_BYTES: usize = 32 * 1024;
const MAX_ACCOUNT_PROOF_TOTAL_BYTES: usize = 512 * 1024;
const MAX_CIPHERTEXT_BYTES: usize = 512 * 1024;
const MAX_ENCRYPTION_HEADER_COMPONENT_BYTES: usize = 64 * 1024;
const MAX_ENCRYPTION_SCHEME_WITNESS_BYTES: usize = 64 * 1024;
const MAX_ANCHOR_HEADER_BYTES: usize = 4_096;

/// Private input consumed by the SP1 leaf guest.
pub struct Sp1LeafGuestInput {
    /// Manifest whose protocol binding defines the public-input journal.
    pub manifest: ProofBackendManifest,
    /// Native statement configuration reproduced inside the guest.
    pub statement_config: StatementConfig,
    /// Public inputs that the proof must bind.
    pub public_inputs: LeafPublicInputs,
    /// Private witness checked by the native relation inside the guest.
    pub witness: LeafWitness,
}

impl Sp1LeafGuestInput {
    /// Build an SP1 guest input.
    pub fn new(
        manifest: ProofBackendManifest,
        statement_config: StatementConfig,
        public_inputs: LeafPublicInputs,
        witness: LeafWitness,
    ) -> Self {
        Self {
            manifest,
            statement_config,
            public_inputs,
            witness,
        }
    }

    /// Check the manifest/config/input invariants before proving.
    pub fn validate(&self) -> Result<(), Sp1LeafInputError> {
        validate_manifest_config_inputs(&self.manifest, &self.statement_config, &self.public_inputs)
    }
}

/// Errors from SP1 leaf guest input encoding and validation.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Sp1LeafInputError {
    /// Encoded input exceeds the caller's bound.
    #[error("SP1 leaf guest input exceeds size limit: len={len}, max={max}")]
    SizeLimit {
        /// Actual encoded byte length.
        len: usize,
        /// Maximum accepted byte length.
        max: usize,
    },

    /// Input ended before a complete field could be decoded.
    #[error("truncated SP1 leaf guest input")]
    Truncated,

    /// Input has bytes after the expected fields.
    #[error("trailing bytes in SP1 leaf guest input")]
    TrailingBytes,

    /// Versioned domain prefix does not match.
    #[error("SP1 leaf guest input domain mismatch")]
    DomainMismatch,

    /// MessagePack serialization failed.
    #[error("SP1 leaf guest input encode failed: {0}")]
    Encode(String),

    /// MessagePack deserialization failed.
    #[error("SP1 leaf guest input decode failed: {0}")]
    Decode(String),

    /// Manifest invariants do not match the SP1 leaf guest.
    #[error("SP1 leaf manifest mismatch: {0}")]
    ManifestMismatch(String),

    /// Manifest/backend is not supported by this guest input schema.
    #[error("unsupported SP1 leaf proof mode")]
    UnsupportedProofMode,

    /// The configured native statement binding does not match the manifest.
    #[error("statement config protocol binding does not match manifest")]
    ProtocolBindingMismatch,

    /// The public inputs do not carry the manifest-derived protocol hash.
    #[error("public-input protocol hash does not match manifest")]
    ProtocolHashMismatch,

    /// The statement config chain ID does not match public inputs.
    #[error("statement config chain ID does not match public inputs")]
    ChainIdMismatch,

    /// The statement config protocol version does not match public inputs.
    #[error("statement config protocol version does not match public inputs")]
    ProtocolVersionMismatch,

    /// The statement config admission domain does not match the manifest.
    #[error("statement config admission domain does not match manifest")]
    AdmissionDomainMismatch,

    /// The statement limits hash does not match the manifest.
    #[error("statement limits hash does not match manifest")]
    StatementLimitsMismatch,

    /// Statement limits exceed the hard SP1 input decoder caps.
    #[error("statement limit {field} exceeds SP1 decoder cap: got {got}, max {max}")]
    StatementLimitTooLarge {
        /// Limit field name.
        field: &'static str,
        /// Configured value.
        got: usize,
        /// Hard decoder cap.
        max: usize,
    },

    /// Production SP1 proving must not enable the fixture encryption relation.
    #[error("fixture encryption binding is enabled in SP1 guest input")]
    FixtureEncryptionEnabled,

    /// Production SP1 proving requires the admission-supported encryption suite.
    #[error("SP1 guest input requires a production encryption binding suite")]
    UnsupportedEncryptionBindingSuite,

    /// Encoded witness is malformed.
    #[error("malformed SP1 leaf witness: {0}")]
    MalformedWitness(String),
}

/// Encode an SP1 leaf guest input with the default size bound.
///
/// The returned buffer contains the signing scalar and is zeroized on drop.
/// Intermediate reallocations during encoding are not scrubbed.
pub fn encode_sp1_leaf_guest_input(
    input: &Sp1LeafGuestInput,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Sp1LeafInputError> {
    input.validate()?;

    let mut out = Vec::new();
    out.extend_from_slice(SP1_LEAF_GUEST_INPUT_DOMAIN);
    encode_rmp_field(&mut out, &input.manifest)?;
    encode_rmp_field(&mut out, &input.statement_config)?;
    encode_rmp_field(&mut out, &input.public_inputs)?;
    encode_bytes(&mut out, &encode_sp1_leaf_witness(&input.witness)?);

    if out.len() > DEFAULT_MAX_SP1_LEAF_GUEST_INPUT_BYTES {
        return Err(Sp1LeafInputError::SizeLimit {
            len: out.len(),
            max: DEFAULT_MAX_SP1_LEAF_GUEST_INPUT_BYTES,
        });
    }
    Ok(zeroize::Zeroizing::new(out))
}

/// Decode an SP1 leaf guest input with the default size bound.
pub fn decode_sp1_leaf_guest_input(input: &[u8]) -> Result<Sp1LeafGuestInput, Sp1LeafInputError> {
    decode_sp1_leaf_guest_input_with_limit(input, DEFAULT_MAX_SP1_LEAF_GUEST_INPUT_BYTES)
}

/// Decode an SP1 leaf guest input with an explicit total size bound.
pub fn decode_sp1_leaf_guest_input_with_limit(
    input: &[u8],
    max_len: usize,
) -> Result<Sp1LeafGuestInput, Sp1LeafInputError> {
    if input.len() > max_len {
        return Err(Sp1LeafInputError::SizeLimit {
            len: input.len(),
            max: max_len,
        });
    }

    let mut cursor = Cursor::new(input);
    cursor.expect_prefix(SP1_LEAF_GUEST_INPUT_DOMAIN)?;
    let manifest: ProofBackendManifest = decode_rmp_field(&mut cursor)?;
    let statement_config: StatementConfig = decode_rmp_field(&mut cursor)?;
    let public_inputs: LeafPublicInputs = decode_rmp_field(&mut cursor)?;
    validate_manifest_config_inputs(&manifest, &statement_config, &public_inputs)?;
    let witness = decode_sp1_leaf_witness(cursor.read_bytes()?, statement_config.limits)?;
    cursor.finish()?;

    let decoded = Sp1LeafGuestInput {
        manifest,
        statement_config,
        public_inputs,
        witness,
    };
    Ok(decoded)
}

/// Encode the SP1 leaf private witness sub-field.
///
/// The returned buffer contains the signing scalar and is zeroized on drop.
pub fn encode_sp1_leaf_witness(
    witness: &LeafWitness,
) -> Result<zeroize::Zeroizing<Vec<u8>>, Sp1LeafInputError> {
    let mut out = Vec::new();
    out.extend_from_slice(SP1_LEAF_WITNESS_DOMAIN);
    encode_bytes(&mut out, &witness.signed_eip1559_tx);
    encode_public_meta(&mut out, &witness.public_meta);
    match &witness.account_proof.account_rlp {
        Some(account_rlp) => {
            encode_u8(&mut out, 1);
            encode_bytes(&mut out, account_rlp);
        }
        None => encode_u8(&mut out, 0),
    }
    encode_u64(&mut out, witness.account_proof.proof_nodes.len() as u64);
    for node in &witness.account_proof.proof_nodes {
        encode_bytes(&mut out, node);
    }
    encode_bytes(&mut out, &witness.anchor_header_rlp);
    out.extend_from_slice(witness.nullifier_witness.signing_scalar.to_bytes().as_ref());
    encode_u16(
        &mut out,
        witness.encryption_binding.encryption_header.scheme_id,
    );
    encode_b256(
        &mut out,
        witness.encryption_binding.encryption_header.key_provider_id,
    );
    encode_bytes(
        &mut out,
        &witness.encryption_binding.encryption_header.key_id_or_epoch,
    );
    encode_bytes(
        &mut out,
        &witness
            .encryption_binding
            .encryption_header
            .public_encryption_transcript,
    );
    encode_bytes(&mut out, &witness.encryption_binding.ciphertext);
    encode_bytes(&mut out, &witness.encryption_binding.scheme_witness);
    Ok(zeroize::Zeroizing::new(out))
}

/// Decode the SP1 leaf private witness sub-field.
pub fn decode_sp1_leaf_witness(
    input: &[u8],
    limits: StatementLimits,
) -> Result<LeafWitness, Sp1LeafInputError> {
    validate_decoder_statement_limits(limits)?;
    if let Some(max_size) = max_sp1_leaf_witness_size(limits)
        && input.len() > max_size
    {
        return Err(Sp1LeafInputError::SizeLimit {
            len: input.len(),
            max: max_size,
        });
    }

    let mut cursor = Cursor::new(input);
    cursor.expect_prefix(SP1_LEAF_WITNESS_DOMAIN)?;
    let signed_eip1559_tx = Bytes::copy_from_slice(
        cursor.read_bounded_bytes(limits.max_signed_tx_bytes, "signed_eip1559_tx")?,
    );
    let public_meta = cursor.read_public_meta()?;
    let account_rlp = match cursor.read_u8()? {
        0 => None,
        1 => Some(
            cursor
                .read_bounded_bytes(limits.max_account_proof_node_bytes, "account_rlp")?
                .to_vec(),
        ),
        other => {
            return Err(Sp1LeafInputError::MalformedWitness(format!(
                "invalid account_rlp option tag {other}"
            )));
        }
    };
    let proof_node_count = usize::try_from(cursor.read_u64()?)
        .map_err(|_| Sp1LeafInputError::MalformedWitness("proof node count too large".into()))?;
    if proof_node_count > limits.max_account_proof_nodes {
        return Err(Sp1LeafInputError::MalformedWitness(format!(
            "account proof node count exceeds limit: {proof_node_count} > {}",
            limits.max_account_proof_nodes
        )));
    }

    let mut proof_nodes = Vec::with_capacity(proof_node_count);
    let mut proof_node_total_bytes = 0usize;
    for _ in 0..proof_node_count {
        let node =
            cursor.read_bounded_bytes(limits.max_account_proof_node_bytes, "account_proof_node")?;
        proof_node_total_bytes =
            proof_node_total_bytes
                .checked_add(node.len())
                .ok_or_else(|| {
                    Sp1LeafInputError::MalformedWitness(
                        "account proof total byte count overflow".into(),
                    )
                })?;
        if proof_node_total_bytes > limits.max_account_proof_total_bytes {
            return Err(Sp1LeafInputError::MalformedWitness(format!(
                "account proof total bytes exceed limit: {proof_node_total_bytes} > {}",
                limits.max_account_proof_total_bytes
            )));
        }
        proof_nodes.push(Bytes::copy_from_slice(node));
    }

    let anchor_header_rlp = Bytes::copy_from_slice(
        cursor.read_bounded_bytes(limits.max_anchor_header_bytes, "anchor_header_rlp")?,
    );
    let signing_scalar = SigningScalar::from_bytes(cursor.read_array()?)
        .map_err(|err| Sp1LeafInputError::MalformedWitness(err.to_string()))?;
    let encryption_header = ghostpool_primitives::EncryptionHeader::new(
        cursor.read_u16()?,
        cursor.read_b256()?,
        cursor
            .read_bounded_bytes(
                limits.max_encryption_header_component_bytes,
                "encryption_header_key_id_or_epoch",
            )?
            .to_vec(),
        cursor
            .read_bounded_bytes(
                limits.max_encryption_header_component_bytes,
                "encryption_header_public_transcript",
            )?
            .to_vec(),
    );
    let ciphertext = Bytes::copy_from_slice(
        cursor.read_bounded_bytes(limits.max_ciphertext_bytes, "ciphertext")?,
    );
    let scheme_witness = Bytes::copy_from_slice(cursor.read_bounded_bytes(
        limits.max_encryption_scheme_witness_bytes,
        "encryption_scheme_witness",
    )?);
    cursor.finish()?;

    Ok(LeafWitness {
        signed_eip1559_tx,
        public_meta,
        account_proof: AccountProofWitness {
            account_rlp,
            proof_nodes,
        },
        anchor_header_rlp,
        nullifier_witness: NullifierWitness { signing_scalar },
        encryption_binding: EncryptionBindingWitness {
            encryption_header,
            ciphertext,
            scheme_witness,
        },
    })
}

fn validate_manifest_config_inputs(
    manifest: &ProofBackendManifest,
    statement_config: &StatementConfig,
    public_inputs: &LeafPublicInputs,
) -> Result<(), Sp1LeafInputError> {
    manifest
        .validate_common_invariants()
        .map_err(Sp1LeafInputError::ManifestMismatch)?;
    if !matches!(manifest.backend_kind, ProofBackendKind::Sp1)
        || !matches!(
            manifest.proof_mode,
            ProofMode::Sp1Compressed | ProofMode::Sp1Groth16 | ProofMode::Sp1Plonk
        )
    {
        return Err(Sp1LeafInputError::UnsupportedProofMode);
    }
    if !manifest
        .encryption_binding_suite_id
        .is_admission_supported()
        || statement_config
            .protocol_binding
            .encryption_binding_suite_id
            != EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1()
    {
        return Err(Sp1LeafInputError::UnsupportedEncryptionBindingSuite);
    }
    if statement_config.allow_insecure_fixture_encryption_binding {
        return Err(Sp1LeafInputError::FixtureEncryptionEnabled);
    }
    if statement_config.protocol_binding != manifest.protocol_binding() {
        return Err(Sp1LeafInputError::ProtocolBindingMismatch);
    }
    if statement_config.chain_id != public_inputs.chain_id {
        return Err(Sp1LeafInputError::ChainIdMismatch);
    }
    if statement_config.protocol_version != public_inputs.protocol_version {
        return Err(Sp1LeafInputError::ProtocolVersionMismatch);
    }
    if statement_config.admission_domain_id != manifest.admission_domain_id {
        return Err(Sp1LeafInputError::AdmissionDomainMismatch);
    }
    validate_decoder_statement_limits(statement_config.limits)?;
    if statement_limits_hash(statement_config.limits) != manifest.statement_limits_hash {
        return Err(Sp1LeafInputError::StatementLimitsMismatch);
    }
    let expected_protocol_hash = manifest
        .protocol_hash()
        .map_err(|err| Sp1LeafInputError::ManifestMismatch(err.to_string()))?;
    if public_inputs.protocol_hash != expected_protocol_hash {
        return Err(Sp1LeafInputError::ProtocolHashMismatch);
    }
    Ok(())
}

fn validate_decoder_statement_limits(limits: StatementLimits) -> Result<(), Sp1LeafInputError> {
    ensure_limit(
        "max_signed_tx_bytes",
        limits.max_signed_tx_bytes,
        MAX_SIGNED_TX_BYTES,
    )?;
    ensure_limit(
        "max_calldata_bytes",
        limits.max_calldata_bytes,
        MAX_CALLDATA_BYTES,
    )?;
    ensure_limit(
        "max_access_list_addresses",
        limits.max_access_list_addresses,
        MAX_ACCESS_LIST_ADDRESSES,
    )?;
    ensure_limit(
        "max_access_list_storage_keys",
        limits.max_access_list_storage_keys,
        MAX_ACCESS_LIST_STORAGE_KEYS,
    )?;
    ensure_limit(
        "max_account_proof_nodes",
        limits.max_account_proof_nodes,
        MAX_ACCOUNT_PROOF_NODES,
    )?;
    ensure_limit(
        "max_account_proof_node_bytes",
        limits.max_account_proof_node_bytes,
        MAX_ACCOUNT_PROOF_NODE_BYTES,
    )?;
    ensure_limit(
        "max_account_proof_total_bytes",
        limits.max_account_proof_total_bytes,
        MAX_ACCOUNT_PROOF_TOTAL_BYTES,
    )?;
    ensure_limit(
        "max_ciphertext_bytes",
        limits.max_ciphertext_bytes,
        MAX_CIPHERTEXT_BYTES,
    )?;
    ensure_limit(
        "max_encryption_header_component_bytes",
        limits.max_encryption_header_component_bytes,
        MAX_ENCRYPTION_HEADER_COMPONENT_BYTES,
    )?;
    ensure_limit(
        "max_encryption_scheme_witness_bytes",
        limits.max_encryption_scheme_witness_bytes,
        MAX_ENCRYPTION_SCHEME_WITNESS_BYTES,
    )?;
    ensure_limit(
        "max_anchor_header_bytes",
        limits.max_anchor_header_bytes,
        MAX_ANCHOR_HEADER_BYTES,
    )?;
    Ok(())
}

fn ensure_limit(field: &'static str, got: usize, max: usize) -> Result<(), Sp1LeafInputError> {
    if got <= max {
        Ok(())
    } else {
        Err(Sp1LeafInputError::StatementLimitTooLarge { field, got, max })
    }
}

fn encode_rmp_field<T: Serialize>(out: &mut Vec<u8>, value: &T) -> Result<(), Sp1LeafInputError> {
    let bytes =
        rmp_serde::to_vec_named(value).map_err(|err| Sp1LeafInputError::Encode(err.to_string()))?;
    encode_bytes(out, &bytes);
    Ok(())
}

fn decode_rmp_field<T: DeserializeOwned>(cursor: &mut Cursor<'_>) -> Result<T, Sp1LeafInputError> {
    let bytes = cursor.read_bytes()?;
    let mut reader = std::io::Cursor::new(bytes);
    let mut deserializer = rmp_serde::Deserializer::new(&mut reader);
    deserializer.set_max_depth(RMP_MAX_DEPTH);
    let decoded = serde::Deserialize::deserialize(&mut deserializer)
        .map_err(|err| Sp1LeafInputError::Decode(err.to_string()))?;
    if reader.position() != bytes.len() as u64 {
        return Err(Sp1LeafInputError::TrailingBytes);
    }
    Ok(decoded)
}

fn encode_public_meta(out: &mut Vec<u8>, meta: &PublicMeta) {
    encode_u64(out, meta.gas_limit);
    encode_u256(out, meta.max_fee_per_gas);
    encode_u256(out, meta.max_priority_fee_per_gas);
}

fn max_sp1_leaf_witness_size(limits: StatementLimits) -> Option<usize> {
    let node_prefix_bytes = limits
        .max_account_proof_nodes
        .checked_mul(core::mem::size_of::<u32>())?;
    let fixed = SP1_LEAF_WITNESS_DOMAIN
        .len()
        .checked_add(core::mem::size_of::<u32>())?
        .checked_add(limits.max_signed_tx_bytes)?
        .checked_add(8 + 32 + 32)?
        .checked_add(core::mem::size_of::<u8>())?
        .checked_add(core::mem::size_of::<u32>())?
        .checked_add(limits.max_account_proof_node_bytes)?
        .checked_add(core::mem::size_of::<u64>())?
        .checked_add(node_prefix_bytes)?
        .checked_add(limits.max_account_proof_total_bytes)?
        .checked_add(core::mem::size_of::<u32>())?
        .checked_add(limits.max_anchor_header_bytes)?
        .checked_add(32)?
        .checked_add(core::mem::size_of::<u16>())?
        .checked_add(32)?
        .checked_add(core::mem::size_of::<u32>())?
        .checked_add(limits.max_encryption_header_component_bytes)?
        .checked_add(core::mem::size_of::<u32>())?
        .checked_add(limits.max_encryption_header_component_bytes)?
        .checked_add(core::mem::size_of::<u32>())?
        .checked_add(limits.max_ciphertext_bytes)?
        .checked_add(core::mem::size_of::<u32>())?
        .checked_add(limits.max_encryption_scheme_witness_bytes)?;
    Some(fixed)
}

struct Cursor<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn expect_prefix(&mut self, prefix: &[u8]) -> Result<(), Sp1LeafInputError> {
        let got = self.take(prefix.len())?;
        if got == prefix {
            Ok(())
        } else {
            Err(Sp1LeafInputError::DomainMismatch)
        }
    }

    fn read_u8(&mut self) -> Result<u8, Sp1LeafInputError> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u16(&mut self) -> Result<u16, Sp1LeafInputError> {
        Ok(u16::from_be_bytes(self.read_array()?))
    }

    fn read_u32(&mut self) -> Result<u32, Sp1LeafInputError> {
        Ok(u32::from_be_bytes(self.read_array()?))
    }

    fn read_u64(&mut self) -> Result<u64, Sp1LeafInputError> {
        Ok(u64::from_be_bytes(self.read_array()?))
    }

    fn read_u256(&mut self) -> Result<U256, Sp1LeafInputError> {
        Ok(U256::from_be_bytes(self.read_array::<32>()?))
    }

    fn read_b256(&mut self) -> Result<B256, Sp1LeafInputError> {
        Ok(B256::from(self.read_array::<32>()?))
    }

    fn read_bytes(&mut self) -> Result<&'a [u8], Sp1LeafInputError> {
        let len = self.read_u32()? as usize;
        self.take(len)
    }

    fn read_bounded_bytes(
        &mut self,
        max_len: usize,
        label: &str,
    ) -> Result<&'a [u8], Sp1LeafInputError> {
        let bytes = self.read_bytes()?;
        if bytes.len() > max_len {
            return Err(Sp1LeafInputError::MalformedWitness(format!(
                "{label} exceeds limit: {} > {max_len}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    fn read_public_meta(&mut self) -> Result<PublicMeta, Sp1LeafInputError> {
        Ok(PublicMeta::new(
            self.read_u64()?,
            self.read_u256()?,
            self.read_u256()?,
        ))
    }

    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], Sp1LeafInputError> {
        let bytes = self.take(N)?;
        bytes.try_into().map_err(|_| {
            Sp1LeafInputError::MalformedWitness("internal array length mismatch".into())
        })
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Sp1LeafInputError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(Sp1LeafInputError::Truncated)?;
        if end > self.input.len() {
            return Err(Sp1LeafInputError::Truncated);
        }
        let bytes = &self.input[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }

    fn finish(&self) -> Result<(), Sp1LeafInputError> {
        if self.offset == self.input.len() {
            Ok(())
        } else {
            Err(Sp1LeafInputError::TrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};
    use bytes::Bytes as RawBytes;
    use ghostpool_commitments::{CommitmentSuite, Keccak256WireV1};
    use ghostpool_primitives::{
        ChainAnchor, CiphertextCommitment, CommitmentSuiteId, DEFAULT_ADMISSION_DOMAIN_ID,
        DEFAULT_ENCODING_ID, DEFAULT_FORK_RULESET_ID, DEFAULT_STATEMENT_ID, NullifierH2cSuiteId,
        NullifierIndex, PROTOCOL_VERSION, PayloadCommitment, PublicMetaCommitment, TxCommit,
    };
    use ghostpool_proof_types::{
        ProgramIdentity, RemoteProverProfile, SecurityProfile, TrustedSetupKind, VerifierIdentity,
        proof_data::SP1_PROOF_ENVELOPE_ID,
    };

    fn manifest() -> ProofBackendManifest {
        ProofBackendManifest {
            schema_version: ghostpool_proof_types::PROOF_BACKEND_MANIFEST_SCHEMA_VERSION,
            backend_kind: ProofBackendKind::Sp1,
            proof_mode: ProofMode::Sp1Plonk,
            statement_id: RawBytes::from_static(DEFAULT_STATEMENT_ID),
            protocol_version: PROTOCOL_VERSION,
            public_input_encoding_id: RawBytes::from_static(DEFAULT_ENCODING_ID),
            public_input_encoding_hash: Keccak256WireV1.leaf_public_input_encoding_hash(),
            commitment_suite_id: CommitmentSuiteId::default(),
            nullifier_h2c_suite_id: NullifierH2cSuiteId::default(),
            encryption_binding_suite_id:
                EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
            fork_ruleset_id: RawBytes::from_static(DEFAULT_FORK_RULESET_ID),
            admission_domain_id: DEFAULT_ADMISSION_DOMAIN_ID,
            program_identity: ProgramIdentity::Sp1 {
                sp1_version: "v6.1.0".into(),
                guest_elf_hash: B256::repeat_byte(0x11),
                program_vkey_hash: B256::repeat_byte(0x22),
                circuit_vk_hash: Some(B256::repeat_byte(0x33)),
            },
            verifier_identity: VerifierIdentity::new("test/sp1", "0.1.0"),
            proof_serialization_id: RawBytes::from_static(SP1_PROOF_ENVELOPE_ID),
            statement_limits_hash: statement_limits_hash(StatementLimits::default()),
            security: SecurityProfile {
                admission_eligible: false,
                zero_knowledge: true,
                private_witness_to_validator: false,
                trusted_setup: TrustedSetupKind::Universal,
                remote_prover: RemoteProverProfile::LocalOnly,
                dev_or_fake_modes_disabled: true,
                assumptions: "test".into(),
            },
            notes: None,
        }
    }

    fn statement_config(manifest: &ProofBackendManifest) -> StatementConfig {
        StatementConfig {
            admission_domain_id: DEFAULT_ADMISSION_DOMAIN_ID,
            chain_id: 1,
            protocol_version: PROTOCOL_VERSION,
            protocol_binding: manifest.protocol_binding(),
            allow_insecure_fixture_encryption_binding: false,
            limits: StatementLimits::default(),
        }
    }

    fn public_inputs(manifest: &ProofBackendManifest) -> LeafPublicInputs {
        LeafPublicInputs::new(
            NullifierIndex::from_raw(B256::repeat_byte(0x01)),
            PayloadCommitment::from_raw(B256::repeat_byte(0x02)),
            CiphertextCommitment::from_raw(B256::repeat_byte(0x03)),
            PublicMetaCommitment::from_raw(B256::repeat_byte(0x04)),
            TxCommit::from_raw(B256::repeat_byte(0x05)),
            ChainAnchor::new(
                B256::repeat_byte(0x06),
                12,
                B256::repeat_byte(0x07),
                U256::from(8),
            ),
            1,
            manifest.protocol_hash().unwrap(),
            PROTOCOL_VERSION,
        )
    }

    fn witness() -> LeafWitness {
        LeafWitness {
            signed_eip1559_tx: Bytes::from_static(b"\x02signed-tx"),
            public_meta: PublicMeta::new(21_000, U256::from(10), U256::from(2)),
            account_proof: AccountProofWitness {
                account_rlp: Some(vec![0xc0]),
                proof_nodes: vec![Bytes::from_static(b"node")],
            },
            anchor_header_rlp: Bytes::from_static(b"anchor-header-rlp"),
            nullifier_witness: NullifierWitness {
                signing_scalar: SigningScalar::from_bytes([1u8; 32]).unwrap(),
            },
            encryption_binding: EncryptionBindingWitness {
                encryption_header: ghostpool_primitives::EncryptionHeader::new(
                    1,
                    B256::repeat_byte(0x88),
                    vec![1, 2],
                    vec![3, 4],
                ),
                ciphertext: Bytes::from_static(b"ciphertext"),
                scheme_witness: Bytes::from_static(b"scheme-witness"),
            },
        }
    }

    #[test]
    fn sp1_leaf_guest_input_roundtrips() {
        let manifest = manifest();
        let input = Sp1LeafGuestInput::new(
            manifest.clone(),
            statement_config(&manifest),
            public_inputs(&manifest),
            witness(),
        );

        let encoded = encode_sp1_leaf_guest_input(&input).unwrap();
        assert!(encoded.starts_with(SP1_LEAF_GUEST_INPUT_DOMAIN));

        let decoded = decode_sp1_leaf_guest_input(&encoded).unwrap();
        assert_eq!(decoded.manifest, input.manifest);
        assert_eq!(decoded.statement_config, input.statement_config);
        assert_eq!(decoded.public_inputs, input.public_inputs);
        assert_eq!(
            *decoded.witness.nullifier_witness.signing_scalar.to_bytes(),
            *input.witness.nullifier_witness.signing_scalar.to_bytes()
        );
        assert_eq!(
            decoded.witness.encryption_binding,
            input.witness.encryption_binding
        );
    }

    #[test]
    fn sp1_leaf_guest_input_rejects_manifest_protocol_hash_mismatch() {
        let manifest = manifest();
        let mut inputs = public_inputs(&manifest);
        inputs.protocol_hash =
            ghostpool_primitives::ProtocolHash::from_raw(B256::repeat_byte(0xaa));
        let input = Sp1LeafGuestInput::new(
            manifest.clone(),
            statement_config(&manifest),
            inputs,
            witness(),
        );

        assert!(matches!(
            encode_sp1_leaf_guest_input(&input),
            Err(Sp1LeafInputError::ProtocolHashMismatch)
        ));
    }

    #[test]
    fn sp1_leaf_guest_input_rejects_fixture_binding() {
        let manifest = manifest();
        let mut config = statement_config(&manifest);
        config.allow_insecure_fixture_encryption_binding = true;
        let input = Sp1LeafGuestInput::new(
            manifest.clone(),
            config,
            public_inputs(&manifest),
            witness(),
        );

        assert!(matches!(
            encode_sp1_leaf_guest_input(&input),
            Err(Sp1LeafInputError::FixtureEncryptionEnabled)
        ));
    }

    #[test]
    fn sp1_leaf_guest_input_rejects_statement_limits_mismatch() {
        let manifest = manifest();
        let mut config = statement_config(&manifest);
        config.limits.max_account_proof_nodes -= 1;
        let input = Sp1LeafGuestInput::new(
            manifest.clone(),
            config,
            public_inputs(&manifest),
            witness(),
        );

        assert!(matches!(
            encode_sp1_leaf_guest_input(&input),
            Err(Sp1LeafInputError::StatementLimitsMismatch)
        ));
    }

    #[test]
    fn sp1_leaf_guest_input_rejects_oversized_limits_before_witness_decode() {
        let mut manifest = manifest();
        let mut config = statement_config(&manifest);
        config.limits.max_account_proof_nodes = usize::MAX;
        manifest.statement_limits_hash = statement_limits_hash(config.limits);
        config.protocol_binding = manifest.protocol_binding();
        let inputs = public_inputs(&manifest);
        let mut encoded = Vec::new();
        encoded.extend_from_slice(SP1_LEAF_GUEST_INPUT_DOMAIN);
        encode_rmp_field(&mut encoded, &manifest).unwrap();
        encode_rmp_field(&mut encoded, &config).unwrap();
        encode_rmp_field(&mut encoded, &inputs).unwrap();

        let mut malformed_witness = Vec::new();
        malformed_witness.extend_from_slice(SP1_LEAF_WITNESS_DOMAIN);
        encode_bytes(&mut encoded, &malformed_witness);

        assert!(matches!(
            decode_sp1_leaf_guest_input(&encoded),
            Err(Sp1LeafInputError::StatementLimitTooLarge {
                field: "max_account_proof_nodes",
                ..
            })
        ));
    }

    #[test]
    fn sp1_leaf_witness_roundtrips_anchor_header() {
        let encoded = encode_sp1_leaf_witness(&witness()).unwrap();
        let decoded = decode_sp1_leaf_witness(&encoded, StatementLimits::default()).unwrap();
        assert_eq!(decoded.anchor_header_rlp, witness().anchor_header_rlp);
    }

    #[test]
    fn sp1_leaf_witness_rejects_v1_domain() {
        let mut encoded = encode_sp1_leaf_witness(&witness()).unwrap();
        let v1 = b"ghostpool/sp1-leaf-witness/v1";
        encoded[..v1.len()].copy_from_slice(v1);

        assert!(matches!(
            decode_sp1_leaf_witness(&encoded, StatementLimits::default()),
            Err(Sp1LeafInputError::DomainMismatch)
        ));
    }

    #[test]
    fn sp1_leaf_witness_rejects_oversized_anchor_header() {
        let mut w = witness();
        w.anchor_header_rlp = Bytes::from(vec![0u8; MAX_ANCHOR_HEADER_BYTES + 1]);
        let encoded = encode_sp1_leaf_witness(&w).unwrap();

        assert!(matches!(
            decode_sp1_leaf_witness(&encoded, StatementLimits::default()),
            Err(Sp1LeafInputError::MalformedWitness(_))
        ));
    }

    #[test]
    fn sp1_leaf_witness_rejects_trailing_bytes() {
        let mut encoded = encode_sp1_leaf_witness(&witness()).unwrap();
        encoded.push(0);

        assert!(matches!(
            decode_sp1_leaf_witness(&encoded, StatementLimits::default()),
            Err(Sp1LeafInputError::TrailingBytes)
        ));
    }

    #[test]
    fn sp1_leaf_guest_input_rejects_total_size_limit() {
        let manifest = manifest();
        let input = Sp1LeafGuestInput::new(
            manifest.clone(),
            statement_config(&manifest),
            public_inputs(&manifest),
            witness(),
        );
        let encoded = encode_sp1_leaf_guest_input(&input).unwrap();

        assert!(matches!(
            decode_sp1_leaf_guest_input_with_limit(&encoded, encoded.len() - 1),
            Err(Sp1LeafInputError::SizeLimit { .. })
        ));
    }
}
