use alloy_primitives::{B256, Bytes, U256};
use ghostpool_crypto::SigningScalar;
#[cfg(test)]
use ghostpool_primitives::{
    encode_b256, encode_bytes, encode_u8, encode_u16, encode_u64, encode_u256,
};
use ghostpool_statement::{
    AccountProofWitness, EncryptionBindingWitness, LeafWitness, NullifierWitness, StatementLimits,
};
use ghostpool_verifier::{VerifyError, VerifyResult};

/// Native witness proof encoding domain.
///
/// v2 adds the RLP-encoded anchor header witness; v1 proofs fail closed.
pub const NATIVE_WITNESS_DOMAIN: &[u8] = b"ghostpool/native-witness/v2";

/// Native witness encoding identifier.
pub const NATIVE_WITNESS_ENCODING_ID: &[u8] = b"ghostpool/native-witness/v2";

#[cfg(test)]
pub(super) fn encode_native_witness(witness: &LeafWitness) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(NATIVE_WITNESS_DOMAIN);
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
    out
}

pub(super) fn decode_native_witness(
    input: &[u8],
    limits: StatementLimits,
) -> VerifyResult<LeafWitness> {
    if let Some(max_size) = max_native_proof_size(limits)
        && input.len() > max_size
    {
        return Err(VerifyError::MalformedProof(format!(
            "native proof exceeds maximum encoded size: {} > {max_size}",
            input.len()
        )));
    }

    let mut cursor = ProofCursor::new(input);
    cursor.expect_prefix(NATIVE_WITNESS_DOMAIN)?;
    let signed_eip1559_tx = Bytes::from(
        cursor
            .read_bounded_bytes(limits.max_signed_tx_bytes, "signed_eip1559_tx")?
            .to_vec(),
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
            return Err(VerifyError::MalformedProof(format!(
                "invalid account_rlp option tag {other}"
            )));
        }
    };
    let proof_node_count = cursor.read_u64()?;
    let proof_node_count = usize::try_from(proof_node_count)
        .map_err(|_| VerifyError::MalformedProof("proof node count too large".into()))?;
    if proof_node_count > limits.max_account_proof_nodes {
        return Err(VerifyError::MalformedProof(format!(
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
                    VerifyError::MalformedProof("account proof total byte count overflow".into())
                })?;
        if proof_node_total_bytes > limits.max_account_proof_total_bytes {
            return Err(VerifyError::MalformedProof(format!(
                "account proof total bytes exceed limit: {proof_node_total_bytes} > {}",
                limits.max_account_proof_total_bytes
            )));
        }
        proof_nodes.push(Bytes::from(node.to_vec()));
    }
    let anchor_header_rlp = Bytes::from(
        cursor
            .read_bounded_bytes(limits.max_anchor_header_bytes, "anchor_header_rlp")?
            .to_vec(),
    );
    let signing_scalar = SigningScalar::from_bytes(cursor.read_array()?)
        .map_err(|err| VerifyError::MalformedProof(err.to_string()))?;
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
    let ciphertext = Bytes::from(
        cursor
            .read_bounded_bytes(limits.max_ciphertext_bytes, "ciphertext")?
            .to_vec(),
    );
    let scheme_witness = Bytes::from(
        cursor
            .read_bounded_bytes(
                limits.max_encryption_scheme_witness_bytes,
                "encryption_scheme_witness",
            )?
            .to_vec(),
    );
    cursor.expect_end()?;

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

fn max_native_proof_size(limits: StatementLimits) -> Option<usize> {
    let node_prefix_bytes = limits
        .max_account_proof_nodes
        .checked_mul(core::mem::size_of::<u32>())?;
    let fixed = NATIVE_WITNESS_DOMAIN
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

#[cfg(test)]
fn encode_public_meta(out: &mut Vec<u8>, meta: &ghostpool_primitives::PublicMeta) {
    encode_u64(out, meta.gas_limit);
    encode_u256(out, meta.max_fee_per_gas);
    encode_u256(out, meta.max_priority_fee_per_gas);
}

struct ProofCursor<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> ProofCursor<'a> {
    fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    fn expect_prefix(&mut self, prefix: &[u8]) -> VerifyResult<()> {
        let got = self.take(prefix.len())?;
        if got == prefix {
            Ok(())
        } else {
            Err(VerifyError::MalformedProof(
                "native proof domain mismatch".into(),
            ))
        }
    }

    fn read_u8(&mut self) -> VerifyResult<u8> {
        Ok(self.read_array::<1>()?[0])
    }

    fn read_u16(&mut self) -> VerifyResult<u16> {
        Ok(u16::from_be_bytes(self.read_array()?))
    }

    fn read_u32(&mut self) -> VerifyResult<u32> {
        Ok(u32::from_be_bytes(self.read_array()?))
    }

    fn read_u64(&mut self) -> VerifyResult<u64> {
        Ok(u64::from_be_bytes(self.read_array()?))
    }

    fn read_u256(&mut self) -> VerifyResult<U256> {
        Ok(U256::from_be_bytes(self.read_array::<32>()?))
    }

    fn read_b256(&mut self) -> VerifyResult<B256> {
        Ok(B256::from(self.read_array::<32>()?))
    }

    fn read_bytes(&mut self) -> VerifyResult<&'a [u8]> {
        let len = self.read_u32()?;
        let len = usize::try_from(len)
            .map_err(|_| VerifyError::MalformedProof("byte length too large".into()))?;
        self.take(len)
    }

    fn read_bounded_bytes(&mut self, max_len: usize, label: &str) -> VerifyResult<&'a [u8]> {
        let bytes = self.read_bytes()?;
        if bytes.len() > max_len {
            return Err(VerifyError::MalformedProof(format!(
                "{label} exceeds limit: {} > {max_len}",
                bytes.len()
            )));
        }
        Ok(bytes)
    }

    fn read_public_meta(&mut self) -> VerifyResult<ghostpool_primitives::PublicMeta> {
        Ok(ghostpool_primitives::PublicMeta::new(
            self.read_u64()?,
            self.read_u256()?,
            self.read_u256()?,
        ))
    }

    fn read_array<const N: usize>(&mut self) -> VerifyResult<[u8; N]> {
        let bytes = self.take(N)?;
        bytes
            .try_into()
            .map_err(|_| VerifyError::InternalVerifierError("array length mismatch".into()))
    }

    fn take(&mut self, len: usize) -> VerifyResult<&'a [u8]> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or_else(|| VerifyError::MalformedProof("proof cursor overflow".into()))?;
        if end > self.input.len() {
            return Err(VerifyError::MalformedProof("truncated native proof".into()));
        }
        let bytes = &self.input[self.offset..end];
        self.offset = end;
        Ok(bytes)
    }

    fn expect_end(&self) -> VerifyResult<()> {
        if self.offset == self.input.len() {
            Ok(())
        } else {
            Err(VerifyError::MalformedProof(
                "trailing native proof data".into(),
            ))
        }
    }
}
