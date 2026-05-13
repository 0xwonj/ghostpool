//! SDK-free backend proof payload envelopes.

use bytes::Bytes;
use ghostpool_primitives::{encode_bytes, encode_u8};
use thiserror::Error;

use crate::ProofMode;

/// GhostPool-owned SP1 proof envelope serialization ID.
pub const SP1_PROOF_ENVELOPE_ID: &[u8] = b"ghostpool/sp1-proof-envelope/v1";
/// GhostPool-owned RISC Zero receipt envelope serialization ID.
pub const RISC0_RECEIPT_ENVELOPE_ID: &[u8] = b"ghostpool/risc0-receipt/rmp-serde/v1";

/// Errors from bounded backend proof payload parsing.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProofDataError {
    /// Payload is larger than the caller's configured bound.
    #[error("proof payload exceeds configured limit: len={len}, max={max}")]
    SizeLimit {
        /// Payload length.
        len: usize,
        /// Configured maximum length.
        max: usize,
    },

    /// Payload ended before a complete field could be decoded.
    #[error("truncated proof payload")]
    Truncated,

    /// Payload has bytes after the expected fields.
    #[error("trailing bytes in proof payload")]
    TrailingBytes,

    /// Payload carries the wrong serialization ID.
    #[error("unexpected proof serialization id")]
    SerializationIdMismatch,

    /// Payload carries a proof mode that does not belong to this backend.
    #[error("proof mode is invalid for this backend")]
    InvalidProofMode,

    /// Required payload field is empty.
    #[error("empty required proof payload field: {0}")]
    EmptyField(&'static str),
}

/// Bounded SP1 proof envelope stored inside `LeafProof.data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sp1ProofEnvelope {
    /// SP1 proof mode.
    pub proof_mode: ProofMode,
    /// SP1 SDK version that generated the proof.
    pub sp1_version: String,
    /// Proof bytes accepted by the SP1 verifier for this mode.
    pub proof_bytes: Bytes,
    /// SP1 public-values bytes, expected to equal the GhostPool SP1 journal.
    pub public_values: Bytes,
    /// Optional non-critical provenance/debug metadata.
    pub provenance_metadata: Option<Bytes>,
}

impl Sp1ProofEnvelope {
    /// Encode the envelope into a deterministic GhostPool payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_bytes(&mut out, SP1_PROOF_ENVELOPE_ID);
        encode_proof_mode(&mut out, &self.proof_mode);
        encode_bytes(&mut out, self.sp1_version.as_bytes());
        encode_bytes(&mut out, &self.proof_bytes);
        encode_bytes(&mut out, &self.public_values);
        encode_optional_bytes(&mut out, self.provenance_metadata.as_ref());
        out
    }

    /// Decode the envelope after checking the total payload size.
    pub fn decode(data: &[u8], max_len: usize) -> Result<Self, ProofDataError> {
        ensure_size(data, max_len)?;
        let mut cursor = Cursor::new(data);
        let serialization_id = cursor.read_bytes()?;
        if serialization_id.as_ref() != SP1_PROOF_ENVELOPE_ID {
            return Err(ProofDataError::SerializationIdMismatch);
        }
        let proof_mode = decode_sp1_mode(cursor.read_u8()?)?;
        let sp1_version = decode_string(cursor.read_bytes()?)?;
        let proof_bytes = cursor.read_bytes()?;
        let public_values = cursor.read_bytes()?;
        let provenance_metadata = cursor.read_optional_bytes()?;
        cursor.finish()?;

        ensure_non_empty("sp1_version", sp1_version.as_bytes())?;
        ensure_non_empty("proof_bytes", &proof_bytes)?;
        ensure_non_empty("public_values", &public_values)?;

        Ok(Self {
            proof_mode,
            sp1_version,
            proof_bytes,
            public_values,
            provenance_metadata,
        })
    }
}

/// Bounded RISC Zero receipt envelope stored inside `LeafProof.data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Risc0ReceiptEnvelope {
    /// RISC Zero proof mode.
    pub proof_mode: ProofMode,
    /// `risc0-zkvm` version that generated the receipt.
    pub risc0_zkvm_version: String,
    /// Serialized RISC Zero receipt bytes using the configured codec.
    pub receipt_bytes: Bytes,
    /// Optional non-critical provenance/debug metadata.
    pub provenance_metadata: Option<Bytes>,
}

impl Risc0ReceiptEnvelope {
    /// Encode the envelope into a deterministic GhostPool payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_bytes(&mut out, RISC0_RECEIPT_ENVELOPE_ID);
        encode_proof_mode(&mut out, &self.proof_mode);
        encode_bytes(&mut out, self.risc0_zkvm_version.as_bytes());
        encode_bytes(&mut out, &self.receipt_bytes);
        encode_optional_bytes(&mut out, self.provenance_metadata.as_ref());
        out
    }

    /// Decode the envelope after checking the total payload size.
    pub fn decode(data: &[u8], max_len: usize) -> Result<Self, ProofDataError> {
        ensure_size(data, max_len)?;
        let mut cursor = Cursor::new(data);
        let serialization_id = cursor.read_bytes()?;
        if serialization_id.as_ref() != RISC0_RECEIPT_ENVELOPE_ID {
            return Err(ProofDataError::SerializationIdMismatch);
        }
        let proof_mode = decode_risc0_mode(cursor.read_u8()?)?;
        let risc0_zkvm_version = decode_string(cursor.read_bytes()?)?;
        let receipt_bytes = cursor.read_bytes()?;
        let provenance_metadata = cursor.read_optional_bytes()?;
        cursor.finish()?;

        ensure_non_empty("risc0_zkvm_version", risc0_zkvm_version.as_bytes())?;
        ensure_non_empty("receipt_bytes", &receipt_bytes)?;

        Ok(Self {
            proof_mode,
            risc0_zkvm_version,
            receipt_bytes,
            provenance_metadata,
        })
    }
}

fn ensure_size(data: &[u8], max_len: usize) -> Result<(), ProofDataError> {
    if data.len() <= max_len {
        Ok(())
    } else {
        Err(ProofDataError::SizeLimit {
            len: data.len(),
            max: max_len,
        })
    }
}

fn ensure_non_empty(label: &'static str, value: &[u8]) -> Result<(), ProofDataError> {
    if value.is_empty() {
        Err(ProofDataError::EmptyField(label))
    } else {
        Ok(())
    }
}

fn decode_string(bytes: Bytes) -> Result<String, ProofDataError> {
    String::from_utf8(bytes.to_vec()).map_err(|_| ProofDataError::Truncated)
}

fn encode_optional_bytes(out: &mut Vec<u8>, value: Option<&Bytes>) {
    match value {
        Some(value) => {
            encode_u8(out, 1);
            encode_bytes(out, value);
        }
        None => encode_u8(out, 0),
    }
}

fn encode_proof_mode(out: &mut Vec<u8>, mode: &ProofMode) {
    encode_u8(out, proof_mode_tag(mode));
}

fn proof_mode_tag(mode: &ProofMode) -> u8 {
    match mode {
        ProofMode::Sp1Core => 10,
        ProofMode::Sp1Compressed => 11,
        ProofMode::Sp1Groth16 => 12,
        ProofMode::Sp1Plonk => 13,
        ProofMode::Risc0Composite => 20,
        ProofMode::Risc0Succinct => 21,
        ProofMode::Risc0Groth16 => 22,
        ProofMode::Risc0DevFake => 23,
        _ => 255,
    }
}

fn decode_sp1_mode(tag: u8) -> Result<ProofMode, ProofDataError> {
    match tag {
        10 => Ok(ProofMode::Sp1Core),
        11 => Ok(ProofMode::Sp1Compressed),
        12 => Ok(ProofMode::Sp1Groth16),
        13 => Ok(ProofMode::Sp1Plonk),
        _ => Err(ProofDataError::InvalidProofMode),
    }
}

fn decode_risc0_mode(tag: u8) -> Result<ProofMode, ProofDataError> {
    match tag {
        20 => Ok(ProofMode::Risc0Composite),
        21 => Ok(ProofMode::Risc0Succinct),
        22 => Ok(ProofMode::Risc0Groth16),
        23 => Ok(ProofMode::Risc0DevFake),
        _ => Err(ProofDataError::InvalidProofMode),
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, ProofDataError> {
        let Some(value) = self.data.get(self.pos) else {
            return Err(ProofDataError::Truncated);
        };
        self.pos += 1;
        Ok(*value)
    }

    fn read_bytes(&mut self) -> Result<Bytes, ProofDataError> {
        let len_bytes = self.read_exact(4)?;
        let len = u32::from_be_bytes(
            len_bytes
                .try_into()
                .map_err(|_| ProofDataError::Truncated)?,
        ) as usize;
        let value = self.read_exact(len)?;
        Ok(Bytes::copy_from_slice(value))
    }

    fn read_optional_bytes(&mut self) -> Result<Option<Bytes>, ProofDataError> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.read_bytes()?)),
            _ => Err(ProofDataError::Truncated),
        }
    }

    fn read_exact(&mut self, len: usize) -> Result<&'a [u8], ProofDataError> {
        let end = self.pos.checked_add(len).ok_or(ProofDataError::Truncated)?;
        if end > self.data.len() {
            return Err(ProofDataError::Truncated);
        }
        let value = &self.data[self.pos..end];
        self.pos = end;
        Ok(value)
    }

    fn finish(self) -> Result<(), ProofDataError> {
        if self.pos == self.data.len() {
            Ok(())
        } else {
            Err(ProofDataError::TrailingBytes)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn expected_sp1_bytes(envelope: &Sp1ProofEnvelope) -> Vec<u8> {
        let mut expected = Vec::new();
        encode_bytes(&mut expected, SP1_PROOF_ENVELOPE_ID);
        encode_u8(&mut expected, 13);
        encode_bytes(&mut expected, envelope.sp1_version.as_bytes());
        encode_bytes(&mut expected, &envelope.proof_bytes);
        encode_bytes(&mut expected, &envelope.public_values);
        encode_u8(&mut expected, 1);
        encode_bytes(
            &mut expected,
            envelope.provenance_metadata.as_ref().unwrap(),
        );
        expected
    }

    fn expected_risc0_bytes(envelope: &Risc0ReceiptEnvelope) -> Vec<u8> {
        let mut expected = Vec::new();
        encode_bytes(&mut expected, RISC0_RECEIPT_ENVELOPE_ID);
        encode_u8(&mut expected, 21);
        encode_bytes(&mut expected, envelope.risc0_zkvm_version.as_bytes());
        encode_bytes(&mut expected, &envelope.receipt_bytes);
        encode_u8(&mut expected, 1);
        encode_bytes(
            &mut expected,
            envelope.provenance_metadata.as_ref().unwrap(),
        );
        expected
    }

    #[test]
    fn sp1_proof_envelope_roundtrips() {
        let envelope = Sp1ProofEnvelope {
            proof_mode: ProofMode::Sp1Plonk,
            sp1_version: "6.1.0".into(),
            proof_bytes: Bytes::from_static(b"proof"),
            public_values: Bytes::from_static(b"journal"),
            provenance_metadata: Some(Bytes::from_static(b"fixture")),
        };
        let encoded = envelope.encode();

        assert_eq!(
            Sp1ProofEnvelope::decode(&encoded, encoded.len()).unwrap(),
            envelope
        );
    }

    #[test]
    fn sp1_proof_envelope_matches_explicit_golden_layout() {
        let envelope = Sp1ProofEnvelope {
            proof_mode: ProofMode::Sp1Plonk,
            sp1_version: "6.1.0".into(),
            proof_bytes: Bytes::from_static(b"proof"),
            public_values: Bytes::from_static(b"journal"),
            provenance_metadata: Some(Bytes::from_static(b"fixture")),
        };

        assert_eq!(envelope.encode(), expected_sp1_bytes(&envelope));
    }

    #[test]
    fn sp1_proof_envelope_rejects_wrong_serialization_id() {
        let envelope = Risc0ReceiptEnvelope {
            proof_mode: ProofMode::Risc0Succinct,
            risc0_zkvm_version: "3.0.5".into(),
            receipt_bytes: Bytes::from_static(b"receipt"),
            provenance_metadata: None,
        };
        let encoded = envelope.encode();

        assert!(matches!(
            Sp1ProofEnvelope::decode(&encoded, encoded.len()),
            Err(ProofDataError::SerializationIdMismatch)
        ));
    }

    #[test]
    fn proof_envelope_rejects_oversized_payload_before_parsing() {
        let envelope = Sp1ProofEnvelope {
            proof_mode: ProofMode::Sp1Groth16,
            sp1_version: "6.1.0".into(),
            proof_bytes: Bytes::from_static(b"proof"),
            public_values: Bytes::from_static(b"journal"),
            provenance_metadata: None,
        };
        let encoded = envelope.encode();

        assert!(matches!(
            Sp1ProofEnvelope::decode(&encoded, encoded.len() - 1),
            Err(ProofDataError::SizeLimit { .. })
        ));
    }

    #[test]
    fn sp1_proof_envelope_rejects_risc0_mode_tag() {
        let mut encoded = Vec::new();
        encode_bytes(&mut encoded, SP1_PROOF_ENVELOPE_ID);
        encode_u8(&mut encoded, proof_mode_tag(&ProofMode::Risc0Succinct));
        encode_bytes(&mut encoded, b"6.1.0");
        encode_bytes(&mut encoded, b"proof");
        encode_bytes(&mut encoded, b"journal");
        encode_u8(&mut encoded, 0);

        assert!(matches!(
            Sp1ProofEnvelope::decode(&encoded, encoded.len()),
            Err(ProofDataError::InvalidProofMode)
        ));
    }

    #[test]
    fn sp1_proof_envelope_rejects_truncated_payload() {
        let envelope = Sp1ProofEnvelope {
            proof_mode: ProofMode::Sp1Plonk,
            sp1_version: "6.1.0".into(),
            proof_bytes: Bytes::from_static(b"proof"),
            public_values: Bytes::from_static(b"journal"),
            provenance_metadata: None,
        };
        let mut encoded = envelope.encode();
        encoded.pop();

        assert!(matches!(
            Sp1ProofEnvelope::decode(&encoded, encoded.len()),
            Err(ProofDataError::Truncated)
        ));
    }

    #[test]
    fn risc0_receipt_envelope_roundtrips() {
        let envelope = Risc0ReceiptEnvelope {
            proof_mode: ProofMode::Risc0Succinct,
            risc0_zkvm_version: "3.0.5".into(),
            receipt_bytes: Bytes::from_static(b"receipt"),
            provenance_metadata: Some(Bytes::from_static(b"fixture")),
        };
        let encoded = envelope.encode();

        assert_eq!(
            Risc0ReceiptEnvelope::decode(&encoded, encoded.len()).unwrap(),
            envelope
        );
    }

    #[test]
    fn risc0_receipt_envelope_matches_explicit_golden_layout() {
        let envelope = Risc0ReceiptEnvelope {
            proof_mode: ProofMode::Risc0Succinct,
            risc0_zkvm_version: "3.0.5".into(),
            receipt_bytes: Bytes::from_static(b"receipt"),
            provenance_metadata: Some(Bytes::from_static(b"fixture")),
        };

        assert_eq!(envelope.encode(), expected_risc0_bytes(&envelope));
    }

    #[test]
    fn risc0_receipt_envelope_rejects_oversized_payload_before_parsing() {
        let envelope = Risc0ReceiptEnvelope {
            proof_mode: ProofMode::Risc0Succinct,
            risc0_zkvm_version: "3.0.5".into(),
            receipt_bytes: Bytes::from_static(b"receipt"),
            provenance_metadata: None,
        };
        let encoded = envelope.encode();

        assert!(matches!(
            Risc0ReceiptEnvelope::decode(&encoded, encoded.len() - 1),
            Err(ProofDataError::SizeLimit { .. })
        ));
    }

    #[test]
    fn risc0_receipt_envelope_rejects_sp1_mode_tag() {
        let mut encoded = Vec::new();
        encode_bytes(&mut encoded, RISC0_RECEIPT_ENVELOPE_ID);
        encode_u8(&mut encoded, proof_mode_tag(&ProofMode::Sp1Plonk));
        encode_bytes(&mut encoded, b"3.0.5");
        encode_bytes(&mut encoded, b"receipt");
        encode_u8(&mut encoded, 0);

        assert!(matches!(
            Risc0ReceiptEnvelope::decode(&encoded, encoded.len()),
            Err(ProofDataError::InvalidProofMode)
        ));
    }

    #[test]
    fn risc0_receipt_envelope_rejects_trailing_bytes() {
        let envelope = Risc0ReceiptEnvelope {
            proof_mode: ProofMode::Risc0Succinct,
            risc0_zkvm_version: "3.0.5".into(),
            receipt_bytes: Bytes::from_static(b"receipt"),
            provenance_metadata: None,
        };
        let mut encoded = envelope.encode();
        encoded.push(0);

        assert!(matches!(
            Risc0ReceiptEnvelope::decode(&encoded, encoded.len()),
            Err(ProofDataError::TrailingBytes)
        ));
    }

    #[test]
    fn receipt_envelope_rejects_invalid_option_tag() {
        let mut encoded = Vec::new();
        encode_bytes(&mut encoded, RISC0_RECEIPT_ENVELOPE_ID);
        encode_u8(&mut encoded, proof_mode_tag(&ProofMode::Risc0Succinct));
        encode_bytes(&mut encoded, b"3.0.5");
        encode_bytes(&mut encoded, b"receipt");
        encode_u8(&mut encoded, 2);

        assert!(matches!(
            Risc0ReceiptEnvelope::decode(&encoded, encoded.len()),
            Err(ProofDataError::Truncated)
        ));
    }
}
