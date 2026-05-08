//! Binary proof serialization formats (GP02, GP03).
//!
//! Supports both leaf and dependency proofs with a common header.
//! Public values are encoded as BabyBear canonical field elements (4 bytes each).
//! An optional trailing STARK proof blob (bincode-serialized) enables
//! full cryptographic verification at the backend level.
//!
//! **GP03** (current, multi-AIR openvm proofs):
//! ```text
//! Offset | Size  | Content
//! 0      | 4     | Magic: "GP03"
//! 4      | 1     | Proof type: 0x01=leaf, 0x02=dep
//! 5      | 2     | Public values count (u16 BE)
//! 7      | N*4   | Public values (4 bytes each, u32 BE canonical)
//! 7+N*4  | 4     | STARK proof length in bytes (u32 BE, 0 = test-mode)
//! 11+N*4 | var   | STARK proof blob (bincode of openvm Proof<SC>)
//! ```
//!
//! **GP02** (legacy, single-trace p3_uni_stark proofs):
//! Adds `trace_width` (4 bytes) + `log_trace_height` (1 byte) after pv_count.

use p3_field::{PrimeCharacteristicRing, PrimeField32};

use super::config::Val;

/// GP03 magic bytes (current format).
pub const GP03_MAGIC: &[u8; 4] = b"GP03";

/// GP03 header size (before public values): magic(4) + type(1) + pv_count(2) = 7.
pub const GP03_HEADER_SIZE: usize = 7;

/// GP02 magic bytes (legacy format).
pub const GP02_MAGIC: &[u8; 4] = b"GP02";

/// GPv1 magic bytes (legacy leaf proofs).
pub const GPV1_MAGIC: &[u8; 4] = b"GPv1";

/// GP02 header size (before public values).
pub const GP02_HEADER_SIZE: usize = 12;

/// Proof type discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProofType {
    Leaf = 0x01,
    Dep = 0x02,
}

impl ProofType {
    /// Parse from a byte.
    pub fn from_byte(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(Self::Leaf),
            0x02 => Some(Self::Dep),
            _ => None,
        }
    }
}

/// Deserialized GP02 proof header + public values + optional STARK proof blob.
#[derive(Debug, Clone)]
pub struct Gp02Proof {
    /// Proof type (leaf or dep).
    pub proof_type: ProofType,
    /// Total AIR trace width used during proving.
    pub trace_width: u32,
    /// Log2 of trace height.
    pub log_trace_height: u8,
    /// Public values as BabyBear field elements.
    pub public_values: Vec<Val>,
    /// Serialized STARK proof (bincode). Empty for test-mode proofs.
    pub stark_proof_bytes: Vec<u8>,
}

/// Serialize a GP02 proof to bytes (without STARK proof blob).
///
/// Produces a test-mode proof with public values only (stark_proof_len = 0).
pub fn serialize_gp02(
    proof_type: ProofType,
    trace_width: u32,
    log_trace_height: u8,
    public_values: &[Val],
) -> Vec<u8> {
    serialize_gp02_full(
        proof_type,
        trace_width,
        log_trace_height,
        public_values,
        &[],
    )
}

/// Serialize a GP02 proof with an embedded STARK proof blob.
pub fn serialize_gp02_full(
    proof_type: ProofType,
    trace_width: u32,
    log_trace_height: u8,
    public_values: &[Val],
    stark_proof_bytes: &[u8],
) -> Vec<u8> {
    let pv_count = public_values.len() as u16;
    let total_size = GP02_HEADER_SIZE + (public_values.len() * 4) + 4 + stark_proof_bytes.len();
    let mut buf = Vec::with_capacity(total_size);

    // Header
    buf.extend_from_slice(GP02_MAGIC);
    buf.push(proof_type as u8);
    buf.extend_from_slice(&pv_count.to_be_bytes());
    buf.extend_from_slice(&trace_width.to_be_bytes());
    buf.push(log_trace_height);

    // Public values (canonical u32 form, big-endian)
    for val in public_values {
        buf.extend_from_slice(&val.as_canonical_u32().to_be_bytes());
    }

    // STARK proof blob length + data
    buf.extend_from_slice(&(stark_proof_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(stark_proof_bytes);

    buf
}

/// Deserialize a GP02 proof from bytes.
pub fn deserialize_gp02(data: &[u8]) -> Result<Gp02Proof, Gp02Error> {
    if data.len() < GP02_HEADER_SIZE {
        return Err(Gp02Error::TooShort);
    }

    if &data[0..4] != GP02_MAGIC {
        return Err(Gp02Error::BadMagic);
    }

    let proof_type = ProofType::from_byte(data[4]).ok_or(Gp02Error::UnknownProofType(data[4]))?;
    let pv_count = u16::from_be_bytes([data[5], data[6]]) as usize;
    let trace_width = u32::from_be_bytes([data[7], data[8], data[9], data[10]]);
    let log_trace_height = data[11];

    let pv_end = GP02_HEADER_SIZE + pv_count * 4;
    if data.len() < pv_end {
        return Err(Gp02Error::TooShort);
    }

    let mut public_values = Vec::with_capacity(pv_count);
    for i in 0..pv_count {
        let offset = GP02_HEADER_SIZE + i * 4;
        let raw = u32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        public_values.push(Val::from_u32(raw));
    }

    // Parse optional STARK proof blob
    let stark_proof_bytes = if data.len() >= pv_end + 4 {
        let proof_len = u32::from_be_bytes([
            data[pv_end],
            data[pv_end + 1],
            data[pv_end + 2],
            data[pv_end + 3],
        ]) as usize;
        if proof_len > 0 {
            let proof_end = pv_end + 4 + proof_len;
            if data.len() < proof_end {
                return Err(Gp02Error::TooShort);
            }
            data[pv_end + 4..proof_end].to_vec()
        } else {
            Vec::new()
        }
    } else {
        // Legacy GP02 without proof blob (backwards compatible)
        Vec::new()
    };

    Ok(Gp02Proof {
        proof_type,
        trace_width,
        log_trace_height,
        public_values,
        stark_proof_bytes,
    })
}

// -------------------------------------------------------------------------
// GP03 format (current — multi-AIR openvm proofs)
// -------------------------------------------------------------------------

/// Deserialized GP03 proof.
#[derive(Debug, Clone)]
pub struct Gp03Proof {
    /// Proof type (leaf or dep).
    pub proof_type: ProofType,
    /// Public values as BabyBear field elements.
    pub public_values: Vec<Val>,
    /// Serialized STARK proof (bincode). Empty for test-mode proofs.
    pub stark_proof_bytes: Vec<u8>,
}

/// Serialize a GP03 proof to bytes (without STARK proof blob).
///
/// Produces a test-mode proof with public values only (stark_proof_len = 0).
pub fn serialize_gp03(proof_type: ProofType, public_values: &[Val]) -> Vec<u8> {
    serialize_gp03_full(proof_type, public_values, &[])
}

/// Serialize a GP03 proof with an embedded STARK proof blob.
pub fn serialize_gp03_full(
    proof_type: ProofType,
    public_values: &[Val],
    stark_proof_bytes: &[u8],
) -> Vec<u8> {
    let pv_count = public_values.len() as u16;
    let total_size = GP03_HEADER_SIZE + (public_values.len() * 4) + 4 + stark_proof_bytes.len();
    let mut buf = Vec::with_capacity(total_size);

    // Header
    buf.extend_from_slice(GP03_MAGIC);
    buf.push(proof_type as u8);
    buf.extend_from_slice(&pv_count.to_be_bytes());

    // Public values (canonical u32 form, big-endian)
    for val in public_values {
        buf.extend_from_slice(&val.as_canonical_u32().to_be_bytes());
    }

    // STARK proof blob length + data
    buf.extend_from_slice(&(stark_proof_bytes.len() as u32).to_be_bytes());
    buf.extend_from_slice(stark_proof_bytes);

    buf
}

/// Deserialize a GP03 proof from bytes.
pub fn deserialize_gp03(data: &[u8]) -> Result<Gp03Proof, Gp03Error> {
    if data.len() < GP03_HEADER_SIZE {
        return Err(Gp03Error::TooShort);
    }

    if &data[0..4] != GP03_MAGIC {
        return Err(Gp03Error::BadMagic);
    }

    let proof_type = ProofType::from_byte(data[4]).ok_or(Gp03Error::UnknownProofType(data[4]))?;
    let pv_count = u16::from_be_bytes([data[5], data[6]]) as usize;

    let pv_end = GP03_HEADER_SIZE + pv_count * 4;
    if data.len() < pv_end {
        return Err(Gp03Error::TooShort);
    }

    let mut public_values = Vec::with_capacity(pv_count);
    for i in 0..pv_count {
        let offset = GP03_HEADER_SIZE + i * 4;
        let raw = u32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        public_values.push(Val::from_u32(raw));
    }

    // Parse optional STARK proof blob
    let stark_proof_bytes = if data.len() >= pv_end + 4 {
        let proof_len = u32::from_be_bytes([
            data[pv_end],
            data[pv_end + 1],
            data[pv_end + 2],
            data[pv_end + 3],
        ]) as usize;
        if proof_len > 0 {
            let proof_end = pv_end + 4 + proof_len;
            if data.len() < proof_end {
                return Err(Gp03Error::TooShort);
            }
            data[pv_end + 4..proof_end].to_vec()
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    Ok(Gp03Proof {
        proof_type,
        public_values,
        stark_proof_bytes,
    })
}

/// GP03 deserialization errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gp03Error {
    /// Data too short.
    TooShort,
    /// Invalid magic bytes.
    BadMagic,
    /// Unknown proof type byte.
    UnknownProofType(u8),
}

impl std::fmt::Display for Gp03Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => write!(f, "proof data too short for GP03 header"),
            Self::BadMagic => write!(f, "invalid GP03 magic bytes"),
            Self::UnknownProofType(b) => write!(f, "unknown proof type: 0x{b:02x}"),
        }
    }
}

impl std::error::Error for Gp03Error {}

/// Detect proof format from magic bytes.
pub fn detect_format(data: &[u8]) -> Option<ProofFormat> {
    if data.len() < 4 {
        return None;
    }
    match &data[0..4] {
        b"GP03" => Some(ProofFormat::Gp03),
        b"GP02" => Some(ProofFormat::Gp02),
        b"GPv1" => Some(ProofFormat::Gpv1),
        _ => None,
    }
}

/// Proof format discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofFormat {
    /// Legacy format (leaf proofs only).
    Gpv1,
    /// Legacy format (single-trace STARK).
    Gp02,
    /// Current format (multi-AIR openvm STARK).
    Gp03,
}

/// GP02 deserialization errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gp02Error {
    /// Data too short.
    TooShort,
    /// Invalid magic bytes.
    BadMagic,
    /// Unknown proof type byte.
    UnknownProofType(u8),
}

impl std::fmt::Display for Gp02Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => write!(f, "proof data too short for GP02 header"),
            Self::BadMagic => write!(f, "invalid GP02 magic bytes"),
            Self::UnknownProofType(b) => write!(f, "unknown proof type: 0x{b:02x}"),
        }
    }
}

impl std::error::Error for Gp02Error {}

#[cfg(test)]
mod tests {
    use p3_field::PrimeCharacteristicRing;

    use super::*;

    #[test]
    fn roundtrip_empty_public_values() {
        let data = serialize_gp02(ProofType::Leaf, 231, 12, &[]);
        // Header(12) + stark_proof_len(4) = 16
        assert_eq!(data.len(), GP02_HEADER_SIZE + 4);

        let proof = deserialize_gp02(&data).unwrap();
        assert_eq!(proof.proof_type, ProofType::Leaf);
        assert_eq!(proof.trace_width, 231);
        assert_eq!(proof.log_trace_height, 12);
        assert!(proof.public_values.is_empty());
        assert!(proof.stark_proof_bytes.is_empty());
    }

    #[test]
    fn roundtrip_dep_with_values() {
        let values: Vec<Val> = (0..30).map(|i| Val::from_u32(i * 7 + 3)).collect();
        let data = serialize_gp02(ProofType::Dep, 27, 3, &values);

        let proof = deserialize_gp02(&data).unwrap();
        assert_eq!(proof.proof_type, ProofType::Dep);
        assert_eq!(proof.trace_width, 27);
        assert_eq!(proof.log_trace_height, 3);
        assert_eq!(proof.public_values.len(), 30);
        for (a, b) in proof.public_values.iter().zip(values.iter()) {
            assert_eq!(a.as_canonical_u32(), b.as_canonical_u32());
        }
        assert!(proof.stark_proof_bytes.is_empty());
    }

    #[test]
    fn roundtrip_with_stark_proof_blob() {
        let values: Vec<Val> = (0..10).map(Val::from_u32).collect();
        let fake_stark = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03];
        let data = serialize_gp02_full(ProofType::Leaf, 264, 8, &values, &fake_stark);

        let proof = deserialize_gp02(&data).unwrap();
        assert_eq!(proof.stark_proof_bytes, fake_stark);
        assert_eq!(proof.public_values.len(), 10);
    }

    #[test]
    fn too_short_rejected() {
        assert_eq!(deserialize_gp02(&[0; 4]).unwrap_err(), Gp02Error::TooShort);
    }

    #[test]
    fn bad_magic_rejected() {
        let mut data = vec![0u8; GP02_HEADER_SIZE + 4];
        data[0..4].copy_from_slice(b"XXXX");
        assert_eq!(deserialize_gp02(&data).unwrap_err(), Gp02Error::BadMagic);
    }

    #[test]
    fn unknown_proof_type_rejected() {
        let mut data = serialize_gp02(ProofType::Leaf, 10, 3, &[]);
        data[4] = 0xFF;
        assert_eq!(
            deserialize_gp02(&data).unwrap_err(),
            Gp02Error::UnknownProofType(0xFF)
        );
    }

    #[test]
    fn detect_format_gp02() {
        let data = serialize_gp02(ProofType::Dep, 27, 3, &[]);
        assert_eq!(detect_format(&data), Some(ProofFormat::Gp02));
    }

    #[test]
    fn detect_format_gpv1() {
        let mut data = vec![0u8; 176];
        data[0..4].copy_from_slice(b"GPv1");
        assert_eq!(detect_format(&data), Some(ProofFormat::Gpv1));
    }

    #[test]
    fn detect_format_unknown() {
        assert_eq!(detect_format(&[0, 1, 2, 3]), None);
        assert_eq!(detect_format(&[0, 1]), None);
    }

    #[test]
    fn truncated_public_values_rejected() {
        // Header says 10 PVs but data is too short
        let mut data = serialize_gp02(ProofType::Leaf, 10, 3, &[]);
        data[5] = 0;
        data[6] = 10; // claim 10 PVs
        assert_eq!(deserialize_gp02(&data).unwrap_err(), Gp02Error::TooShort);
    }

    #[test]
    fn truncated_stark_proof_rejected() {
        let values: Vec<Val> = vec![Val::from_u32(42)];
        // Claim a 100-byte STARK proof but provide only partial data
        let mut data = serialize_gp02(ProofType::Leaf, 264, 3, &values);
        let pv_end = GP02_HEADER_SIZE + 4; // 1 PV × 4 bytes
        // Overwrite the stark proof len to claim 100 bytes
        data[pv_end..pv_end + 4].copy_from_slice(&100u32.to_be_bytes());
        assert_eq!(deserialize_gp02(&data).unwrap_err(), Gp02Error::TooShort);
    }

    // -- GP03 tests --

    #[test]
    fn gp03_roundtrip_empty_public_values() {
        let data = serialize_gp03(ProofType::Leaf, &[]);
        // Header(7) + stark_proof_len(4) = 11
        assert_eq!(data.len(), GP03_HEADER_SIZE + 4);

        let proof = deserialize_gp03(&data).unwrap();
        assert_eq!(proof.proof_type, ProofType::Leaf);
        assert!(proof.public_values.is_empty());
        assert!(proof.stark_proof_bytes.is_empty());
    }

    #[test]
    fn gp03_roundtrip_dep_with_values() {
        let values: Vec<Val> = (0..30).map(|i| Val::from_u32(i * 7 + 3)).collect();
        let data = serialize_gp03(ProofType::Dep, &values);

        let proof = deserialize_gp03(&data).unwrap();
        assert_eq!(proof.proof_type, ProofType::Dep);
        assert_eq!(proof.public_values.len(), 30);
        for (a, b) in proof.public_values.iter().zip(values.iter()) {
            assert_eq!(a.as_canonical_u32(), b.as_canonical_u32());
        }
        assert!(proof.stark_proof_bytes.is_empty());
    }

    #[test]
    fn gp03_roundtrip_with_stark_proof_blob() {
        let values: Vec<Val> = (0..10).map(Val::from_u32).collect();
        let fake_stark = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03];
        let data = serialize_gp03_full(ProofType::Leaf, &values, &fake_stark);

        let proof = deserialize_gp03(&data).unwrap();
        assert_eq!(proof.stark_proof_bytes, fake_stark);
        assert_eq!(proof.public_values.len(), 10);
    }

    #[test]
    fn gp03_too_short_rejected() {
        assert_eq!(deserialize_gp03(&[0; 4]).unwrap_err(), Gp03Error::TooShort);
    }

    #[test]
    fn gp03_bad_magic_rejected() {
        let mut data = vec![0u8; GP03_HEADER_SIZE + 4];
        data[0..4].copy_from_slice(b"XXXX");
        assert_eq!(deserialize_gp03(&data).unwrap_err(), Gp03Error::BadMagic);
    }

    #[test]
    fn gp03_unknown_proof_type_rejected() {
        let mut data = serialize_gp03(ProofType::Leaf, &[]);
        data[4] = 0xFF;
        assert_eq!(
            deserialize_gp03(&data).unwrap_err(),
            Gp03Error::UnknownProofType(0xFF)
        );
    }

    #[test]
    fn detect_format_gp03() {
        let data = serialize_gp03(ProofType::Dep, &[]);
        assert_eq!(detect_format(&data), Some(ProofFormat::Gp03));
    }

    #[test]
    fn gp03_truncated_public_values_rejected() {
        let mut data = serialize_gp03(ProofType::Leaf, &[]);
        data[5] = 0;
        data[6] = 10; // claim 10 PVs but data too short
        assert_eq!(deserialize_gp03(&data).unwrap_err(), Gp03Error::TooShort);
    }

    #[test]
    fn gp03_truncated_stark_proof_rejected() {
        let values: Vec<Val> = vec![Val::from_u32(42)];
        let mut data = serialize_gp03(ProofType::Leaf, &values);
        let pv_end = GP03_HEADER_SIZE + 4; // 1 PV × 4 bytes
        data[pv_end..pv_end + 4].copy_from_slice(&100u32.to_be_bytes());
        assert_eq!(deserialize_gp03(&data).unwrap_err(), Gp03Error::TooShort);
    }
}
