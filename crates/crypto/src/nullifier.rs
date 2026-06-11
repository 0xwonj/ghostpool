//! Slot encoding, secp256k1 wrappers, and nullifier derivation.

use alloy_primitives::{Address, keccak256};
use elliptic_curve::hash2curve::{ExpandMsgXmd, GroupDigest};
use ghostpool_primitives::{
    AdmissionDomainId, NullifierH2cSuiteId, encode_b256, encode_bytes, encode_u8, encode_u64,
};
use k256::Secp256k1;
use k256::elliptic_curve::{
    group::{Group, ff::PrimeField},
    sec1::{FromEncodedPoint, ToEncodedPoint},
};
use k256::{AffinePoint, EncodedPoint, ProjectivePoint, Scalar};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::CryptoError;

/// Canonical slot encoding domain.
pub const SLOT_DOMAIN: &[u8] = b"ghostpool/nullifier/v1";
/// RFC 9380 secp256k1 H2C suite identifier.
pub const H2C_SUITE: &[u8] = b"secp256k1_XMD:SHA-256_SSWU_RO_";
/// GhostPool H2C DST.
pub const H2C_DST: &[u8] = b"GHOSTPOOL-V1-NULLIFIER-H2C-SECP256K1_XMD:SHA-256_SSWU_RO_";

/// Hidden account slot identifier used for nullifier derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotId {
    /// Configured GhostPool admission domain.
    pub admission_domain_id: AdmissionDomainId,

    /// EVM chain ID.
    pub chain_id: u64,

    /// GhostPool protocol version.
    pub protocol_version: u8,

    /// Ethereum sender address.
    pub address: Address,

    /// Ethereum account nonce.
    pub nonce: u64,
}

/// Canonical compressed SEC1 secp256k1 point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CompressedSec1Point([u8; 33]);

impl CompressedSec1Point {
    /// Parse and canonicalize a compressed SEC1 point.
    pub fn from_bytes(bytes: [u8; 33]) -> Result<Self, CryptoError> {
        if !matches!(bytes[0], 0x02 | 0x03) {
            return Err(CryptoError::InvalidSec1Encoding);
        }

        let encoded =
            EncodedPoint::from_bytes(bytes).map_err(|_| CryptoError::InvalidSec1Encoding)?;
        let point = AffinePoint::from_encoded_point(&encoded);
        let point = Option::<AffinePoint>::from(point).ok_or(CryptoError::InvalidCurvePoint)?;

        if bool::from(ProjectivePoint::from(point).is_identity()) {
            return Err(CryptoError::IdentityPoint);
        }

        let canonical = point.to_encoded_point(true);
        if canonical.as_bytes() != bytes {
            return Err(CryptoError::InvalidSec1Encoding);
        }

        Ok(Self(bytes))
    }

    /// Borrow bytes.
    pub const fn as_bytes(&self) -> &[u8; 33] {
        &self.0
    }

    pub(crate) fn to_projective(self) -> Result<ProjectivePoint, CryptoError> {
        let encoded =
            EncodedPoint::from_bytes(self.0).map_err(|_| CryptoError::InvalidSec1Encoding)?;
        let point = AffinePoint::from_encoded_point(&encoded);
        let point = Option::<AffinePoint>::from(point).ok_or(CryptoError::InvalidCurvePoint)?;
        Ok(ProjectivePoint::from(point))
    }
}

impl AsRef<[u8]> for CompressedSec1Point {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

/// Nonzero secp256k1 signing scalar.
#[derive(Clone)]
pub struct SigningScalar(Scalar);

impl core::fmt::Debug for SigningScalar {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningScalar(REDACTED)")
    }
}

impl Drop for SigningScalar {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl SigningScalar {
    /// Decode a nonzero scalar from 32-byte big-endian bytes.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self, CryptoError> {
        let scalar = parse_scalar(&bytes)?;
        if bool::from(scalar.is_zero()) {
            return Err(CryptoError::InvalidScalar);
        }
        Ok(Self(scalar))
    }

    /// Sample a random nonzero secp256k1 scalar.
    pub fn random(rng: &mut (impl RngCore + CryptoRng)) -> Result<Self, CryptoError> {
        loop {
            let mut bytes = [0u8; 32];
            rng.fill_bytes(&mut bytes);
            let scalar = Self::from_bytes(bytes);
            bytes.zeroize();
            match scalar {
                Ok(scalar) => return Ok(scalar),
                Err(CryptoError::InvalidScalar) => continue,
                Err(err) => return Err(err),
            }
        }
    }

    /// Construct from a small test scalar.
    #[cfg(any(test, feature = "test-utils"))]
    pub fn from_u64(value: u64) -> Result<Self, CryptoError> {
        let bytes: [u8; 32] = Scalar::from(value).to_bytes().into();
        Self::from_bytes(bytes)
    }

    /// Return the scalar bytes wrapped in a zeroize-on-drop guard.
    pub fn to_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.0.to_bytes().into())
    }

    /// Derive the secp256k1 public key point.
    pub fn public_key(&self) -> CompressedSec1Point {
        point_to_sec1(ProjectivePoint::GENERATOR * self.0)
            .expect("nonzero scalar times generator is non-identity")
    }

    /// Derive the corresponding Ethereum address.
    pub fn ethereum_address(&self) -> Address {
        ethereum_address_from_secp256k1_point(ProjectivePoint::GENERATOR * self.0)
    }

    pub(crate) fn scalar(&self) -> Scalar {
        self.0
    }
}

/// RFC 9380 hash-to-curve slot base.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotBase(pub(crate) ProjectivePoint);

impl SlotBase {
    /// Return compressed SEC1 encoding.
    pub fn to_compressed_sec1(&self) -> CompressedSec1Point {
        point_to_sec1(self.0).expect("hash-to-curve slot base is non-identity")
    }
}

/// Canonical slot nullifier group element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotNullifierGamma(pub(crate) ProjectivePoint);

impl SlotNullifierGamma {
    /// Parse from compressed SEC1 bytes.
    pub fn from_compressed_sec1(point: CompressedSec1Point) -> Result<Self, CryptoError> {
        Ok(Self(point.to_projective()?))
    }

    /// Return compressed SEC1 encoding.
    pub fn to_compressed_sec1(&self) -> CompressedSec1Point {
        point_to_sec1(self.0).expect("nonzero scalar times slot base is non-identity")
    }
}

/// Slot hash-to-curve suite for nullifier derivation.
pub trait NullifierH2cSuite {
    /// Suite identifier.
    fn id(&self) -> NullifierH2cSuiteId;

    /// Hash a slot to a secp256k1 point.
    fn hash_slot_to_base(&self, slot: &SlotId) -> Result<SlotBase, CryptoError>;
}

/// Active v1 RFC 9380 secp256k1 XMD:SHA-256 H2C suite.
#[derive(Debug, Clone, Copy, Default)]
pub struct Rfc9380Secp256k1Sha256V1;

/// Resolved supported nullifier H2C suite.
#[derive(Debug, Clone, Copy)]
pub enum ResolvedNullifierH2cSuite {
    /// Active v1 RFC 9380 secp256k1 XMD:SHA-256 H2C suite.
    Rfc9380Secp256k1Sha256V1(Rfc9380Secp256k1Sha256V1),
}

impl NullifierH2cSuite for ResolvedNullifierH2cSuite {
    fn id(&self) -> NullifierH2cSuiteId {
        match self {
            Self::Rfc9380Secp256k1Sha256V1(suite) => suite.id(),
        }
    }

    fn hash_slot_to_base(&self, slot: &SlotId) -> Result<SlotBase, CryptoError> {
        match self {
            Self::Rfc9380Secp256k1Sha256V1(suite) => suite.hash_slot_to_base(slot),
        }
    }
}

impl NullifierH2cSuite for Rfc9380Secp256k1Sha256V1 {
    fn id(&self) -> NullifierH2cSuiteId {
        NullifierH2cSuiteId::secp256k1_rfc9380_xmd_sha256_v1()
    }

    fn hash_slot_to_base(&self, slot: &SlotId) -> Result<SlotBase, CryptoError> {
        let slot_bytes = encode_slot(slot);
        let point = Secp256k1::hash_from_bytes::<ExpandMsgXmd<Sha256>>(&[&slot_bytes], &[H2C_DST])
            .map_err(|_| CryptoError::HashToCurveFailed)?;

        if bool::from(point.is_identity()) {
            return Err(CryptoError::IdentityPoint);
        }

        Ok(SlotBase(point))
    }
}

/// Resolve a nullifier H2C suite from a typed suite identifier.
pub fn resolve_nullifier_h2c_suite(
    id: &NullifierH2cSuiteId,
) -> Result<ResolvedNullifierH2cSuite, CryptoError> {
    if id.is_secp256k1_rfc9380_xmd_sha256_v1() {
        Ok(ResolvedNullifierH2cSuite::Rfc9380Secp256k1Sha256V1(
            Rfc9380Secp256k1Sha256V1,
        ))
    } else {
        Err(CryptoError::UnsupportedNullifierH2cSuite {
            suite_id: id.to_bytes(),
        })
    }
}

/// Canonically encode a slot.
pub fn encode_slot(slot: &SlotId) -> Vec<u8> {
    let mut out = Vec::new();
    encode_bytes(&mut out, SLOT_DOMAIN);
    encode_b256(&mut out, slot.admission_domain_id.into_inner());
    encode_u64(&mut out, slot.chain_id);
    encode_u8(&mut out, slot.protocol_version);
    encode_bytes(&mut out, slot.address.as_slice());
    encode_u64(&mut out, slot.nonce);
    out
}

/// Derive `Gamma = sk * B_slot`.
pub fn derive_gamma(secret: &SigningScalar, base: &SlotBase) -> SlotNullifierGamma {
    SlotNullifierGamma(base.0 * secret.scalar())
}

pub(crate) fn parse_scalar(bytes: &[u8; 32]) -> Result<Scalar, CryptoError> {
    Option::<Scalar>::from(Scalar::from_repr((*bytes).into())).ok_or(CryptoError::InvalidScalar)
}

pub(crate) fn point_to_sec1(point: ProjectivePoint) -> Result<CompressedSec1Point, CryptoError> {
    if bool::from(point.is_identity()) {
        return Err(CryptoError::IdentityPoint);
    }

    let encoded = AffinePoint::from(point).to_encoded_point(true);
    let bytes: [u8; 33] = encoded
        .as_bytes()
        .try_into()
        .map_err(|_| CryptoError::InvalidSec1Encoding)?;
    CompressedSec1Point::from_bytes(bytes)
}

pub(crate) fn ethereum_address_from_secp256k1_point(point: ProjectivePoint) -> Address {
    let encoded = AffinePoint::from(point).to_encoded_point(false);
    let hash = keccak256(&encoded.as_bytes()[1..]);
    Address::from_slice(&hash.as_slice()[12..])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, address};

    fn test_slot() -> SlotId {
        SlotId {
            admission_domain_id: AdmissionDomainId::from_raw(B256::repeat_byte(0xA1)),
            chain_id: 31337,
            protocol_version: 1,
            address: address!("dd6b8b3dc6b7ad97db52f08a275ff4483e024cea"),
            nonce: 7,
        }
    }

    /// Pinned slot-encoding bytes: round-trip tests cannot catch encoding
    /// drift that affects all parties symmetrically, but a second
    /// implementation recomputing nullifiers would diverge.
    #[test]
    fn slot_encoding_matches_pinned_vector() {
        assert_eq!(
            alloy_primitives::hex::encode(encode_slot(&test_slot())),
            "0000001667686f7374706f6f6c2f6e756c6c69666965722f7631a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a10000000000007a690100000014dd6b8b3dc6b7ad97db52f08a275ff4483e024cea0000000000000007"
        );
    }

    #[test]
    fn slot_encoding_is_deterministic() {
        assert_eq!(encode_slot(&test_slot()), encode_slot(&test_slot()));
        assert_ne!(
            encode_slot(&test_slot()),
            encode_slot(&SlotId {
                nonce: 8,
                ..test_slot()
            })
        );
    }

    #[test]
    fn h2c_and_gamma_are_deterministic() {
        let secret = SigningScalar::from_u64(7).unwrap();
        let base = Rfc9380Secp256k1Sha256V1
            .hash_slot_to_base(&test_slot())
            .unwrap();
        let gamma = derive_gamma(&secret, &base);
        let expected_base = [
            3, 134, 0, 82, 7, 211, 12, 4, 203, 154, 16, 6, 92, 126, 199, 184, 103, 5, 157, 204,
            198, 100, 173, 250, 250, 148, 171, 46, 242, 185, 5, 233, 167,
        ];
        let expected_gamma = [
            3, 26, 192, 55, 43, 165, 184, 163, 7, 39, 107, 231, 121, 53, 167, 162, 81, 132, 152,
            143, 99, 11, 85, 100, 230, 137, 8, 83, 230, 87, 17, 8, 240,
        ];
        assert_eq!(gamma, derive_gamma(&secret, &base));
        assert_eq!(base.to_compressed_sec1().as_bytes(), &expected_base);
        assert_eq!(gamma.to_compressed_sec1().as_bytes(), &expected_gamma);
        assert_eq!(
            secret.ethereum_address(),
            address!("d41c057fd1c78805aac12b0a94a405c0461a6fbb")
        );
        assert_ne!(gamma.to_compressed_sec1().as_ref(), &[0u8; 33]);
    }

    #[test]
    fn compressed_sec1_rejects_uncompressed_prefix() {
        let mut bytes = [0u8; 33];
        bytes[0] = 0x04;
        assert_eq!(
            CompressedSec1Point::from_bytes(bytes),
            Err(CryptoError::InvalidSec1Encoding)
        );
    }

    #[test]
    fn signing_scalar_derives_address() {
        let secret = SigningScalar::from_u64(7).unwrap();
        assert_ne!(secret.ethereum_address(), Address::ZERO);
    }

    struct FixedRng([u8; 32]);

    impl RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            u32::from_be_bytes(self.0[..4].try_into().unwrap())
        }

        fn next_u64(&mut self) -> u64 {
            u64::from_be_bytes(self.0[..8].try_into().unwrap())
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            dest.copy_from_slice(&self.0[..dest.len()]);
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for FixedRng {}

    #[test]
    fn signing_scalar_random_samples_nonzero_scalar() {
        let mut rng = FixedRng([3u8; 32]);
        let secret = SigningScalar::random(&mut rng).unwrap();
        assert_ne!(secret.public_key().as_bytes(), &[0u8; 33]);
    }
}
