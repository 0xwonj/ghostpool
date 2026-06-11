//! Plaintext nullifier DLEQ certificate construction and verification.

use alloy_primitives::B256;
use elliptic_curve::hash2curve::{ExpandMsgXmd, GroupDigest};
use ghostpool_primitives::{encode_b256, encode_bytes, encode_u8, encode_u64};
use k256::elliptic_curve::group::Group;
use k256::{ProjectivePoint, Scalar, Secp256k1};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::nullifier::{
    NullifierH2cSuite, ethereum_address_from_secp256k1_point, parse_scalar, point_to_sec1,
};
use crate::{
    CompressedSec1Point, CryptoError, SigningScalar, SlotBase, SlotId, SlotNullifierGamma,
    derive_gamma,
};

/// GhostPool DLEQ DST.
pub const DLEQ_DST: &[u8] = b"GHOSTPOOL-V1-DLEQ-SECP256K1-SHA256";

/// Chaum-Pedersen / DLEQ proof over secp256k1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DleqProof {
    /// Fiat-Shamir challenge scalar bytes.
    pub challenge: [u8; 32],

    /// Response scalar bytes.
    pub response: [u8; 32],
}

/// Public DLEQ statement for plaintext compatibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DleqStatement {
    /// Hidden account slot.
    pub slot: SlotId,

    /// EIP-2718 transaction type.
    pub tx_type: u8,

    /// Typed transaction signing hash.
    pub tx_signing_hash: B256,

    /// Sender public key.
    pub public_key: CompressedSec1Point,

    /// Slot nullifier group element.
    pub gamma: SlotNullifierGamma,
}

/// Plaintext nullifier certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaintextNullifierCertificate {
    /// Public DLEQ statement.
    pub statement: DleqStatement,

    /// DLEQ proof.
    pub proof: DleqProof,
}

/// Build a DLEQ statement from a secret scalar and slot.
pub fn dleq_statement(
    suite: &impl NullifierH2cSuite,
    secret: &SigningScalar,
    slot: SlotId,
    tx_type: u8,
    tx_signing_hash: B256,
) -> Result<DleqStatement, CryptoError> {
    let base = suite.hash_slot_to_base(&slot)?;
    Ok(DleqStatement {
        slot,
        tx_type,
        tx_signing_hash,
        public_key: secret.public_key(),
        gamma: derive_gamma(secret, &base),
    })
}

/// Prove the DLEQ statement with a caller-supplied nonce.
///
/// This is deterministic for tests. Production callers should provide a fresh
/// random nonce scalar.
#[cfg(any(test, feature = "test-utils"))]
pub fn prove_dleq_with_nonce(
    suite: &impl NullifierH2cSuite,
    secret: &SigningScalar,
    slot: SlotId,
    tx_type: u8,
    tx_signing_hash: B256,
    nonce: &SigningScalar,
) -> Result<PlaintextNullifierCertificate, CryptoError> {
    prove_dleq_inner(suite, secret, slot, tx_type, tx_signing_hash, nonce)
}

/// Prove the DLEQ statement using a freshly sampled nonce scalar.
pub fn prove_dleq<R>(
    suite: &impl NullifierH2cSuite,
    secret: &SigningScalar,
    slot: SlotId,
    tx_type: u8,
    tx_signing_hash: B256,
    rng: &mut R,
) -> Result<PlaintextNullifierCertificate, CryptoError>
where
    R: RngCore + CryptoRng + ?Sized,
{
    let mut nonce_bytes = [0u8; 32];
    loop {
        rng.fill_bytes(&mut nonce_bytes);
        match SigningScalar::from_bytes(nonce_bytes) {
            Ok(nonce) => {
                nonce_bytes.zeroize();
                return prove_dleq_inner(suite, secret, slot, tx_type, tx_signing_hash, &nonce);
            }
            Err(_) => nonce_bytes.zeroize(),
        }
    }
}

/// Verify a plaintext DLEQ certificate.
pub fn verify_dleq(
    suite: &impl NullifierH2cSuite,
    certificate: &PlaintextNullifierCertificate,
) -> Result<(), CryptoError> {
    let base = suite.hash_slot_to_base(&certificate.statement.slot)?;
    let challenge = parse_scalar(&certificate.proof.challenge)?;
    let response = parse_scalar(&certificate.proof.response)?;

    let public_key = certificate.statement.public_key.to_projective()?;
    if ethereum_address_from_secp256k1_point(public_key) != certificate.statement.slot.address {
        return Err(CryptoError::AddressMismatch);
    }

    let gamma = certificate.statement.gamma.0;

    let a = ProjectivePoint::GENERATOR * response - public_key * challenge;
    let b = base.0 * response - gamma * challenge;
    if bool::from(a.is_identity()) || bool::from(b.is_identity()) {
        return Err(CryptoError::DleqVerificationFailed);
    }

    let expected = dleq_challenge(suite, &certificate.statement, &base, a, b)?;

    let expected: [u8; 32] = expected.to_bytes().into();
    if bool::from(expected.ct_eq(&certificate.proof.challenge)) {
        Ok(())
    } else {
        Err(CryptoError::DleqVerificationFailed)
    }
}

fn dleq_challenge(
    suite: &impl NullifierH2cSuite,
    statement: &DleqStatement,
    base: &SlotBase,
    a: ProjectivePoint,
    b: ProjectivePoint,
) -> Result<Scalar, CryptoError> {
    let mut transcript = Vec::new();
    encode_bytes(&mut transcript, DLEQ_DST);
    let suite_id = suite.id();
    encode_bytes(&mut transcript, suite_id.as_bytes());
    encode_b256(
        &mut transcript,
        statement.slot.admission_domain_id.into_inner(),
    );
    encode_u64(&mut transcript, statement.slot.chain_id);
    encode_u8(&mut transcript, statement.slot.protocol_version);
    encode_u8(&mut transcript, statement.tx_type);
    encode_b256(&mut transcript, statement.tx_signing_hash);
    encode_bytes(&mut transcript, statement.slot.address.as_slice());
    encode_u64(&mut transcript, statement.slot.nonce);
    encode_bytes(
        &mut transcript,
        point_to_sec1(ProjectivePoint::GENERATOR)?.as_ref(),
    );
    encode_bytes(&mut transcript, statement.public_key.as_ref());
    encode_bytes(&mut transcript, base.to_compressed_sec1().as_ref());
    encode_bytes(
        &mut transcript,
        statement.gamma.to_compressed_sec1().as_ref(),
    );
    encode_bytes(&mut transcript, point_to_sec1(a)?.as_ref());
    encode_bytes(&mut transcript, point_to_sec1(b)?.as_ref());

    Secp256k1::hash_to_scalar::<ExpandMsgXmd<Sha256>>(&[&transcript], &[DLEQ_DST])
        .map_err(|_| CryptoError::HashToCurveFailed)
}

fn prove_dleq_inner(
    suite: &impl NullifierH2cSuite,
    secret: &SigningScalar,
    slot: SlotId,
    tx_type: u8,
    tx_signing_hash: B256,
    nonce: &SigningScalar,
) -> Result<PlaintextNullifierCertificate, CryptoError> {
    let statement = dleq_statement(suite, secret, slot, tx_type, tx_signing_hash)?;
    let base = suite.hash_slot_to_base(&statement.slot)?;
    let a = ProjectivePoint::GENERATOR * nonce.scalar();
    let b = base.0 * nonce.scalar();
    let challenge = dleq_challenge(suite, &statement, &base, a, b)?;
    let response = nonce.scalar() + challenge * secret.scalar();

    Ok(PlaintextNullifierCertificate {
        statement,
        proof: DleqProof {
            challenge: challenge.to_bytes().into(),
            response: response.to_bytes().into(),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Address, B256, address};
    use ghostpool_primitives::{AdmissionDomainId, NullifierH2cSuiteId};

    use crate::Rfc9380Secp256k1Sha256V1;

    struct AlternateSuiteId;

    impl NullifierH2cSuite for AlternateSuiteId {
        fn id(&self) -> NullifierH2cSuiteId {
            NullifierH2cSuiteId::from_bytes(b"alternate-h2c-suite/v1".to_vec())
        }

        fn hash_slot_to_base(&self, slot: &SlotId) -> Result<SlotBase, CryptoError> {
            Rfc9380Secp256k1Sha256V1.hash_slot_to_base(slot)
        }
    }

    fn h2c_suite() -> Rfc9380Secp256k1Sha256V1 {
        Rfc9380Secp256k1Sha256V1
    }

    fn test_slot() -> SlotId {
        SlotId {
            admission_domain_id: AdmissionDomainId::from_raw(B256::repeat_byte(0xA1)),
            chain_id: 31337,
            protocol_version: 1,
            address: address!("dd6b8b3dc6b7ad97db52f08a275ff4483e024cea"),
            nonce: 7,
        }
    }

    fn test_slot_for(secret: &SigningScalar) -> SlotId {
        SlotId {
            address: secret.ethereum_address(),
            ..test_slot()
        }
    }

    fn valid_certificate() -> PlaintextNullifierCertificate {
        let suite = h2c_suite();
        let secret = SigningScalar::from_u64(7).unwrap();
        let nonce = SigningScalar::from_u64(11).unwrap();
        prove_dleq_with_nonce(
            &suite,
            &secret,
            test_slot_for(&secret),
            0x02,
            B256::repeat_byte(0x44),
            &nonce,
        )
        .unwrap()
    }

    /// Pinned challenge/response vector for the deterministic certificate.
    /// Round-trip tests cannot catch transcript-encoding drift that affects
    /// prover and verifier symmetrically; an external implementation
    /// recomputing the Fiat-Shamir transcript would diverge.
    #[test]
    fn dleq_certificate_matches_pinned_vector() {
        let certificate = valid_certificate();
        assert_eq!(
            alloy_primitives::hex::encode(certificate.proof.challenge),
            "1951854d52fbbc371c6ed23c654ebd7270d1f6e7a6dc8da32a267238680fc42b"
        );
        assert_eq!(
            alloy_primitives::hex::encode(certificate.proof.response),
            "b13aa51d44e22581c707bfa6c5272e2115bdc0559007df76270d1f8ad86e5d38"
        );
        assert_eq!(
            alloy_primitives::hex::encode(
                certificate.statement.gamma.to_compressed_sec1().as_bytes()
            ),
            "02e64d56e6c33841e370c077003063581833d3ef889abd4e3cab3c5893b6395050"
        );
    }

    #[test]
    fn dleq_certificate_verifies_and_rejects_tampering() {
        let suite = h2c_suite();
        let cert = valid_certificate();

        verify_dleq(&suite, &cert).unwrap();

        let mut tampered = cert;
        tampered.statement.slot.nonce += 1;
        assert_eq!(
            verify_dleq(&suite, &tampered),
            Err(CryptoError::DleqVerificationFailed)
        );
    }

    #[test]
    fn dleq_address_mismatch_rejects() {
        let suite = h2c_suite();
        let mut cert = valid_certificate();
        cert.statement.slot.address = Address::ZERO;

        assert_eq!(
            verify_dleq(&suite, &cert),
            Err(CryptoError::AddressMismatch)
        );
    }

    #[test]
    fn dleq_transcript_field_tampering_rejects() {
        let suite = h2c_suite();
        let cert = valid_certificate();

        let mut tampered = cert;
        tampered.statement.tx_signing_hash = B256::repeat_byte(0x45);
        assert_eq!(
            verify_dleq(&suite, &tampered),
            Err(CryptoError::DleqVerificationFailed)
        );

        let mut tampered = cert;
        tampered.statement.slot.admission_domain_id =
            AdmissionDomainId::from_raw(B256::repeat_byte(0xA2));
        assert_eq!(
            verify_dleq(&suite, &tampered),
            Err(CryptoError::DleqVerificationFailed)
        );

        let mut tampered = cert;
        tampered.statement.slot.chain_id += 1;
        assert_eq!(
            verify_dleq(&suite, &tampered),
            Err(CryptoError::DleqVerificationFailed)
        );

        let mut tampered = cert;
        tampered.statement.slot.protocol_version += 1;
        assert_eq!(
            verify_dleq(&suite, &tampered),
            Err(CryptoError::DleqVerificationFailed)
        );
    }

    #[test]
    fn dleq_transcript_binds_h2c_suite_id() {
        let cert = valid_certificate();

        assert_eq!(
            verify_dleq(&AlternateSuiteId, &cert),
            Err(CryptoError::DleqVerificationFailed)
        );
    }

    #[test]
    fn dleq_zero_challenge_and_response_reject_without_panic() {
        let suite = h2c_suite();
        let mut cert = valid_certificate();
        cert.proof.challenge = [0u8; 32];
        cert.proof.response = [0u8; 32];

        assert_eq!(
            verify_dleq(&suite, &cert),
            Err(CryptoError::DleqVerificationFailed)
        );
    }
}
