//! Production encrypted-envelope binding suite.

use alloy_primitives::{B256, keccak256};
use bytes::Bytes;
use chacha20poly1305::{
    ChaCha20Poly1305, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use ghostpool_primitives::{EncryptionBindingContext, EncryptionHeader, encode_b256, encode_bytes};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

use crate::{CompressedSec1Point, CryptoError, SigningScalar, nullifier::point_to_sec1};

/// Production ECIES encryption scheme identifier.
pub const SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID: u16 = 1;
/// Public transcript length: recipient SEC1 + ephemeral SEC1 + AEAD nonce.
pub const ECIES_TRANSCRIPT_LEN: usize = 33 + 33 + 12;
/// AEAD nonce length for ChaCha20-Poly1305.
pub const ECIES_NONCE_LEN: usize = 12;
const DOMAIN_KEY_PROVIDER: &[u8] = b"ghostpool/ecies/key-provider/v1";
const DOMAIN_KDF_SALT: &[u8] = b"ghostpool/ecies/hkdf-salt/v1";
const DOMAIN_KDF_INFO: &[u8] = b"ghostpool/ecies/hkdf-info/v1";
const DOMAIN_AAD: &[u8] = b"ghostpool/ecies/aad/v1";

/// Parsed public ECIES transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EciesTranscript {
    /// Recipient or committee public key.
    pub recipient_public_key: CompressedSec1Point,
    /// Ephemeral public key corresponding to the witness scalar.
    pub ephemeral_public_key: CompressedSec1Point,
    /// Public AEAD nonce.
    pub nonce: [u8; ECIES_NONCE_LEN],
}

impl EciesTranscript {
    /// Encode to the public encryption transcript bytes.
    pub fn encode(self) -> Bytes {
        let mut out = Vec::with_capacity(ECIES_TRANSCRIPT_LEN);
        out.extend_from_slice(self.recipient_public_key.as_bytes());
        out.extend_from_slice(self.ephemeral_public_key.as_bytes());
        out.extend_from_slice(&self.nonce);
        Bytes::from(out)
    }
}

/// Compute the key-provider ID bound into the public encryption header.
pub fn ecies_key_provider_id(recipient_public_key: &CompressedSec1Point) -> B256 {
    let mut input = Vec::with_capacity(DOMAIN_KEY_PROVIDER.len() + 33);
    input.extend_from_slice(DOMAIN_KEY_PROVIDER);
    input.extend_from_slice(recipient_public_key.as_bytes());
    keccak256(input)
}

/// Build the public ECIES transcript for a recipient key, ephemeral scalar, and nonce.
pub fn ecies_transcript(
    recipient_public_key: CompressedSec1Point,
    ephemeral_scalar: &SigningScalar,
    nonce: [u8; ECIES_NONCE_LEN],
) -> EciesTranscript {
    EciesTranscript {
        recipient_public_key,
        ephemeral_public_key: ephemeral_scalar.public_key(),
        nonce,
    }
}

/// Parse and validate a public ECIES transcript from an encryption header.
pub fn parse_ecies_transcript(header: &EncryptionHeader) -> Result<EciesTranscript, CryptoError> {
    if header.scheme_id != SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID {
        return Err(CryptoError::InvalidEncryptionTranscript);
    }
    if header.public_encryption_transcript.len() != ECIES_TRANSCRIPT_LEN {
        return Err(CryptoError::InvalidEncryptionTranscript);
    }

    let transcript = header.public_encryption_transcript.as_ref();
    let mut recipient = [0u8; 33];
    recipient.copy_from_slice(&transcript[..33]);
    let mut ephemeral = [0u8; 33];
    ephemeral.copy_from_slice(&transcript[33..66]);
    let mut nonce = [0u8; ECIES_NONCE_LEN];
    nonce.copy_from_slice(&transcript[66..78]);

    let recipient_public_key = CompressedSec1Point::from_bytes(recipient)?;
    if ecies_key_provider_id(&recipient_public_key) != header.key_provider_id {
        return Err(CryptoError::InvalidEncryptionTranscript);
    }

    Ok(EciesTranscript {
        recipient_public_key,
        ephemeral_public_key: CompressedSec1Point::from_bytes(ephemeral)?,
        nonce,
    })
}

/// Encrypt and authenticate a payload under the production ECIES binding suite.
pub fn ecies_encrypt(
    context: EncryptionBindingContext<'_>,
    payload: &[u8],
    recipient_public_key: CompressedSec1Point,
    ephemeral_scalar: &SigningScalar,
    nonce: [u8; ECIES_NONCE_LEN],
) -> Result<Bytes, CryptoError> {
    let transcript = ecies_transcript(recipient_public_key, ephemeral_scalar, nonce);
    let aad = encryption_aad(context, transcript);
    let key = encryption_key(context, transcript, ephemeral_scalar)?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let nonce = Nonce::from(transcript.nonce);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: payload,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionBindingFailed)?;
    Ok(Bytes::from(ciphertext))
}

/// Decrypt and authenticate a payload under the production ECIES binding suite.
pub fn ecies_decrypt(
    context: EncryptionBindingContext<'_>,
    ciphertext: &[u8],
    recipient_secret: &SigningScalar,
) -> Result<Bytes, CryptoError> {
    let transcript = parse_ecies_transcript(context.encryption_header)?;
    if transcript.recipient_public_key != recipient_secret.public_key() {
        return Err(CryptoError::EncryptionBindingFailed);
    }
    let aad = encryption_aad(context, transcript);
    let key = decryption_key(context, transcript, recipient_secret)?;
    let cipher = ChaCha20Poly1305::new((&*key).into());
    let nonce = Nonce::from(transcript.nonce);
    let payload = cipher
        .decrypt(
            &nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionBindingFailed)?;
    Ok(Bytes::from(payload))
}

/// Verify that ciphertext is the production ECIES encryption of the hidden payload.
pub fn verify_ecies_binding(
    context: EncryptionBindingContext<'_>,
    payload: &[u8],
    ciphertext: &[u8],
    scheme_witness: &[u8],
) -> Result<(), CryptoError> {
    if scheme_witness.len() != 32 {
        return Err(CryptoError::InvalidEncryptionWitness);
    }
    let mut scalar_bytes = [0u8; 32];
    scalar_bytes.copy_from_slice(scheme_witness);
    let ephemeral_witness = SigningScalar::from_bytes(scalar_bytes)
        .map_err(|_| CryptoError::InvalidEncryptionWitness)?;
    scalar_bytes.zeroize();
    let transcript = parse_ecies_transcript(context.encryption_header)?;
    if ephemeral_witness.public_key() != transcript.ephemeral_public_key {
        return Err(CryptoError::InvalidEncryptionWitness);
    }
    let expected = ecies_encrypt(
        context,
        payload,
        transcript.recipient_public_key,
        &ephemeral_witness,
        transcript.nonce,
    )?;
    if expected.as_ref() != ciphertext {
        return Err(CryptoError::EncryptionBindingFailed);
    }
    Ok(())
}

fn encryption_key(
    context: EncryptionBindingContext<'_>,
    transcript: EciesTranscript,
    ephemeral_scalar: &SigningScalar,
) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
    let shared = ecdh_x_coordinate(ephemeral_scalar, transcript.recipient_public_key)?;
    let aad = encryption_aad(context, transcript);
    let hk = Hkdf::<Sha256>::new(Some(DOMAIN_KDF_SALT), shared.as_ref());
    let mut info = Vec::with_capacity(DOMAIN_KDF_INFO.len() + aad.len());
    info.extend_from_slice(DOMAIN_KDF_INFO);
    info.extend_from_slice(&aad);
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    hk.expand(&info, key.as_mut())
        .map_err(|_| CryptoError::EncryptionBindingFailed)?;
    Ok(key)
}

fn decryption_key(
    context: EncryptionBindingContext<'_>,
    transcript: EciesTranscript,
    recipient_secret: &SigningScalar,
) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
    let shared = ecdh_x_coordinate(recipient_secret, transcript.ephemeral_public_key)?;
    let aad = encryption_aad(context, transcript);
    let hk = Hkdf::<Sha256>::new(Some(DOMAIN_KDF_SALT), shared.as_ref());
    let mut info = Vec::with_capacity(DOMAIN_KDF_INFO.len() + aad.len());
    info.extend_from_slice(DOMAIN_KDF_INFO);
    info.extend_from_slice(&aad);
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    hk.expand(&info, key.as_mut())
        .map_err(|_| CryptoError::EncryptionBindingFailed)?;
    Ok(key)
}

fn encryption_aad(context: EncryptionBindingContext<'_>, transcript: EciesTranscript) -> Vec<u8> {
    let mut out = Vec::new();
    encode_bytes(&mut out, DOMAIN_AAD);
    // Spec §10.2: the AAD embeds the same canonical §7.4 EncryptionContext
    // bytes that the ciphertext commitment hashes, plus the ECIES transcript.
    context.encode_canonical(&mut out);
    encode_b256(
        &mut out,
        ecies_key_provider_id(&transcript.recipient_public_key),
    );
    encode_bytes(&mut out, transcript.recipient_public_key.as_bytes());
    encode_bytes(&mut out, transcript.ephemeral_public_key.as_bytes());
    encode_bytes(&mut out, &transcript.nonce);
    out
}

fn ecdh_x_coordinate(
    ephemeral_scalar: &SigningScalar,
    recipient_public_key: CompressedSec1Point,
) -> Result<zeroize::Zeroizing<[u8; 32]>, CryptoError> {
    let shared = recipient_public_key.to_projective()? * ephemeral_scalar.scalar();
    let encoded = point_to_sec1(shared)?;
    let mut x = zeroize::Zeroizing::new([0u8; 32]);
    x.copy_from_slice(&encoded.as_bytes()[1..]);
    Ok(x)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, U256};
    use ghostpool_primitives::{
        ChainAnchor, EncryptionBindingContext, EncryptionHeader, NullifierIndex, PayloadCommitment,
        PublicMetaCommitment,
    };

    use super::*;

    fn context<'a>(
        header: &'a EncryptionHeader,
        anchor: &'a ChainAnchor,
    ) -> EncryptionBindingContext<'a> {
        EncryptionBindingContext {
            chain_id: 1,
            protocol_version: 1,
            encryption_header: header,
            anchor,
            public_meta_commitment: PublicMetaCommitment::from_raw(B256::repeat_byte(4)),
            nullifier: NullifierIndex::from_raw(B256::repeat_byte(5)),
            payload_commitment: PayloadCommitment::from_raw(B256::repeat_byte(6)),
        }
    }

    #[test]
    fn ecies_binding_round_trips() {
        let recipient_secret = SigningScalar::from_bytes([7u8; 32]).unwrap();
        let recipient = recipient_secret.public_key();
        let ephemeral = SigningScalar::from_bytes([9u8; 32]).unwrap();
        let nonce = [3u8; ECIES_NONCE_LEN];
        let transcript = ecies_transcript(recipient, &ephemeral, nonce);
        let header = EncryptionHeader::new(
            SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
            ecies_key_provider_id(&recipient),
            Bytes::from_static(b"epoch-1"),
            transcript.encode(),
        );
        let anchor = ChainAnchor::new(B256::repeat_byte(1), 7, B256::repeat_byte(2), U256::from(3));
        let payload = b"signed transaction bytes";
        let ciphertext = ecies_encrypt(
            context(&header, &anchor),
            payload,
            recipient,
            &ephemeral,
            nonce,
        )
        .unwrap();

        verify_ecies_binding(
            context(&header, &anchor),
            payload,
            &ciphertext,
            ephemeral.to_bytes().as_ref(),
        )
        .unwrap();
        let decrypted =
            ecies_decrypt(context(&header, &anchor), &ciphertext, &recipient_secret).unwrap();
        assert_eq!(decrypted.as_ref(), payload);
    }

    #[test]
    fn ecies_binding_rejects_wrong_payload() {
        let recipient = SigningScalar::from_bytes([7u8; 32]).unwrap().public_key();
        let ephemeral = SigningScalar::from_bytes([9u8; 32]).unwrap();
        let nonce = [3u8; ECIES_NONCE_LEN];
        let transcript = ecies_transcript(recipient, &ephemeral, nonce);
        let header = EncryptionHeader::new(
            SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
            ecies_key_provider_id(&recipient),
            Bytes::from_static(b"epoch-1"),
            transcript.encode(),
        );
        let anchor = ChainAnchor::new(B256::repeat_byte(1), 7, B256::repeat_byte(2), U256::from(3));
        let ciphertext = ecies_encrypt(
            context(&header, &anchor),
            b"signed transaction bytes",
            recipient,
            &ephemeral,
            nonce,
        )
        .unwrap();

        assert!(matches!(
            verify_ecies_binding(
                context(&header, &anchor),
                b"other",
                &ciphertext,
                ephemeral.to_bytes().as_ref()
            ),
            Err(CryptoError::EncryptionBindingFailed)
        ));
    }

    #[test]
    fn ecies_decrypt_rejects_wrong_recipient() {
        let recipient_secret = SigningScalar::from_bytes([7u8; 32]).unwrap();
        let recipient = recipient_secret.public_key();
        let wrong_recipient = SigningScalar::from_bytes([8u8; 32]).unwrap();
        let ephemeral = SigningScalar::from_bytes([9u8; 32]).unwrap();
        let nonce = [3u8; ECIES_NONCE_LEN];
        let transcript = ecies_transcript(recipient, &ephemeral, nonce);
        let header = EncryptionHeader::new(
            SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
            ecies_key_provider_id(&recipient),
            Bytes::from_static(b"epoch-1"),
            transcript.encode(),
        );
        let anchor = ChainAnchor::new(B256::repeat_byte(1), 7, B256::repeat_byte(2), U256::from(3));
        let ciphertext = ecies_encrypt(
            context(&header, &anchor),
            b"signed transaction bytes",
            recipient,
            &ephemeral,
            nonce,
        )
        .unwrap();

        assert!(matches!(
            ecies_decrypt(context(&header, &anchor), &ciphertext, &wrong_recipient),
            Err(CryptoError::EncryptionBindingFailed)
        ));
    }

    #[test]
    fn ecies_decrypt_rejects_malformed_transcript() {
        let recipient_secret = SigningScalar::from_bytes([7u8; 32]).unwrap();
        let header = EncryptionHeader::new(
            SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
            B256::repeat_byte(0x42),
            Bytes::from_static(b"epoch-1"),
            Bytes::from_static(b"too-short"),
        );
        let anchor = ChainAnchor::new(B256::repeat_byte(1), 7, B256::repeat_byte(2), U256::from(3));

        assert!(matches!(
            ecies_decrypt(
                context(&header, &anchor),
                b"not-real-ciphertext",
                &recipient_secret
            ),
            Err(CryptoError::InvalidEncryptionTranscript)
        ));
    }
}
