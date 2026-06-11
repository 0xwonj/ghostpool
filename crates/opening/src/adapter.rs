//! Opening adapter trait and common authentication helper.

use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_commitments::CommitmentSuite;
use ghostpool_crypto::{
    SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID, SigningScalar, ecies_decrypt,
};
use ghostpool_primitives::EncryptionBindingContext;

use crate::{
    DecryptionTranscript, LifecycleStamp, OpenedPayload, OpeningContext, OpeningError, OpeningState,
};

/// Adapter implemented by concrete encrypted mempool schemes.
#[async_trait]
pub trait OpeningAdapter: Send + Sync {
    /// Decrypt and authenticate ciphertext under `context`.
    ///
    /// The adapter returns only payload bytes. The GhostPool helper below
    /// performs the canonical payload commitment check.
    async fn decrypt(
        &self,
        context: &OpeningContext,
        transcript: &DecryptionTranscript,
    ) -> Result<Bytes, OpeningError>;
}

/// Opening adapter for the secp256k1 ECIES binding used by encrypted envelopes.
#[derive(Debug, Clone)]
pub struct Secp256k1EciesOpeningAdapter {
    recipient_secret: SigningScalar,
}

impl Secp256k1EciesOpeningAdapter {
    /// Create an adapter from the local recipient or committee secret.
    pub fn new(recipient_secret: SigningScalar) -> Self {
        Self { recipient_secret }
    }
}

#[async_trait]
impl OpeningAdapter for Secp256k1EciesOpeningAdapter {
    async fn decrypt(
        &self,
        context: &OpeningContext,
        transcript: &DecryptionTranscript,
    ) -> Result<Bytes, OpeningError> {
        if transcript.scheme_id != SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID {
            return Err(OpeningError::UnsupportedScheme(transcript.scheme_id));
        }
        if transcript.bytes != context.encryption_header.public_encryption_transcript {
            return Err(OpeningError::InvalidCiphertext);
        }

        let binding_context = EncryptionBindingContext {
            chain_id: context.chain_id,
            protocol_version: context.protocol_version,
            encryption_header: &context.encryption_header,
            anchor: &context.anchor,
            public_meta_commitment: context.public_meta_commitment,
            nullifier: context.nullifier,
            payload_commitment: context.payload_commitment,
        };
        ecies_decrypt(binding_context, &context.ciphertext, &self.recipient_secret)
            .map_err(|_| OpeningError::InvalidCiphertext)
    }
}

/// Decrypt a ciphertext and centrally verify the admitted payload commitment.
pub async fn open_and_authenticate<A: OpeningAdapter + ?Sized>(
    adapter: &A,
    suite: &impl CommitmentSuite,
    context: &OpeningContext,
    transcript: &DecryptionTranscript,
    opened_at: LifecycleStamp,
) -> OpeningState {
    let transcript_hash = transcript.hash();
    let payload = match adapter.decrypt(context, transcript).await {
        Ok(payload) => payload,
        Err(err) => {
            return OpeningState::OpenedInvalidCiphertext {
                opened_at,
                reason: err.failure_kind(),
                transcript_hash,
            };
        }
    };

    let payload_commitment =
        suite.payload_commitment(context.chain_id, context.protocol_version, &payload);
    if payload_commitment == context.payload_commitment {
        OpeningState::OpenedValid {
            payload: OpenedPayload {
                payload,
                payload_commitment,
            },
            opened_at,
            transcript_hash,
        }
    } else {
        OpeningState::OpenedInvalidPayloadCommitment {
            opened_at,
            expected: context.payload_commitment,
            actual: payload_commitment,
            transcript_hash,
        }
    }
}

/// Test adapter that treats transcript bytes as the decrypted payload.
#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Clone, Copy, Default)]
pub struct EchoOpeningAdapter;

#[cfg(any(test, feature = "test-utils"))]
#[async_trait]
impl OpeningAdapter for EchoOpeningAdapter {
    async fn decrypt(
        &self,
        context: &OpeningContext,
        transcript: &DecryptionTranscript,
    ) -> Result<Bytes, OpeningError> {
        if transcript.scheme_id != context.encryption_header.scheme_id {
            return Err(OpeningError::UnsupportedScheme(transcript.scheme_id));
        }
        Ok(transcript.bytes.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OpeningFailureKind;
    use alloy_primitives::{B256, U256};
    use ghostpool_commitments::{CiphertextCommitmentInput, CommitmentSuite, Keccak256WireV1};
    use ghostpool_crypto::{
        ECIES_NONCE_LEN, SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID, SigningScalar,
        ecies_encrypt, ecies_key_provider_id, ecies_transcript,
    };
    use ghostpool_primitives::{
        ChainAnchor, DomainBinding, EncryptionBindingContext, EncryptionHeader, LeafProof,
        NullifierIndex, PublicMeta, TxCommit, TxEnvelope, TxEnvelopeBuilder,
    };

    fn envelope_for_payload(payload: &[u8]) -> TxEnvelope {
        let domain = DomainBinding::local();
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x11));
        let anchor = ChainAnchor::new(
            B256::repeat_byte(0x22),
            100,
            B256::repeat_byte(0x33),
            U256::from(10),
        );
        let meta = PublicMeta::new(21_000, U256::from(100), U256::from(2));
        let header = EncryptionHeader::new(7, B256::repeat_byte(0x44), vec![1], vec![2]);
        let ciphertext = Bytes::from_static(b"ciphertext");
        let suite = Keccak256WireV1;
        let payload_commitment = suite.payload_commitment(domain.chain_id, domain.version, payload);
        let meta_commitment = suite.public_meta_commitment(&meta);
        let ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            encryption_header: &header,
            anchor: &anchor,
            public_meta_commitment: meta_commitment,
            nullifier,
            payload_commitment,
            ciphertext: &ciphertext,
        });

        TxEnvelopeBuilder::new()
            .ciphertext(ciphertext)
            .encryption_header(header)
            .payload_commitment(payload_commitment)
            .ciphertext_commitment(ciphertext_commitment)
            .nullifier(nullifier)
            .leaf_proof(LeafProof::new(vec![1]))
            .public_meta(meta)
            .tx_commit(TxCommit::from_raw(B256::repeat_byte(0x55)))
            .anchor(anchor)
            .chain_id(domain.chain_id)
            .protocol_version(domain.version)
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn valid_payload_opens() {
        let envelope = envelope_for_payload(b"payload");
        let suite = Keccak256WireV1;
        let context = OpeningContext::from_envelope(&suite, &envelope);
        let state = open_and_authenticate(
            &EchoOpeningAdapter,
            &suite,
            &context,
            &DecryptionTranscript::new(7, Bytes::from_static(b"payload")),
            LifecycleStamp::at_block(100),
        )
        .await;

        assert!(matches!(state, OpeningState::OpenedValid { .. }));
    }

    #[tokio::test]
    async fn payload_mismatch_is_distinct() {
        let envelope = envelope_for_payload(b"payload");
        let suite = Keccak256WireV1;
        let context = OpeningContext::from_envelope(&suite, &envelope);
        let state = open_and_authenticate(
            &EchoOpeningAdapter,
            &suite,
            &context,
            &DecryptionTranscript::new(7, Bytes::from_static(b"other")),
            LifecycleStamp::at_block(100),
        )
        .await;

        assert!(matches!(
            state,
            OpeningState::OpenedInvalidPayloadCommitment { .. }
        ));
    }

    #[tokio::test]
    async fn decrypt_failure_is_distinct() {
        let envelope = envelope_for_payload(b"payload");
        let suite = Keccak256WireV1;
        let context = OpeningContext::from_envelope(&suite, &envelope);
        let state = open_and_authenticate(
            &EchoOpeningAdapter,
            &suite,
            &context,
            &DecryptionTranscript::new(99, Bytes::from_static(b"payload")),
            LifecycleStamp::at_block(100),
        )
        .await;

        assert!(matches!(
            state,
            OpeningState::OpenedInvalidCiphertext {
                reason: OpeningFailureKind::UnsupportedScheme,
                ..
            }
        ));
    }

    fn ecies_context(
        payload: &[u8],
        recipient: ghostpool_crypto::CompressedSec1Point,
        recipient_secret: &SigningScalar,
    ) -> (OpeningContext, DecryptionTranscript) {
        let domain = DomainBinding::local();
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x11));
        let anchor = ChainAnchor::new(
            B256::repeat_byte(0x22),
            100,
            B256::repeat_byte(0x33),
            U256::from(10),
        );
        let meta = PublicMeta::new(21_000, U256::from(100), U256::from(2));
        let suite = Keccak256WireV1;
        let payload_commitment = suite.payload_commitment(domain.chain_id, domain.version, payload);
        let public_meta_commitment = suite.public_meta_commitment(&meta);
        let ephemeral = SigningScalar::from_bytes([9u8; 32]).unwrap();
        let nonce = [3u8; ECIES_NONCE_LEN];
        let transcript = ecies_transcript(recipient, &ephemeral, nonce);
        let header = EncryptionHeader::new(
            SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
            ecies_key_provider_id(&recipient),
            Bytes::from_static(b"epoch-1"),
            transcript.encode(),
        );
        assert_eq!(recipient_secret.public_key(), recipient);
        let binding_context = EncryptionBindingContext {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            encryption_header: &header,
            anchor: &anchor,
            public_meta_commitment,
            nullifier,
            payload_commitment,
        };
        let ciphertext =
            ecies_encrypt(binding_context, payload, recipient, &ephemeral, nonce).unwrap();
        let ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            encryption_header: &header,
            anchor: &anchor,
            public_meta_commitment,
            nullifier,
            payload_commitment,
            ciphertext: &ciphertext,
        });

        (
            OpeningContext {
                chain_id: domain.chain_id,
                protocol_version: domain.version,
                encryption_header: header.clone(),
                anchor,
                public_meta_commitment,
                nullifier,
                payload_commitment,
                ciphertext_commitment,
                ciphertext,
            },
            DecryptionTranscript::new(
                SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
                header.public_encryption_transcript,
            ),
        )
    }

    #[tokio::test]
    async fn ecies_opening_adapter_round_trips() {
        let recipient_secret = SigningScalar::from_bytes([11u8; 32]).unwrap();
        let recipient = recipient_secret.public_key();
        let (context, transcript) =
            ecies_context(b"signed eip1559 tx", recipient, &recipient_secret);
        let suite = Keccak256WireV1;
        let state = open_and_authenticate(
            &Secp256k1EciesOpeningAdapter::new(recipient_secret),
            &suite,
            &context,
            &transcript,
            LifecycleStamp::at_block(100),
        )
        .await;

        assert!(matches!(state, OpeningState::OpenedValid { .. }));
    }

    /// Spec §10.2's adversarial case through the REAL ECIES path: the sender
    /// binds `commit(A)` in the encryption context but encrypts payload B.
    /// AEAD authentication succeeds (the AAD matches the envelope context),
    /// so only the central payload-commitment recheck catches the mismatch.
    #[tokio::test]
    async fn real_ecies_open_detects_payload_commitment_mismatch() {
        let recipient_secret = SigningScalar::from_bytes([11u8; 32]).unwrap();
        let recipient = recipient_secret.public_key();
        let domain = DomainBinding::local();
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x11));
        let anchor = ChainAnchor::new(
            B256::repeat_byte(0x22),
            100,
            B256::repeat_byte(0x33),
            U256::from(10),
        );
        let meta = PublicMeta::new(21_000, U256::from(100), U256::from(2));
        let suite = Keccak256WireV1;
        // Commitment binds payload A...
        let committed_payload = b"payload A: proven transaction";
        let payload_commitment =
            suite.payload_commitment(domain.chain_id, domain.version, committed_payload);
        let public_meta_commitment = suite.public_meta_commitment(&meta);
        let ephemeral = SigningScalar::from_bytes([9u8; 32]).unwrap();
        let nonce = [3u8; ECIES_NONCE_LEN];
        let transcript = ecies_transcript(recipient, &ephemeral, nonce);
        let header = EncryptionHeader::new(
            SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
            ecies_key_provider_id(&recipient),
            Bytes::from_static(b"epoch-1"),
            transcript.encode(),
        );
        let binding_context = EncryptionBindingContext {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            encryption_header: &header,
            anchor: &anchor,
            public_meta_commitment,
            nullifier,
            payload_commitment,
        };
        // ...but the ciphertext carries payload B under the same context.
        let ciphertext = ecies_encrypt(
            binding_context,
            b"payload B: different transaction",
            recipient,
            &ephemeral,
            nonce,
        )
        .unwrap();
        let ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            encryption_header: &header,
            anchor: &anchor,
            public_meta_commitment,
            nullifier,
            payload_commitment,
            ciphertext: &ciphertext,
        });
        let context = OpeningContext {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            encryption_header: header.clone(),
            anchor,
            public_meta_commitment,
            nullifier,
            payload_commitment,
            ciphertext_commitment,
            ciphertext,
        };
        let transcript = DecryptionTranscript::new(
            SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
            header.public_encryption_transcript,
        );

        let state = open_and_authenticate(
            &Secp256k1EciesOpeningAdapter::new(recipient_secret),
            &suite,
            &context,
            &transcript,
            LifecycleStamp::at_block(100),
        )
        .await;

        assert!(matches!(
            state,
            OpeningState::OpenedInvalidPayloadCommitment { expected, .. }
                if expected == context.payload_commitment
        ));
    }

    #[tokio::test]
    async fn ecies_opening_adapter_rejects_wrong_recipient() {
        let recipient_secret = SigningScalar::from_bytes([11u8; 32]).unwrap();
        let recipient = recipient_secret.public_key();
        let (context, transcript) =
            ecies_context(b"signed eip1559 tx", recipient, &recipient_secret);
        let wrong_secret = SigningScalar::from_bytes([12u8; 32]).unwrap();

        assert!(matches!(
            Secp256k1EciesOpeningAdapter::new(wrong_secret)
                .decrypt(&context, &transcript)
                .await,
            Err(OpeningError::InvalidCiphertext)
        ));
    }

    #[tokio::test]
    async fn ecies_opening_adapter_rejects_malformed_transcript() {
        let recipient_secret = SigningScalar::from_bytes([11u8; 32]).unwrap();
        let recipient = recipient_secret.public_key();
        let (context, _) = ecies_context(b"signed eip1559 tx", recipient, &recipient_secret);

        assert!(matches!(
            Secp256k1EciesOpeningAdapter::new(recipient_secret)
                .decrypt(
                    &context,
                    &DecryptionTranscript::new(
                        SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
                        Bytes::from_static(b"malformed")
                    )
                )
                .await,
            Err(OpeningError::InvalidCiphertext)
        ));
    }
}
