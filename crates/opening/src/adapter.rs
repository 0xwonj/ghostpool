//! Opening adapter trait and common authentication helper.

use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_commitments::CommitmentSuite;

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
    use ghostpool_primitives::{
        ChainAnchor, DomainBinding, EncryptionHeader, LeafProof, NullifierIndex, PublicMeta,
        TxCommit, TxEnvelope, TxEnvelopeBuilder,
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
}
