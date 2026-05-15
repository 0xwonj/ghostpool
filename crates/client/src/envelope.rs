//! Client-side encryption boundary for envelope preparation.

use std::sync::Mutex;

use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_crypto::{
    CompressedSec1Point, ECIES_NONCE_LEN, SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
    SigningScalar, ecies_encrypt, ecies_key_provider_id, ecies_transcript, verify_ecies_binding,
};
use ghostpool_primitives::{
    ChainAnchor, EncryptionBindingContext, EncryptionBindingSuiteId, EncryptionHeader,
    NullifierIndex, PayloadCommitment, PublicMetaCommitment,
};
use ghostpool_statement::EncryptionBindingWitness;
use rand_core::{CryptoRng, RngCore};

use crate::{ClientError, ClientResult};

/// Public admission context that the encryption binding must authenticate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionBindingRequestContext {
    /// EVM chain ID.
    pub chain_id: u64,
    /// GhostPool protocol version.
    pub protocol_version: u8,
    /// Exact chain anchor used by this envelope.
    pub anchor: ChainAnchor,
    /// Public metadata commitment.
    pub public_meta_commitment: PublicMetaCommitment,
    /// Slot nullifier index.
    pub nullifier: NullifierIndex,
    /// Hidden payload commitment.
    pub payload_commitment: PayloadCommitment,
}

impl EncryptionBindingRequestContext {
    /// Borrow this request context with the encryption header produced by an adapter.
    pub fn with_header<'a>(
        &'a self,
        encryption_header: &'a EncryptionHeader,
    ) -> EncryptionBindingContext<'a> {
        EncryptionBindingContext {
            chain_id: self.chain_id,
            protocol_version: self.protocol_version,
            encryption_header,
            anchor: &self.anchor,
            public_meta_commitment: self.public_meta_commitment,
            nullifier: self.nullifier,
            payload_commitment: self.payload_commitment,
        }
    }
}

/// Request passed to a client-side encryption adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionRequest {
    /// Plain signed transaction payload.
    pub payload: Bytes,
    /// Encryption binding suite the adapter must implement.
    pub binding_suite_id: EncryptionBindingSuiteId,
    /// Public admission context authenticated by the encryption binding.
    pub binding_context: EncryptionBindingRequestContext,
    /// Adapter-specific recipient or context bytes.
    pub encryption_context: Bytes,
}

/// Encryption adapter output used to assemble a `TxEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionOutput {
    /// Encryption binding suite implemented by this output.
    pub binding_suite_id: EncryptionBindingSuiteId,
    /// Public encryption metadata.
    pub encryption_header: EncryptionHeader,
    /// Encrypted payload bytes.
    pub ciphertext: Bytes,
    /// Scheme-specific private witness bytes for the encryption binding relation.
    pub scheme_witness: Bytes,
    /// Encryption profile label, such as `local-test` or `production`.
    pub encryption_label: String,
    /// Whether this is a production encryption scheme.
    pub production_encryption: bool,
}

impl EncryptionOutput {
    /// Convert the output into the native statement witness shape.
    pub fn to_statement_witness(&self) -> EncryptionBindingWitness {
        EncryptionBindingWitness {
            encryption_header: self.encryption_header.clone(),
            ciphertext: self.ciphertext.to_vec().into(),
            scheme_witness: self.scheme_witness.to_vec().into(),
        }
    }
}

/// Client-side encryption adapter.
#[async_trait]
pub trait ClientEncryptionAdapter: Send + Sync {
    /// Encrypt one transaction payload.
    async fn encrypt(&self, request: &EncryptionRequest) -> ClientResult<EncryptionOutput>;
}

/// Production secp256k1 ECIES adapter for the Milestone 4 binding suite.
#[derive(Debug)]
pub struct Secp256k1EciesEncryptionAdapter<R> {
    recipient_public_key: CompressedSec1Point,
    key_id_or_epoch: Bytes,
    rng: Mutex<R>,
}

impl<R> Secp256k1EciesEncryptionAdapter<R> {
    /// Create an adapter for one recipient or committee public key.
    pub fn new(
        recipient_public_key: CompressedSec1Point,
        key_id_or_epoch: impl Into<Bytes>,
        rng: R,
    ) -> Self {
        Self {
            recipient_public_key,
            key_id_or_epoch: key_id_or_epoch.into(),
            rng: Mutex::new(rng),
        }
    }

    /// Recipient or committee public key.
    pub const fn recipient_public_key(&self) -> CompressedSec1Point {
        self.recipient_public_key
    }
}

#[async_trait]
impl<R> ClientEncryptionAdapter for Secp256k1EciesEncryptionAdapter<R>
where
    R: RngCore + CryptoRng + Send + 'static,
{
    async fn encrypt(&self, request: &EncryptionRequest) -> ClientResult<EncryptionOutput> {
        let supported_suite =
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1();
        if request.binding_suite_id != supported_suite {
            return Err(ClientError::UnsupportedOperation(
                "unsupported encryption binding suite",
            ));
        }
        if request.payload.is_empty() {
            return Err(ClientError::InvalidRequest("payload must not be empty"));
        }

        let mut rng = self
            .rng
            .lock()
            .map_err(|_| ClientError::Encryption("encryption RNG lock poisoned".into()))?;
        let ephemeral = SigningScalar::random(&mut *rng)
            .map_err(|err| ClientError::Encryption(err.to_string()))?;
        let mut nonce = [0u8; ECIES_NONCE_LEN];
        rng.fill_bytes(&mut nonce);
        drop(rng);

        let transcript = ecies_transcript(self.recipient_public_key, &ephemeral, nonce);
        let encryption_header = EncryptionHeader::new(
            SECP256K1_ECIES_CHACHA20POLY1305_SHA256_SCHEME_ID,
            ecies_key_provider_id(&self.recipient_public_key),
            self.key_id_or_epoch.clone(),
            transcript.encode(),
        );
        let binding_context = request.binding_context.with_header(&encryption_header);
        let ciphertext = ecies_encrypt(
            binding_context,
            &request.payload,
            self.recipient_public_key,
            &ephemeral,
            nonce,
        )
        .map_err(|err| ClientError::Encryption(err.to_string()))?;
        let scheme_witness = Bytes::from(ephemeral.to_bytes().to_vec());

        verify_ecies_binding(
            request.binding_context.with_header(&encryption_header),
            &request.payload,
            &ciphertext,
            &scheme_witness,
        )
        .map_err(|err| ClientError::Encryption(err.to_string()))?;

        Ok(EncryptionOutput {
            binding_suite_id: supported_suite,
            encryption_header,
            ciphertext,
            scheme_witness,
            encryption_label: "production-secp256k1-ecies-chacha20poly1305-sha256-v1".into(),
            production_encryption: true,
        })
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, U256};
    use ghostpool_crypto::{SigningScalar, verify_ecies_binding};
    use ghostpool_primitives::{
        ChainAnchor, NullifierIndex, PROTOCOL_VERSION, PayloadCommitment, PublicMetaCommitment,
    };
    use rand_core::{CryptoRng, RngCore};

    use super::*;

    struct FixedRng {
        calls: usize,
    }

    impl RngCore for FixedRng {
        fn next_u32(&mut self) -> u32 {
            0x05050505
        }

        fn next_u64(&mut self) -> u64 {
            0x0505050505050505
        }

        fn fill_bytes(&mut self, dest: &mut [u8]) {
            let value = if self.calls == 0 { 9 } else { 5 };
            dest.fill(value);
            self.calls += 1;
        }

        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(dest);
            Ok(())
        }
    }

    impl CryptoRng for FixedRng {}

    fn request() -> EncryptionRequest {
        EncryptionRequest {
            payload: Bytes::from_static(b"signed eip1559 tx"),
            binding_suite_id: EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(
            ),
            binding_context: EncryptionBindingRequestContext {
                chain_id: 31337,
                protocol_version: PROTOCOL_VERSION,
                anchor: ChainAnchor::new(
                    B256::repeat_byte(0xAA),
                    100,
                    B256::repeat_byte(0xBB),
                    U256::from(7),
                ),
                public_meta_commitment: PublicMetaCommitment::from_raw(B256::repeat_byte(0x11)),
                nullifier: NullifierIndex::from_raw(B256::repeat_byte(0x22)),
                payload_commitment: PayloadCommitment::from_raw(B256::repeat_byte(0x33)),
            },
            encryption_context: Bytes::new(),
        }
    }

    #[tokio::test]
    async fn production_ecies_adapter_emits_verifiable_binding_witness() {
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let adapter = Secp256k1EciesEncryptionAdapter::new(
            recipient,
            Bytes::from_static(b"epoch-1"),
            FixedRng { calls: 0 },
        );
        let request = request();
        let output = adapter.encrypt(&request).await.unwrap();

        assert!(output.production_encryption);
        assert_eq!(output.binding_suite_id, request.binding_suite_id);
        verify_ecies_binding(
            request
                .binding_context
                .with_header(&output.encryption_header),
            &request.payload,
            &output.ciphertext,
            &output.scheme_witness,
        )
        .unwrap();
        assert_eq!(
            output.to_statement_witness().encryption_header,
            output.encryption_header
        );
    }

    #[tokio::test]
    async fn production_ecies_adapter_rejects_wrong_suite() {
        let recipient = SigningScalar::from_bytes([11u8; 32]).unwrap().public_key();
        let adapter = Secp256k1EciesEncryptionAdapter::new(
            recipient,
            Bytes::from_static(b"epoch-1"),
            FixedRng { calls: 0 },
        );
        let mut request = request();
        request.binding_suite_id = EncryptionBindingSuiteId::default();

        assert!(matches!(
            adapter.encrypt(&request).await.unwrap_err(),
            ClientError::UnsupportedOperation(_)
        ));
    }
}
