//! Client-side encryption boundary for envelope preparation.

use async_trait::async_trait;
use bytes::Bytes;
use ghostpool_primitives::EncryptionHeader;

use crate::ClientResult;

/// Request passed to a client-side encryption adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionRequest {
    /// Plain signed transaction payload.
    pub payload: Bytes,
    /// Adapter-specific recipient or context bytes.
    pub encryption_context: Bytes,
}

/// Encryption adapter output used to assemble a `TxEnvelope`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncryptionOutput {
    /// Public encryption metadata.
    pub encryption_header: EncryptionHeader,
    /// Encrypted payload bytes.
    pub ciphertext: Bytes,
    /// Encryption profile label, such as `local-test` or `production`.
    pub encryption_label: String,
    /// Whether this is a production encryption scheme.
    pub production_encryption: bool,
}

/// Client-side encryption adapter.
#[async_trait]
pub trait ClientEncryptionAdapter: Send + Sync {
    /// Encrypt one transaction payload.
    async fn encrypt(&self, request: &EncryptionRequest) -> ClientResult<EncryptionOutput>;
}
