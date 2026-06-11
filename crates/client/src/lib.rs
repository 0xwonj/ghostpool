//! User-side GhostPool client boundary.
//!
//! This crate owns private witness fetching, local proving orchestration, and
//! envelope preparation on the user's machine. Validator and mempool crates
//! must not depend on this crate.

mod config;
mod envelope;
mod error;
mod prepare;
mod report;
mod request;
mod signer;
mod submit;
mod tx_builder;
mod witness;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

pub use config::ClientConfig;
pub use envelope::{
    ClientEncryptionAdapter, EncryptionBindingRequestContext, EncryptionOutput, EncryptionRequest,
    Secp256k1EciesEncryptionAdapter,
};
pub use error::{ClientError, ClientResult};
pub use report::{ClientPrivacyReport, PreparationReport};
pub use request::{PrepareEncryptedTransactionRequest, PreparedEncryptedTransaction};
#[cfg(any(test, feature = "test-utils"))]
pub use signer::StaticSignerWitnessProvider;
pub use signer::{
    InMemorySignerWitnessProvider, LocalSignerWitnessProvider, SigningWitnessReport,
    SigningWitnessRequest, SigningWitnessResponse,
};
pub use submit::{PreparedTransactionSubmitter, SubmitReceipt};
pub use tx_builder::SignedEip1559TxBuilder;
#[cfg(feature = "chain-provider")]
pub use witness::ChainAccountWitnessProvider;
#[cfg(feature = "json-rpc")]
pub use witness::JsonRpcWitnessProvider;
#[cfg(any(test, feature = "test-utils"))]
pub use witness::StaticWitnessProvider;
pub use witness::{
    AccountProofRequest, AccountProofResponse, AnchorHeaderRequest, AnchorHeaderResponse,
    PrivateWitnessProvider, WitnessProviderKind, WitnessProviderReport,
};

/// Long-lived user-side GhostPool client.
#[derive(Debug, Clone)]
pub struct GhostPoolClient<W, K, P, E, S = ()> {
    config: ClientConfig,
    witness_provider: W,
    signer_witness_provider: K,
    prover: P,
    encryption_adapter: E,
    submitter: S,
}

impl<W, K, P, E> GhostPoolClient<W, K, P, E, ()> {
    /// Create a client without a validator submitter.
    pub fn new(
        config: ClientConfig,
        witness_provider: W,
        signer_witness_provider: K,
        prover: P,
        encryption_adapter: E,
    ) -> Self {
        Self {
            config,
            witness_provider,
            signer_witness_provider,
            prover,
            encryption_adapter,
            submitter: (),
        }
    }
}

impl<W, K, P, E, S> GhostPoolClient<W, K, P, E, S> {
    /// Create a client with an explicit submitter.
    pub fn with_submitter(
        config: ClientConfig,
        witness_provider: W,
        signer_witness_provider: K,
        prover: P,
        encryption_adapter: E,
        submitter: S,
    ) -> Self {
        Self {
            config,
            witness_provider,
            signer_witness_provider,
            prover,
            encryption_adapter,
            submitter,
        }
    }

    /// Client configuration.
    pub const fn config(&self) -> &ClientConfig {
        &self.config
    }

    /// Private witness provider.
    pub const fn witness_provider(&self) -> &W {
        &self.witness_provider
    }

    /// Local signing witness provider.
    pub const fn signer_witness_provider(&self) -> &K {
        &self.signer_witness_provider
    }

    /// Local prover adapter.
    pub const fn prover(&self) -> &P {
        &self.prover
    }

    /// Payload encryption adapter.
    pub const fn encryption_adapter(&self) -> &E {
        &self.encryption_adapter
    }

    /// Optional validator submitter.
    pub const fn submitter(&self) -> &S {
        &self.submitter
    }
}
