//! User-side GhostPool client boundary.
//!
//! This crate owns private witness fetching, local proving orchestration, and
//! envelope preparation on the user's machine. Validator and mempool crates
//! must not depend on this crate.

mod config;
mod envelope;
mod error;
mod report;
mod request;
mod submit;
mod witness;

#[cfg(any(test, feature = "test-utils"))]
pub mod test_utils;

pub use config::ClientConfig;
pub use envelope::{ClientEncryptionAdapter, EncryptionOutput, EncryptionRequest};
pub use error::{ClientError, ClientResult};
pub use report::{ClientPrivacyReport, PreparationReport};
pub use request::{PrepareEncryptedTransactionRequest, PreparedEncryptedTransaction};
pub use submit::{PreparedTransactionSubmitter, SubmitReceipt};
pub use witness::{
    AccountProofRequest, AccountProofResponse, PrivateWitnessProvider, WitnessProviderKind,
    WitnessProviderReport,
};

/// Long-lived user-side GhostPool client.
#[derive(Debug, Clone)]
pub struct GhostPoolClient<W, P, E, S = ()> {
    config: ClientConfig,
    witness_provider: W,
    prover: P,
    encryption_adapter: E,
    submitter: S,
}

impl<W, P, E> GhostPoolClient<W, P, E, ()> {
    /// Create a client without a validator submitter.
    pub fn new(
        config: ClientConfig,
        witness_provider: W,
        prover: P,
        encryption_adapter: E,
    ) -> Self {
        Self {
            config,
            witness_provider,
            prover,
            encryption_adapter,
            submitter: (),
        }
    }
}

impl<W, P, E, S> GhostPoolClient<W, P, E, S> {
    /// Create a client with an explicit submitter.
    pub fn with_submitter(
        config: ClientConfig,
        witness_provider: W,
        prover: P,
        encryption_adapter: E,
        submitter: S,
    ) -> Self {
        Self {
            config,
            witness_provider,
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
