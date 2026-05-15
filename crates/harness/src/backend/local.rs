//! Local synthetic backend assembly.

use std::sync::Arc;

use alloy_primitives::{Address, U256};
use async_trait::async_trait;
use ghostpool_chain::ethereum::{
    LocalSyntheticAccount, LocalSyntheticBlockSnapshot, LocalSyntheticChainProvider,
    LocalSyntheticChainState, LocalSyntheticSnapshotBuilder,
};
use ghostpool_chain::{BlockInfo, ChainEventSource};
use ghostpool_client::{ChainAccountWitnessProvider, InMemorySignerWitnessProvider};
use ghostpool_crypto::SigningScalar;
use ghostpool_primitives::{ConfirmedNullifierArtifact, DomainBinding};

use crate::{
    BackendCapabilities, ChainBackendKind, GeneratedEip1559TxSource, HarnessBackend, HarnessError,
    HarnessResult, HarnessUser, SharedSignerWitnessProvider, SharedWitnessProvider,
};

/// Local user seed included in the synthetic chain state.
#[derive(Debug, Clone)]
pub struct LocalUserSpec {
    /// Stable user label.
    pub label: String,
    /// User signing scalar.
    pub secret: SigningScalar,
    /// Account nonce at the snapshot block.
    pub nonce: u64,
    /// Account balance at the snapshot block.
    pub balance: U256,
}

impl LocalUserSpec {
    /// Create a local user spec.
    pub fn new(label: impl Into<String>, secret: SigningScalar, nonce: u64, balance: U256) -> Self {
        Self {
            label: label.into(),
            secret,
            nonce,
            balance,
        }
    }

    /// Ethereum address controlled by the account secret.
    pub fn address(&self) -> Address {
        self.secret.ethereum_address()
    }
}

/// Harness backend backed by local synthetic chain state.
pub struct LocalBackend {
    label: String,
    domain: DomainBinding,
    chain: Arc<LocalSyntheticChainProvider>,
    witness_provider: SharedWitnessProvider,
}

impl LocalBackend {
    /// Build a backend from local synthetic chain state.
    pub fn new(domain: DomainBinding, state: LocalSyntheticChainState) -> Self {
        let chain = LocalSyntheticChainProvider::new(state);
        let witness_provider = SharedWitnessProvider::new(Arc::new(
            ChainAccountWitnessProvider::local_synthetic(chain.clone()),
        ));
        Self {
            label: "local-synthetic".into(),
            domain,
            chain,
            witness_provider,
        }
    }

    /// Current local synthetic snapshot.
    pub fn snapshot(&self) -> &LocalSyntheticBlockSnapshot {
        self.chain.current_snapshot()
    }
}

#[async_trait]
impl HarnessBackend for LocalBackend {
    fn kind(&self) -> ChainBackendKind {
        ChainBackendKind::LocalSynthetic
    }

    fn label(&self) -> &str {
        &self.label
    }

    fn confirmation_label(&self) -> &str {
        "local-synthetic"
    }

    fn domain(&self) -> DomainBinding {
        self.domain.clone()
    }

    fn capabilities(&self) -> BackendCapabilities {
        BackendCapabilities::local_synthetic()
    }

    fn chain_event_source(&self) -> HarnessResult<Box<dyn ChainEventSource>> {
        Ok(Box::new(self.chain.chain_event_source()))
    }

    fn witness_provider(&self) -> SharedWitnessProvider {
        self.witness_provider.clone()
    }

    async fn publish_confirmation_block(
        &self,
        confirmed_artifacts: Vec<ConfirmedNullifierArtifact>,
    ) -> HarnessResult<BlockInfo> {
        self.chain
            .publish_confirmation_block(confirmed_artifacts)
            .map_err(HarnessError::from)
    }
}

/// Local execution environment containing one shared backend and multiple users.
pub struct LocalEnv {
    /// Shared local synthetic backend.
    pub backend: Arc<LocalBackend>,
    /// Generated users.
    pub users: Vec<HarnessUser>,
}

impl LocalEnv {
    /// Create a generated local environment with `user_count` independent users.
    pub fn with_generated_users(domain: DomainBinding, user_count: usize) -> HarnessResult<Self> {
        if user_count == 0 {
            return Err(HarnessError::InvalidConfig(
                "local environment requires at least one user".into(),
            ));
        }
        let mut specs = Vec::with_capacity(user_count);
        for index in 0..user_count {
            let mut secret = [0u8; 32];
            secret[31] = (index + 7)
                .try_into()
                .map_err(|_| HarnessError::InvalidConfig("too many generated users".into()))?;
            specs.push(LocalUserSpec::new(
                format!("user-{index}"),
                SigningScalar::from_bytes(secret)?,
                7,
                U256::from(1_000_000_000u64),
            ));
        }

        let mut builder = LocalSyntheticSnapshotBuilder::new(domain.chain_id);
        for spec in specs.iter().cloned() {
            builder = builder.add_account(LocalSyntheticAccount::eoa(
                spec.address(),
                spec.nonce,
                spec.balance,
            ));
        }
        let backend = Arc::new(LocalBackend::new(
            domain.clone(),
            builder.build().map_err(HarnessError::from)?,
        ));
        let users = specs
            .into_iter()
            .map(|spec| {
                let address = spec.address();
                HarnessUser::new(
                    spec.label,
                    address,
                    Box::new(GeneratedEip1559TxSource::for_user(
                        spec.secret.clone(),
                        spec.nonce,
                        1,
                    )),
                    SharedSignerWitnessProvider::new(Arc::new(InMemorySignerWitnessProvider::new(
                        domain.chain_id,
                        spec.secret,
                    ))),
                )
            })
            .collect();

        Ok(Self { backend, users })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghostpool_chain::{AnchorPolicy, ChainEvent};
    use ghostpool_client::{AccountProofRequest, PrivateWitnessProvider};

    #[tokio::test]
    async fn local_witness_lookup_is_block_and_address_scoped() {
        let domain = DomainBinding::local();
        let env = LocalEnv::with_generated_users(domain.clone(), 2).unwrap();
        let mut source = env.backend.chain_event_source().unwrap();
        let event = source.next_event().await.unwrap().unwrap();
        let ChainEvent::NewBlock(event) = event else {
            panic!("local backend should start with a new block");
        };
        let anchor = event.block.anchor();
        assert_eq!(anchor, env.backend.snapshot().anchor);
        let _policy = AnchorPolicy::default();
        let user = &env.users[1];
        let response = env
            .backend
            .witness_provider()
            .account_proof(&AccountProofRequest {
                chain_id: domain.chain_id,
                address: user.address,
                anchor,
            })
            .await
            .unwrap();

        assert!(response.witness.account_rlp.is_some());
    }
}
