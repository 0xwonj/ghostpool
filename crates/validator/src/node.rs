//! Node — wires pool + chain and owns task lifecycle.
//!
//! # Shutdown Pattern
//!
//! The node uses `CancellationToken` for cooperative cancellation.
//! All spawned tasks have `JoinHandle`s that are joined on shutdown
//! with a timeout. No fire-and-forget spawns.

use std::sync::Arc;
use std::time::Duration;

use ghostpool_chain::{
    BlockEventReceiver, BlockId, ChainAnchorProvider, ChainNotifier, ChainProvider,
    ReorgEventReceiver,
};
use ghostpool_mempool::GhostPool;
use ghostpool_mempool::maintain::{MaintainHandle, spawn_maintainer};
use ghostpool_verifier::LeafVerifier;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::config::NodeConfig;
use crate::error::Error;
use crate::rpc;

/// GhostPool validator node.
///
/// Wires the pool to chain data and owns all spawned task lifecycles.
pub struct Node<C: ChainProvider> {
    pool: Arc<GhostPool>,
    chain: Arc<C>,
    config: NodeConfig,
    maintain: Option<MaintainHandle>,
}

impl<C: ChainProvider> Node<C> {
    /// Create a new node (not yet running).
    pub fn new(
        config: NodeConfig,
        chain: Arc<C>,
        leaf_verifier: Arc<dyn LeafVerifier>,
    ) -> crate::Result<Self> {
        let domain = config.domain_binding();
        let chain_for_pool: Arc<dyn ChainAnchorProvider> = chain.clone();
        config.validate_proof_manifest(leaf_verifier.manifest())?;
        let pool = Arc::new(GhostPool::new(
            config.pool.clone(),
            domain,
            chain_for_pool,
            leaf_verifier,
        )?);

        // Set initial height from chain
        pool.set_block_height(chain.current_height());

        Ok(Self {
            pool,
            chain,
            config,
            maintain: None,
        })
    }

    /// Get a reference to the pool.
    pub fn pool(&self) -> &Arc<GhostPool> {
        &self.pool
    }

    /// Get a reference to the chain provider.
    pub fn chain(&self) -> &Arc<C> {
        &self.chain
    }

    /// Get a reference to the config.
    pub fn config(&self) -> &NodeConfig {
        &self.config
    }
}

impl<C: ChainProvider + ChainNotifier> Node<C> {
    /// Start the node: spawn maintenance, RPC server, and enter the main loop.
    ///
    /// Subscribes to chain events (new blocks, reorgs) and reacts accordingly.
    /// Blocks until `shutdown` is cancelled or a fatal error occurs.
    /// All spawned tasks are joined on shutdown with a 5-second timeout.
    ///
    /// Returns `Error::AlreadyRunning` if called while the node is already running.
    pub async fn run(&mut self, shutdown: CancellationToken) -> crate::Result<()> {
        if self.maintain.is_some() {
            return Err(Error::AlreadyRunning);
        }

        info!(
            chain_id = self.config.domain.chain_id,
            height = self.chain.current_height(),
            "starting ghostpool node"
        );

        // Spawn maintenance task
        let maintain = spawn_maintainer(
            Arc::clone(&self.pool),
            shutdown.child_token(),
            Duration::from_secs(30),
        );
        self.maintain = Some(maintain);

        // Spawn RPC server
        let rpc_handle = rpc::spawn_rpc_server(
            Arc::clone(&self.pool),
            &self.config.rpc,
            shutdown.child_token(),
        );

        // Subscribe to chain events
        let mut block_rx = self.chain.subscribe_new_blocks();
        let mut reorg_rx = self.chain.subscribe_reorgs();
        let mut run_error = None;

        // Main event loop
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                event = block_rx.recv() => {
                    match event {
                        Ok(Some(event)) => self.handle_new_block(&event),
                        Ok(None) => {}
                        Err(err) => {
                            run_error = Some(Error::from(err));
                            break;
                        }
                    }
                }
                event = reorg_rx.recv() => {
                    match event {
                        Ok(Some(event)) => self.handle_reorg(&event),
                        Ok(None) => {}
                        Err(err) => {
                            run_error = Some(Error::from(err));
                            break;
                        }
                    }
                }
            }
        }

        info!("shutting down ghostpool node");
        shutdown.cancel();

        // Graceful shutdown: cancel children and join with timeout
        if let Some(handle) = self.maintain.take() {
            handle.shutdown(Duration::from_secs(5)).await;
        }

        // Wait for RPC server to stop
        let _ = tokio::time::timeout(Duration::from_secs(5), rpc_handle).await;

        if let Some(err) = run_error {
            return Err(err);
        }

        Ok(())
    }

    /// Handle a new canonical block event.
    fn handle_new_block(&self, event: &ghostpool_chain::NewBlockEvent) {
        let block = &event.block;
        info!(
            number = block.number,
            hash = %block.hash,
            confirmed = event.confirmed_nullifier_artifacts.len(),
            "new block"
        );

        if self.is_stale_new_block_event(event) {
            warn!(
                number = block.number,
                hash = %block.hash,
                "ignoring stale new-block event"
            );
            return;
        }

        if let Err(err) = self
            .pool
            .apply_new_block(&event.block, &event.confirmed_nullifier_artifacts)
        {
            warn!(error = %err, number = block.number, "failed to apply new block to pool");
        }
    }

    /// Handle a chain reorganization event.
    fn handle_reorg(&self, event: &ghostpool_chain::ReorgEvent) {
        warn!(
            split_block = event.split_block,
            removed = event.removed.len(),
            added = event.added.len(),
            "chain reorg"
        );

        if let Err(err) = self.pool.apply_reorg(event) {
            warn!(error = %err, split_block = event.split_block, "failed to apply reorg to pool");
        }
    }

    fn is_stale_new_block_event(&self, event: &ghostpool_chain::NewBlockEvent) -> bool {
        !matches!(
            self.chain.block_info(BlockId::Number(event.block.number)),
            Ok(Some(canonical)) if canonical.hash == event.block.hash
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use ghostpool_chain::{BlockInfo, MockChainProvider, NewBlockEvent, ReorgEvent};
    use ghostpool_mempool::NullifierChecker;
    use ghostpool_primitives::{
        CommitmentSuiteId, ConfirmedNullifierArtifact, DomainBinding, NullifierH2cSuiteId,
        NullifierIndex,
    };
    use ghostpool_verifier_backends::InsecureFixtureVerifier;

    fn confirmed_artifact(nullifier: NullifierIndex) -> ConfirmedNullifierArtifact {
        ConfirmedNullifierArtifact::encrypted_envelope(
            &DomainBinding::local(),
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            nullifier,
            None,
            None,
        )
    }

    #[test]
    fn node_creation() {
        let chain = MockChainProvider::new(100);
        let backend = Arc::new(InsecureFixtureVerifier::new());
        let config = NodeConfig::local();

        let node = Node::new(config, chain, backend).unwrap();

        assert_eq!(node.pool().stats().current_height, 100);
    }

    #[tokio::test]
    async fn node_shutdown() {
        let chain = MockChainProvider::new(50);
        let backend = Arc::new(InsecureFixtureVerifier::new());
        let config = NodeConfig::local();

        let mut node = Node::new(config, chain, backend).unwrap();
        let shutdown = CancellationToken::new();

        let cancel = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel.cancel();
        });

        node.run(shutdown).await.unwrap();
    }

    #[tokio::test]
    async fn double_start_rejected() {
        let chain = MockChainProvider::new(50);
        let backend = Arc::new(InsecureFixtureVerifier::new());
        let config = NodeConfig::local();

        let mut node = Node::new(config, chain, backend).unwrap();
        let shutdown = CancellationToken::new();

        let cancel = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            cancel.cancel();
        });

        // First run succeeds
        node.run(shutdown).await.unwrap();

        // Since maintainer was cleaned up on shutdown, start again to set maintain
        let shutdown2 = CancellationToken::new();
        let cancel2 = shutdown2.clone();

        // Simulate the node being in a running state by manually setting maintain
        let maintain = spawn_maintainer(
            Arc::clone(&node.pool),
            cancel2.child_token(),
            Duration::from_secs(60),
        );
        node.maintain = Some(maintain);

        // Second run should fail with AlreadyRunning
        let result = node.run(shutdown2.clone()).await;
        assert!(matches!(result, Err(Error::AlreadyRunning)));

        // Cleanup
        cancel2.cancel();
        if let Some(handle) = node.maintain.take() {
            handle.shutdown(Duration::from_secs(2)).await;
        }
    }

    #[tokio::test]
    async fn node_handles_new_block() {
        let chain = MockChainProvider::new(100);
        let backend = Arc::new(InsecureFixtureVerifier::new());
        let config = NodeConfig::local();

        let mut node = Node::new(config, chain.clone(), backend).unwrap();
        let shutdown = CancellationToken::new();

        let chain_ref = chain.clone();
        let cancel = shutdown.clone();
        tokio::spawn(async move {
            // Give the node time to start
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Emit a new block
            chain_ref.emit_block(NewBlockEvent {
                block: BlockInfo::new(
                    101,
                    B256::repeat_byte(0x01),
                    B256::ZERO,
                    B256::ZERO,
                    1000,
                    alloy_primitives::U256::from(10),
                ),
                confirmed_nullifier_artifacts: vec![],
            });

            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel.cancel();
        });

        node.run(shutdown).await.unwrap();
        assert_eq!(node.pool().stats().current_height, 101);
    }

    #[tokio::test]
    async fn node_handles_block_with_confirmations() {
        let chain = MockChainProvider::new(100);
        let backend = Arc::new(InsecureFixtureVerifier::new());
        let config = NodeConfig::local();

        let mut node = Node::new(config, chain.clone(), backend).unwrap();
        let shutdown = CancellationToken::new();

        let nullifier_bytes = B256::repeat_byte(0xAA);

        let chain_ref = chain.clone();
        let cancel = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;

            chain_ref.emit_block(NewBlockEvent {
                block: BlockInfo::new(
                    101,
                    B256::repeat_byte(0x01),
                    B256::ZERO,
                    B256::ZERO,
                    1000,
                    alloy_primitives::U256::from(10),
                ),
                confirmed_nullifier_artifacts: vec![confirmed_artifact(NullifierIndex::from_raw(
                    nullifier_bytes,
                ))],
            });

            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel.cancel();
        });

        node.run(shutdown).await.unwrap();

        // The nullifier should be in the confirmed set
        let nullifier = NullifierIndex::from_raw(nullifier_bytes);
        assert!(node.pool().is_confirmed(&nullifier));
    }

    #[tokio::test]
    async fn node_handles_reorg() {
        let chain = MockChainProvider::new(100);
        let backend = Arc::new(InsecureFixtureVerifier::new());
        let config = NodeConfig::local();

        let mut node = Node::new(config, chain.clone(), backend).unwrap();
        let pool = Arc::clone(node.pool());

        // Pre-mark a nullifier as confirmed
        let confirmed_nullifier = NullifierIndex::from_raw(B256::repeat_byte(0xBB));
        let removed_block = NewBlockEvent {
            block: BlockInfo::new(
                100,
                B256::repeat_byte(0xA0),
                B256::ZERO,
                B256::ZERO,
                1000,
                alloy_primitives::U256::from(10),
            ),
            confirmed_nullifier_artifacts: vec![confirmed_artifact(confirmed_nullifier)],
        };
        pool.apply_new_block(
            &removed_block.block,
            &removed_block.confirmed_nullifier_artifacts,
        )
        .unwrap();
        assert!(pool.is_confirmed(&confirmed_nullifier));

        let shutdown = CancellationToken::new();
        let chain_ref = chain.clone();
        let cancel = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Emit a reorg that unconfirms the nullifier
            chain_ref.emit_reorg(ReorgEvent {
                split_block: 98,
                removed: vec![
                    NewBlockEvent {
                        block: BlockInfo::new(
                            99,
                            B256::repeat_byte(0x99),
                            B256::ZERO,
                            B256::ZERO,
                            999,
                            alloy_primitives::U256::from(10),
                        ),
                        confirmed_nullifier_artifacts: vec![],
                    },
                    removed_block,
                ],
                added: vec![NewBlockEvent {
                    block: BlockInfo::new(
                        99,
                        B256::repeat_byte(0x99),
                        B256::ZERO,
                        B256::ZERO,
                        999,
                        alloy_primitives::U256::from(10),
                    ),
                    confirmed_nullifier_artifacts: vec![],
                }],
            });

            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel.cancel();
        });

        node.run(shutdown).await.unwrap();

        // The nullifier should no longer be confirmed
        assert!(!pool.is_confirmed(&confirmed_nullifier));
        // Height should update to new tip
        assert_eq!(pool.stats().current_height, 99);
    }

    #[test]
    fn stale_block_event_after_reorg_is_ignored() {
        let chain = MockChainProvider::new(100);
        let backend = Arc::new(InsecureFixtureVerifier::new());
        let config = NodeConfig::local();

        let node = Node::new(config, chain.clone(), backend).unwrap();
        let old_nullifier = NullifierIndex::from_raw(B256::repeat_byte(0xAA));
        let new_nullifier = NullifierIndex::from_raw(B256::repeat_byte(0xBB));
        let old_block = NewBlockEvent {
            block: BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1001,
                alloy_primitives::U256::from(10),
            ),
            confirmed_nullifier_artifacts: vec![confirmed_artifact(old_nullifier)],
        };
        let new_block = NewBlockEvent {
            block: BlockInfo::new(
                101,
                B256::repeat_byte(0x02),
                B256::ZERO,
                B256::ZERO,
                1001,
                alloy_primitives::U256::from(10),
            ),
            confirmed_nullifier_artifacts: vec![confirmed_artifact(new_nullifier)],
        };

        chain.emit_block(old_block.clone());
        chain.emit_reorg(ReorgEvent {
            split_block: 100,
            removed: vec![old_block.clone()],
            added: vec![new_block],
        });
        node.handle_reorg(&ReorgEvent {
            split_block: 100,
            removed: vec![old_block.clone()],
            added: vec![NewBlockEvent {
                block: BlockInfo::new(
                    101,
                    B256::repeat_byte(0x02),
                    B256::ZERO,
                    B256::ZERO,
                    1001,
                    alloy_primitives::U256::from(10),
                ),
                confirmed_nullifier_artifacts: vec![confirmed_artifact(new_nullifier)],
            }],
        });
        assert!(node.pool().is_confirmed(&new_nullifier));
        assert!(!node.pool().is_confirmed(&old_nullifier));

        node.handle_new_block(&old_block);

        assert!(node.pool().is_confirmed(&new_nullifier));
        assert!(!node.pool().is_confirmed(&old_nullifier));
        assert_eq!(node.pool().stats().current_height, 101);
    }
}
