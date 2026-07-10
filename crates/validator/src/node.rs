//! Node — wires pool + chain and owns task lifecycle.
//!
//! # Shutdown Pattern
//!
//! The node uses `CancellationToken` for cooperative cancellation.
//! All spawned tasks have `JoinHandle`s that are joined on shutdown
//! with a timeout. No fire-and-forget spawns.

use std::sync::Arc;
use std::time::Duration;

use ghostpool_chain::{BlockId, ChainAnchorProvider, ChainEvent, ChainEventSource, ChainProvider};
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
    event_source: Box<dyn ChainEventSource>,
    config: NodeConfig,
    maintain: Option<MaintainHandle>,
}

impl<C: ChainProvider> Node<C> {
    /// Create a stopped node.
    pub fn new(
        config: NodeConfig,
        chain: Arc<C>,
        event_source: Box<dyn ChainEventSource>,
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

        Ok(Self {
            pool,
            chain,
            event_source,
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

impl<C: ChainProvider> Node<C> {
    /// Start the node: spawn maintenance, RPC server, and enter the main loop.
    ///
    /// Consumes ordered canonical chain events and reacts accordingly.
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

        let mut run_error = None;

        // Main event loop
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => break,
                event = self.event_source.next_event() => {
                    match event {
                        Ok(Some(event)) => self.handle_chain_event(&event),
                        Ok(None) => {
                            run_error = Some(Error::ChainEventSourceExhausted);
                            break;
                        }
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

    /// Handle one ordered canonical chain event.
    fn handle_chain_event(&self, event: &ChainEvent) {
        match event {
            ChainEvent::NewBlock(block_event) => {
                let block = &block_event.block;
                info!(
                    number = block.number,
                    hash = %block.hash,
                    confirmed = block_event.confirmed_nullifier_artifacts.len(),
                    "new block"
                );

                if self.is_stale_new_block_event(block_event) {
                    warn!(
                        number = block.number,
                        hash = %block.hash,
                        "ignoring stale new-block event"
                    );
                    return;
                }
            }
            ChainEvent::Reorg(reorg_event) => {
                warn!(
                    split_block = reorg_event.split_block,
                    removed = reorg_event.removed.len(),
                    added = reorg_event.added.len(),
                    "chain reorg"
                );
            }
        }

        match self.pool.apply_chain_event(event) {
            Ok(outcome) => {
                if !outcome.evicted.is_empty() || outcome.expired_unopened > 0 {
                    info!(
                        evicted = outcome.evicted.len(),
                        expired_unopened = outcome.expired_unopened,
                        "evicted stale-anchored pool entries"
                    );
                }
            }
            Err(err) => match event {
                ChainEvent::NewBlock(event) => {
                    warn!(
                        error = %err,
                        number = event.block.number,
                        "failed to apply chain event to pool"
                    );
                }
                ChainEvent::Reorg(event) => {
                    warn!(
                        error = %err,
                        split_block = event.split_block,
                        "failed to apply chain event to pool"
                    );
                }
            },
        }
    }

    fn is_stale_new_block_event(&self, event: &ghostpool_chain::NewBlockEvent) -> bool {
        // Treat the event as stale only when the provider positively reports a
        // DIFFERENT canonical block at this height. A not-yet-indexed block
        // (`Ok(None)`) or a transient provider error (`Err`) must not drop the
        // event and its confirmed-nullifier artifacts, which would silently
        // disable replay protection (spec §13.2) whenever the provider lags the
        // event stream.
        matches!(
            self.chain.block_info(BlockId::Number(event.block.number)),
            Ok(Some(canonical)) if canonical.hash != event.block.hash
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

    fn new_test_node(chain: Arc<MockChainProvider>) -> Node<MockChainProvider> {
        let event_source = Box::new(chain.chain_event_source());
        Node::new(
            NodeConfig::local(),
            chain,
            event_source,
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap()
    }

    #[test]
    fn node_creation() {
        let chain = MockChainProvider::new(100);
        let node = new_test_node(chain);

        assert_eq!(node.pool().stats().current_height, 100);
    }

    #[tokio::test]
    async fn node_shutdown() {
        let chain = MockChainProvider::new(50);
        let mut node = new_test_node(chain);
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
        let mut node = new_test_node(chain);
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

        // Stop the node.
        cancel2.cancel();
        if let Some(handle) = node.maintain.take() {
            handle.shutdown(Duration::from_secs(2)).await;
        }
    }

    #[tokio::test]
    async fn node_handles_new_block() {
        let chain = MockChainProvider::new(100);
        let mut node = new_test_node(chain.clone());
        let shutdown = CancellationToken::new();

        let chain_ref = chain.clone();
        let cancel = shutdown.clone();
        tokio::spawn(async move {
            // Give the node time to start
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Emit a new block
            chain_ref.emit_event(ChainEvent::NewBlock(NewBlockEvent {
                block: BlockInfo::new(
                    101,
                    B256::repeat_byte(0x01),
                    B256::ZERO,
                    B256::ZERO,
                    1000,
                    alloy_primitives::U256::from(10),
                ),
                confirmed_nullifier_artifacts: vec![],
            }));

            tokio::time::sleep(Duration::from_millis(30)).await;
            cancel.cancel();
        });

        node.run(shutdown).await.unwrap();
        assert_eq!(node.pool().stats().current_height, 101);
    }

    #[tokio::test]
    async fn node_handles_block_with_confirmations() {
        let chain = MockChainProvider::new(100);
        let mut node = new_test_node(chain.clone());
        let shutdown = CancellationToken::new();

        let nullifier_bytes = B256::repeat_byte(0xAA);

        let chain_ref = chain.clone();
        let cancel = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;

            chain_ref.emit_event(ChainEvent::NewBlock(NewBlockEvent {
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
            }));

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
        let mut node = new_test_node(chain.clone());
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
        pool.apply_chain_event(&ChainEvent::NewBlock(removed_block.clone()))
            .unwrap();
        assert!(pool.is_confirmed(&confirmed_nullifier));

        let shutdown = CancellationToken::new();
        let chain_ref = chain.clone();
        let cancel = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(30)).await;

            // Emit a reorg that unconfirms the nullifier
            chain_ref.emit_event(ChainEvent::Reorg(ReorgEvent {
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
            }));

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
        let node = new_test_node(chain.clone());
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

        chain.emit_event(ChainEvent::NewBlock(old_block.clone()));
        chain.emit_event(ChainEvent::Reorg(ReorgEvent {
            split_block: 100,
            removed: vec![old_block.clone()],
            added: vec![new_block],
        }));
        node.handle_chain_event(&ChainEvent::Reorg(ReorgEvent {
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
        }));
        assert!(node.pool().is_confirmed(&new_nullifier));
        assert!(!node.pool().is_confirmed(&old_nullifier));

        node.handle_chain_event(&ChainEvent::NewBlock(old_block));

        assert!(node.pool().is_confirmed(&new_nullifier));
        assert!(!node.pool().is_confirmed(&old_nullifier));
        assert_eq!(node.pool().stats().current_height, 101);
    }

    #[test]
    fn lagging_provider_does_not_drop_new_block_event() {
        // The provider has not yet indexed block 101 (block_info returns None).
        // The event must still be applied so its confirmed nullifier is recorded,
        // rather than being dropped as stale (spec §13.2 replay protection).
        let chain = MockChainProvider::new(100);
        let node = new_test_node(chain.clone());
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x07));

        node.handle_chain_event(&ChainEvent::NewBlock(NewBlockEvent {
            block: BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1001,
                alloy_primitives::U256::from(10),
            ),
            confirmed_nullifier_artifacts: vec![confirmed_artifact(nullifier)],
        }));

        assert!(node.pool().is_confirmed(&nullifier));
    }

    #[test]
    fn provider_reporting_different_canonical_hash_drops_event() {
        // The provider reports a DIFFERENT canonical block at height 101, so the
        // event is genuinely stale and must be dropped (its nullifier not
        // recorded).
        let chain = MockChainProvider::new(100);
        chain.add_block(BlockInfo::new(
            101,
            B256::repeat_byte(0xCC),
            B256::ZERO,
            B256::ZERO,
            1001,
            alloy_primitives::U256::from(10),
        ));
        let node = new_test_node(chain.clone());
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x08));

        node.handle_chain_event(&ChainEvent::NewBlock(NewBlockEvent {
            block: BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1001,
                alloy_primitives::U256::from(10),
            ),
            confirmed_nullifier_artifacts: vec![confirmed_artifact(nullifier)],
        }));

        assert!(!node.pool().is_confirmed(&nullifier));
    }
}
