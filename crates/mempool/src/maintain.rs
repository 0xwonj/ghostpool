//! Background pool maintenance task.
//!
//! # Shutdown Pattern
//!
//! The maintainer owns a `JoinHandle` and supports cooperative cancellation
//! via `CancellationToken`. The caller MUST retain the `MaintainHandle` and
//! call `shutdown()` for clean termination.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info};

use crate::traits::TransactionPool;

/// Commands that can be sent to the maintenance task.
#[derive(Debug)]
pub enum MaintainCommand {
    /// Update the block height.
    SetBlockHeight(u64),
    /// Log current pool stats.
    LogStats,
}

/// Handle to a running maintenance task.
///
/// The caller must retain this handle and call [`shutdown`] for clean termination.
pub struct MaintainHandle {
    tx: mpsc::Sender<MaintainCommand>,
    join: JoinHandle<()>,
    cancel: CancellationToken,
}

impl MaintainHandle {
    /// Send a command to the maintenance task.
    pub async fn send(
        &self,
        cmd: MaintainCommand,
    ) -> Result<(), mpsc::error::SendError<MaintainCommand>> {
        self.tx.send(cmd).await
    }

    /// Graceful shutdown: cancel the token, then join with a timeout.
    pub async fn shutdown(self, timeout: Duration) {
        self.cancel.cancel();
        let _ = tokio::time::timeout(timeout, self.join).await;
    }
}

/// Spawn a background maintenance task.
///
/// Returns a handle that the caller must retain for shutdown.
pub fn spawn_maintainer<P: TransactionPool>(
    pool: Arc<P>,
    cancel: CancellationToken,
    stats_interval: Duration,
) -> MaintainHandle {
    let (tx, mut rx) = mpsc::channel::<MaintainCommand>(64);
    let child = cancel.child_token();
    let task_token = child.clone();

    let join = tokio::spawn(async move {
        let mut interval = tokio::time::interval(stats_interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = task_token.cancelled() => {
                    debug!("pool maintainer shutting down");
                    break;
                }
                _ = interval.tick() => {
                    let stats = pool.stats();
                    info!(
                        verified = stats.verified_count,
                        size_bytes = stats.verified_size_bytes,
                        height = stats.current_height,
                        "pool stats"
                    );
                }
                cmd = rx.recv() => {
                    match cmd {
                        Some(MaintainCommand::SetBlockHeight(h)) => {
                            pool.set_block_height(h);
                            debug!(height = h, "height update applied");
                        }
                        Some(MaintainCommand::LogStats) => {
                            let stats = pool.stats();
                            info!(
                                verified = stats.verified_count,
                                size_bytes = stats.verified_size_bytes,
                                height = stats.current_height,
                                "pool stats (requested)"
                            );
                        }
                        None => {
                            debug!("command channel closed, shutting down");
                            break;
                        }
                    }
                }
            }
        }
    });

    MaintainHandle {
        tx,
        join,
        cancel: child,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::{PoolStats, SubmitResult, TransactionOrigin};
    use ghostpool_primitives::{NullifierIndex, TxEnvelope};

    /// Minimal mock pool for testing the maintainer in isolation.
    struct MockPool;

    #[async_trait::async_trait]
    impl TransactionPool for MockPool {
        async fn add_transaction(
            &self,
            _origin: TransactionOrigin,
            _tx: TxEnvelope,
        ) -> crate::Result<SubmitResult> {
            Ok(SubmitResult::Verified)
        }

        fn raw_envelope(&self, _id: &NullifierIndex) -> Option<Arc<TxEnvelope>> {
            None
        }

        fn remove_raw_envelope(&self, _id: &NullifierIndex) -> Option<Arc<TxEnvelope>> {
            None
        }

        fn contains(&self, _id: &NullifierIndex) -> bool {
            false
        }

        fn pool_size(&self) -> usize {
            0
        }

        fn stats(&self) -> PoolStats {
            PoolStats {
                verified_count: 42,
                verified_size_bytes: 1234,
                current_height: 100,
            }
        }

        fn set_block_height(&self, _height: u64) {}
    }

    #[tokio::test]
    async fn shutdown_graceful() {
        let cancel = CancellationToken::new();
        let handle = spawn_maintainer(Arc::new(MockPool), cancel, Duration::from_secs(60));

        handle.shutdown(Duration::from_secs(2)).await;
    }

    #[tokio::test]
    async fn send_command() {
        let cancel = CancellationToken::new();
        let handle = spawn_maintainer(Arc::new(MockPool), cancel, Duration::from_secs(60));

        handle.send(MaintainCommand::LogStats).await.unwrap();
        handle
            .send(MaintainCommand::SetBlockHeight(200))
            .await
            .unwrap();

        handle.shutdown(Duration::from_secs(2)).await;
    }
}
