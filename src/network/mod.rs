//! Networking Layer - P2P stack using reth-network with custom GhostProtocol.
//!
//! This module integrates with reth's P2P networking stack and adds a custom
//! RLPx sub-protocol for GhostPool-specific functionality:
//! - MSG_TX_DATA: Encrypted transaction blob gossip
//! - MSG_AGG_PROOF: Aggregate STARK proof broadcast
//! - MSG_GET_TX_DATA: Request specific transactions
//! - MSG_NEW_TX_HASHES: Announce new transaction hashes

mod messages;
mod protocol;

pub use messages::{GhostMessage, GhostMessageId};
pub use protocol::{
    GHOST_PROTOCOL_NAME, GHOST_PROTOCOL_VERSION, GhostCommand, GhostConnection,
    GhostConnectionHandler, GhostProtocol, GhostProtocolEvent, GhostProtocolState, ProtocolStats,
};

use crate::config::NetworkConfig;
use crate::error::{GhostPoolError, Result};
use crate::pool::GhostPool;
use crate::types::{AggregateStarkProof, GhostTransaction, GhostTxId};

use alloy_primitives::B512;
use parking_lot::RwLock;
use reth_chainspec::MAINNET;
use reth_network::{
    EthNetworkPrimitives, NetworkConfig as RethNetworkConfig, NetworkHandle,
    NetworkManager as RethNetworkManager,
};
use reth_network_api::Peers;
use reth_network_peers::NodeRecord;
use reth_network_peers::pk2id;
use secp256k1::{SECP256K1, SecretKey};
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, warn};

/// Peer identifier (secp256k1 public key).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PeerId(pub B512);

impl std::fmt::Display for PeerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:.16}", self.0)
    }
}

impl From<reth_network_peers::PeerId> for PeerId {
    fn from(id: reth_network_peers::PeerId) -> Self {
        Self(id)
    }
}

impl From<PeerId> for reth_network_peers::PeerId {
    fn from(id: PeerId) -> Self {
        reth_network_peers::PeerId::from(id.0)
    }
}

/// Network events that can be received.
#[derive(Debug, Clone)]
pub enum NetworkEvent {
    /// New peer connected with GhostProtocol support.
    PeerConnected(PeerId),
    /// Peer disconnected.
    PeerDisconnected(PeerId),
    /// Received a transaction from a peer.
    TransactionReceived {
        peer: PeerId,
        tx: Box<GhostTransaction>,
    },
    /// Received an aggregate proof from a peer.
    AggregateProofReceived {
        peer: PeerId,
        proof: AggregateStarkProof,
    },
    /// Request for transactions by IDs.
    TransactionsRequested {
        peer: PeerId,
        tx_ids: Vec<GhostTxId>,
    },
}

/// Network manager for GhostPool P2P communication.
///
/// This wraps reth-network's NetworkManager and adds GhostProtocol handling.
pub struct NetworkManager {
    /// Configuration.
    config: NetworkConfig,
    /// GhostProtocol state (shared with protocol handler).
    protocol_state: Arc<GhostProtocolState>,
    /// Known transaction hashes (for deduplication).
    known_txs: RwLock<HashSet<GhostTxId>>,
    /// Known aggregate proof hashes.
    known_proofs: RwLock<HashSet<GhostTxId>>,
    /// Broadcast channel for network events.
    event_tx: broadcast::Sender<NetworkEvent>,
    /// Reth network handle (set after network starts).
    network_handle: RwLock<Option<NetworkHandle<EthNetworkPrimitives>>>,
}

impl NetworkManager {
    /// Create a new network manager.
    ///
    /// This sets up the GhostProtocol state but doesn't start the network yet.
    /// Call `start()` to begin networking.
    pub fn new(config: NetworkConfig) -> (Self, mpsc::UnboundedReceiver<GhostProtocolEvent>) {
        let (event_tx, _) = broadcast::channel(1000);
        let (protocol_event_tx, protocol_event_rx) = mpsc::unbounded_channel();
        let protocol_state = Arc::new(GhostProtocolState::new(protocol_event_tx));

        let manager = Self {
            config,
            protocol_state,
            known_txs: RwLock::new(HashSet::with_capacity(10_000)),
            known_proofs: RwLock::new(HashSet::with_capacity(100)),
            event_tx,
            network_handle: RwLock::new(None),
        };

        (manager, protocol_event_rx)
    }

    /// Get a reference to the protocol state for registering with reth-network.
    pub fn protocol_state(&self) -> Arc<GhostProtocolState> {
        self.protocol_state.clone()
    }

    /// Start the network using reth-network.
    ///
    /// This creates a new reth NetworkManager, registers the GhostProtocol,
    /// and spawns the network task.
    pub async fn start(&self) -> Result<()> {
        // Generate a random secret key for this node
        let secret_key = SecretKey::new(&mut secp256k1::rand::thread_rng());

        // Create the listen address
        let listen_addr = SocketAddr::new(
            self.config
                .listen_addr
                .parse()
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            self.config.listen_port,
        );

        // Build reth network config
        // Note: In production, you'd want to configure bootnodes, discovery, etc.
        let reth_config = RethNetworkConfig::builder(secret_key)
            .listener_addr(listen_addr)
            .build_with_noop_provider(MAINNET.clone());

        // Create the network manager
        let mut network = RethNetworkManager::new(reth_config)
            .await
            .map_err(|e| GhostPoolError::Network(format!("Failed to create network: {}", e)))?;

        // Register our GhostProtocol
        let ghost_protocol = GhostProtocol::new(self.protocol_state.clone());
        network.add_rlpx_sub_protocol(ghost_protocol);

        // Get the network handle
        let handle = network.handle().clone();
        let local_peer_id = pk2id(&secret_key.public_key(SECP256K1));

        info!(
            peer_id = %PeerId::from(local_peer_id),
            listen_addr = %listen_addr,
            "Starting GhostPool network"
        );

        // Store the handle
        *self.network_handle.write() = Some(handle.clone());

        // Spawn the network task
        tokio::spawn(network);

        // Connect to configured bootnodes/static peers
        for node_str in &self.config.bootnodes {
            match node_str.parse::<NodeRecord>() {
                Ok(node) => {
                    info!(node = %node, "Adding static peer");
                    handle.add_peer(node.id, node.tcp_addr());
                }
                Err(e) => {
                    warn!(node = %node_str, error = %e, "Failed to parse bootnode");
                }
            }
        }

        Ok(())
    }

    /// Add a peer by enode URL.
    ///
    /// Format: `enode://<pubkey>@<ip>:<port>`
    pub fn add_peer(&self, enode: &str) -> Result<()> {
        let handle = self.network_handle.read();
        let handle = handle
            .as_ref()
            .ok_or_else(|| GhostPoolError::Network("Network not started".to_string()))?;

        let node: NodeRecord = enode
            .parse()
            .map_err(|e| GhostPoolError::Network(format!("Invalid enode: {}", e)))?;

        handle.add_peer(node.id, node.tcp_addr());
        info!(node = %node, "Added peer");
        Ok(())
    }

    /// Remove a peer.
    pub fn remove_peer(&self, peer_id: PeerId) -> Result<()> {
        let handle = self.network_handle.read();
        let handle = handle
            .as_ref()
            .ok_or_else(|| GhostPoolError::Network("Network not started".to_string()))?;

        handle.remove_peer(peer_id.into(), reth_network_api::PeerKind::Basic);
        info!(peer = %peer_id, "Removed peer");
        Ok(())
    }

    /// Subscribe to network events.
    pub fn subscribe(&self) -> broadcast::Receiver<NetworkEvent> {
        self.event_tx.subscribe()
    }

    /// Process a GhostProtocol event.
    ///
    /// This should be called from a task that receives events from the protocol.
    pub async fn handle_protocol_event(
        &self,
        event: GhostProtocolEvent,
        pool: &Arc<GhostPool>,
    ) -> Result<()> {
        match event {
            GhostProtocolEvent::Established {
                direction: _,
                peer_id,
                to_connection: _,
            } => {
                let _ = self.event_tx.send(NetworkEvent::PeerConnected(peer_id));
                info!(peer = %peer_id, "GhostProtocol peer connected");
            }

            GhostProtocolEvent::Disconnected { peer_id } => {
                let _ = self.event_tx.send(NetworkEvent::PeerDisconnected(peer_id));
                info!(peer = %peer_id, "GhostProtocol peer disconnected");
            }

            GhostProtocolEvent::Message { peer_id, message } => {
                self.handle_message(peer_id, *message, pool).await?;
            }
        }

        Ok(())
    }

    /// Handle an incoming message from a peer.
    async fn handle_message(
        &self,
        peer: PeerId,
        message: GhostMessage,
        pool: &Arc<GhostPool>,
    ) -> Result<()> {
        match message {
            GhostMessage::TxData { transaction } => {
                // Check if we already know this transaction
                if self.known_txs.read().contains(&transaction.id) {
                    return Ok(());
                }
                self.known_txs.write().insert(transaction.id);

                // Emit event for processing
                let _ = self.event_tx.send(NetworkEvent::TransactionReceived {
                    peer,
                    tx: transaction.clone(),
                });

                // Submit to pool
                if let Err(e) = pool.submit(*transaction).await {
                    debug!(error = %e, "Failed to add received transaction to pool");
                }
            }

            GhostMessage::AggProof { proof } => {
                let proof_hash = proof.tx_merkle_root;

                if self.known_proofs.read().contains(&proof_hash) {
                    return Ok(());
                }
                self.known_proofs.write().insert(proof_hash);

                let _ = self
                    .event_tx
                    .send(NetworkEvent::AggregateProofReceived { peer, proof });
            }

            GhostMessage::GetTxData { tx_ids } => {
                let _ = self.event_tx.send(NetworkEvent::TransactionsRequested {
                    peer,
                    tx_ids: tx_ids.clone(),
                });

                // Respond with requested transactions
                for tx_id in tx_ids {
                    if let Some(tx) = pool.get(&tx_id) {
                        let response = GhostMessage::new_tx_data(&tx);
                        self.protocol_state.send_to_peer(&peer, response);
                    }
                }
            }

            GhostMessage::NewTxHashes { hashes } => {
                // Filter hashes we don't know
                let unknown: Vec<_> = hashes
                    .into_iter()
                    .filter(|h| !self.known_txs.read().contains(h) && !pool.contains(h))
                    .collect();

                if !unknown.is_empty() {
                    self.request_transactions(peer, unknown)?;
                }
            }
        }

        Ok(())
    }

    /// Broadcast a transaction to all peers.
    pub fn broadcast_transaction(&self, tx: &GhostTransaction) -> Result<()> {
        // Check if we've already broadcast this
        if !self.known_txs.write().insert(tx.id) {
            return Ok(()); // Already known
        }

        let message = GhostMessage::new_tx_data(tx);
        self.protocol_state.broadcast(message);

        debug!(tx_id = %tx.id, "Broadcast transaction to network");
        Ok(())
    }

    /// Broadcast an aggregate proof to all peers.
    pub fn broadcast_aggregate_proof(&self, proof: &AggregateStarkProof) -> Result<()> {
        let proof_hash = proof.tx_merkle_root;

        if !self.known_proofs.write().insert(proof_hash) {
            return Ok(()); // Already known
        }

        let message = GhostMessage::new_agg_proof(proof);
        self.protocol_state.broadcast(message);

        info!(
            proof_hash = %proof_hash,
            tx_count = proof.tx_count,
            "Broadcast aggregate proof to network"
        );
        Ok(())
    }

    /// Request specific transactions from a peer.
    pub fn request_transactions(&self, peer: PeerId, tx_ids: Vec<GhostTxId>) -> Result<()> {
        let message = GhostMessage::GetTxData { tx_ids };
        if !self.protocol_state.send_to_peer(&peer, message) {
            return Err(GhostPoolError::Network(format!(
                "Peer {} not connected",
                peer
            )));
        }
        Ok(())
    }

    /// Get the number of connected GhostProtocol peers.
    pub fn peer_count(&self) -> usize {
        self.protocol_state.peer_count()
    }

    /// Get list of connected GhostProtocol peers.
    pub fn connected_peers(&self) -> Vec<PeerId> {
        self.protocol_state.connected_peers()
    }

    /// Clean up old known transaction hashes.
    pub fn cleanup_known_txs(&self, keep_count: usize) {
        let mut known = self.known_txs.write();
        if known.len() > keep_count * 2 {
            // Simple cleanup: remove half when we exceed 2x limit
            let to_remove: Vec<_> = known
                .iter()
                .take(known.len() - keep_count)
                .copied()
                .collect();
            for tx_id in to_remove {
                known.remove(&tx_id);
            }
        }
    }

    /// Get network statistics.
    pub fn stats(&self) -> NetworkStats {
        NetworkStats {
            connected_peers: self.protocol_state.peer_count(),
            known_transactions: self.known_txs.read().len(),
            known_proofs: self.known_proofs.read().len(),
            messages_sent: 0, // Would need counters in protocol
            messages_received: 0,
        }
    }
}

/// Network statistics.
#[derive(Debug, Clone, Default)]
pub struct NetworkStats {
    pub connected_peers: usize,
    pub known_transactions: usize,
    pub known_proofs: usize,
    pub messages_sent: u64,
    pub messages_received: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{GhostTxMeta, LeafStarkProof};
    use alloy_primitives::{B256, Bytes, U256};

    fn test_network_config() -> NetworkConfig {
        NetworkConfig::default()
    }

    fn create_test_tx() -> GhostTransaction {
        let meta = GhostTxMeta {
            sender_commitment: B256::random(),
            max_gas_price: U256::from(100_000_000_000u64),
            gas_limit: 21000,
            occupancy_fee: U256::from(1_575_000_000_000_000u64),
            nonce_commitment: B256::random(),
        };

        GhostTransaction::new(
            Bytes::from(vec![1, 2, 3, 4, 5]),
            B256::random(),
            meta,
            LeafStarkProof::stub(),
        )
    }

    #[test]
    fn test_peer_management() {
        let (network, _rx) = NetworkManager::new(test_network_config());

        // Initially no peers
        assert_eq!(network.peer_count(), 0);
    }

    #[test]
    fn test_broadcast_deduplication() {
        let (network, _rx) = NetworkManager::new(test_network_config());
        let tx = create_test_tx();

        // First broadcast should succeed
        network.broadcast_transaction(&tx).unwrap();
        assert!(network.known_txs.read().contains(&tx.id));

        // Second broadcast should be deduplicated (no error, but no new broadcast)
        network.broadcast_transaction(&tx).unwrap();
    }
}
