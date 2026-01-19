//! GhostProtocol - Custom RLPx sub-protocol for GhostPool.
//!
//! This module implements the reth-network protocol handler traits to enable
//! encrypted transaction gossip and aggregate proof distribution alongside
//! the standard Ethereum protocol.

use super::PeerId;
use super::messages::GhostMessage;

use bytes::BytesMut;
use futures::{Stream, StreamExt};
use parking_lot::RwLock;
use reth_eth_wire::{multiplex::ProtocolConnection, protocol::Protocol};
use reth_eth_wire_types::capability::Capability;
use reth_network::protocol::{ConnectionHandler, OnNotSupported, ProtocolHandler};
use reth_network_api::Direction;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::sync::mpsc;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tracing::{debug, trace, warn};

/// GhostProtocol version.
pub const GHOST_PROTOCOL_VERSION: u8 = 1;

/// Protocol name for capability negotiation.
pub const GHOST_PROTOCOL_NAME: &str = "ghost";

/// Number of message types in the protocol.
pub const GHOST_MESSAGE_COUNT: u8 = 4;

/// Events emitted by the GhostProtocol.
#[derive(Debug)]
pub enum GhostProtocolEvent {
    /// A peer connection was established.
    Established {
        direction: Direction,
        peer_id: PeerId,
        to_connection: mpsc::UnboundedSender<GhostCommand>,
    },
    /// A peer disconnected.
    Disconnected { peer_id: PeerId },
    /// Received a message from a peer.
    Message {
        peer_id: PeerId,
        message: Box<GhostMessage>,
    },
}

/// Commands that can be sent to a peer connection.
#[derive(Debug, Clone)]
pub enum GhostCommand {
    /// Send a message to the peer.
    SendMessage(GhostMessage),
}

/// Shared state for the GhostProtocol.
#[derive(Debug)]
pub struct GhostProtocolState {
    /// Event sender for protocol events.
    pub events: mpsc::UnboundedSender<GhostProtocolEvent>,
    /// Connected peers with their command senders.
    pub peers: RwLock<HashMap<PeerId, mpsc::UnboundedSender<GhostCommand>>>,
}

impl GhostProtocolState {
    /// Create a new protocol state.
    pub fn new(events: mpsc::UnboundedSender<GhostProtocolEvent>) -> Self {
        Self {
            events,
            peers: RwLock::new(HashMap::new()),
        }
    }

    /// Register a peer connection.
    pub fn register_peer(&self, peer_id: PeerId, sender: mpsc::UnboundedSender<GhostCommand>) {
        self.peers.write().insert(peer_id, sender);
    }

    /// Unregister a peer connection.
    pub fn unregister_peer(&self, peer_id: &PeerId) {
        self.peers.write().remove(peer_id);
    }

    /// Send a message to a specific peer.
    pub fn send_to_peer(&self, peer_id: &PeerId, message: GhostMessage) -> bool {
        if let Some(sender) = self.peers.read().get(peer_id) {
            sender.send(GhostCommand::SendMessage(message)).is_ok()
        } else {
            false
        }
    }

    /// Broadcast a message to all connected peers.
    pub fn broadcast(&self, message: GhostMessage) {
        let peers = self.peers.read();
        for sender in peers.values() {
            let _ = sender.send(GhostCommand::SendMessage(message.clone()));
        }
    }

    /// Get the number of connected peers.
    pub fn peer_count(&self) -> usize {
        self.peers.read().len()
    }

    /// Get list of connected peer IDs.
    pub fn connected_peers(&self) -> Vec<PeerId> {
        self.peers.read().keys().copied().collect()
    }
}

/// GhostProtocol handler implementing reth-network's ProtocolHandler trait.
#[derive(Debug)]
pub struct GhostProtocol {
    /// Shared protocol state.
    state: Arc<GhostProtocolState>,
}

impl GhostProtocol {
    /// Create a new GhostProtocol handler.
    pub fn new(state: Arc<GhostProtocolState>) -> Self {
        Self { state }
    }

    /// Get the protocol capability for RLPx negotiation.
    pub fn capability() -> Capability {
        Capability::new_static(GHOST_PROTOCOL_NAME, GHOST_PROTOCOL_VERSION as usize)
    }

    /// Get the protocol definition.
    pub fn protocol() -> Protocol {
        Protocol::new(Self::capability(), GHOST_MESSAGE_COUNT)
    }

    /// Get a reference to the protocol state.
    pub fn state(&self) -> &Arc<GhostProtocolState> {
        &self.state
    }
}

impl ProtocolHandler for GhostProtocol {
    type ConnectionHandler = GhostConnectionHandler;

    fn on_incoming(&self, _socket_addr: SocketAddr) -> Option<Self::ConnectionHandler> {
        Some(GhostConnectionHandler {
            state: self.state.clone(),
        })
    }

    fn on_outgoing(
        &self,
        _socket_addr: SocketAddr,
        _peer_id: reth_network_peers::PeerId,
    ) -> Option<Self::ConnectionHandler> {
        Some(GhostConnectionHandler {
            state: self.state.clone(),
        })
    }
}

/// Connection handler for GhostProtocol.
#[derive(Debug)]
pub struct GhostConnectionHandler {
    state: Arc<GhostProtocolState>,
}

impl ConnectionHandler for GhostConnectionHandler {
    type Connection = GhostConnection;

    fn protocol(&self) -> Protocol {
        GhostProtocol::protocol()
    }

    fn on_unsupported_by_peer(
        self,
        _supported: &reth_eth_wire::capability::SharedCapabilities,
        _direction: Direction,
        _peer_id: reth_network_peers::PeerId,
    ) -> OnNotSupported {
        // Keep the connection alive even if peer doesn't support ghost protocol
        // This allows us to still receive eth protocol messages
        OnNotSupported::KeepAlive
    }

    fn into_connection(
        self,
        direction: Direction,
        peer_id: reth_network_peers::PeerId,
        conn: ProtocolConnection,
    ) -> Self::Connection {
        let (tx, rx) = mpsc::unbounded_channel();

        // Convert reth PeerId to our PeerId (both are B512)
        let our_peer_id = PeerId(peer_id);

        // Register peer in state
        self.state.register_peer(our_peer_id, tx.clone());

        // Notify about new connection
        let _ = self.state.events.send(GhostProtocolEvent::Established {
            direction,
            peer_id: our_peer_id,
            to_connection: tx,
        });

        debug!(
            peer_id = %our_peer_id,
            direction = ?direction,
            "GhostProtocol connection established"
        );

        GhostConnection {
            conn,
            peer_id: our_peer_id,
            state: self.state,
            commands: UnboundedReceiverStream::new(rx),
        }
    }
}

/// Active connection for GhostProtocol.
///
/// This implements `Stream<Item = BytesMut>` to send messages to the peer.
/// Messages received from the peer come through `ProtocolConnection`.
pub struct GhostConnection {
    /// The underlying protocol connection for receiving messages.
    conn: ProtocolConnection,
    /// The peer ID.
    peer_id: PeerId,
    /// Shared protocol state.
    state: Arc<GhostProtocolState>,
    /// Commands to process (messages to send).
    commands: UnboundedReceiverStream<GhostCommand>,
}

impl Stream for GhostConnection {
    type Item = BytesMut;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();

        loop {
            // Check for commands (messages to send to peer)
            if let Poll::Ready(Some(cmd)) = this.commands.poll_next_unpin(cx) {
                match cmd {
                    GhostCommand::SendMessage(msg) => {
                        let encoded = msg.encode();
                        trace!(
                            peer_id = %this.peer_id,
                            msg_type = ?msg.id(),
                            size = encoded.len(),
                            "Sending message to peer"
                        );
                        return Poll::Ready(Some(BytesMut::from(encoded.as_ref())));
                    }
                }
            }

            // Check for incoming messages from peer
            match this.conn.poll_next_unpin(cx) {
                Poll::Ready(Some(data)) => {
                    // Decode and process the message
                    match GhostMessage::decode(&data) {
                        Ok(message) => {
                            trace!(
                                peer_id = %this.peer_id,
                                msg_type = ?message.id(),
                                "Received message from peer"
                            );

                            // Send event to be processed by the network manager
                            let _ = this.state.events.send(GhostProtocolEvent::Message {
                                peer_id: this.peer_id,
                                message: Box::new(message),
                            });
                        }
                        Err(e) => {
                            warn!(
                                peer_id = %this.peer_id,
                                error = %e,
                                "Failed to decode message from peer"
                            );
                        }
                    }
                    continue;
                }
                Poll::Ready(None) => {
                    // Connection closed
                    debug!(peer_id = %this.peer_id, "Connection closed");
                    this.state.unregister_peer(&this.peer_id);
                    let _ = this.state.events.send(GhostProtocolEvent::Disconnected {
                        peer_id: this.peer_id,
                    });
                    return Poll::Ready(None);
                }
                Poll::Pending => {}
            }

            return Poll::Pending;
        }
    }
}

/// Protocol statistics.
#[derive(Debug, Clone, Default)]
pub struct ProtocolStats {
    pub version: u8,
    pub connected_peers: usize,
}

impl GhostProtocol {
    /// Get protocol statistics.
    pub fn stats(&self) -> ProtocolStats {
        ProtocolStats {
            version: GHOST_PROTOCOL_VERSION,
            connected_peers: self.state.peer_count(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_capability() {
        let cap = GhostProtocol::capability();
        assert_eq!(cap.name, "ghost");
        assert_eq!(cap.version, GHOST_PROTOCOL_VERSION as usize);
    }

    #[test]
    fn test_protocol() {
        let proto = GhostProtocol::protocol();
        assert_eq!(proto.cap.name, "ghost");
    }

    #[test]
    fn test_state_peer_management() {
        let (tx, _rx) = mpsc::unbounded_channel();
        let state = GhostProtocolState::new(tx);

        let peer_id = PeerId(alloy_primitives::B512::random());
        let (peer_tx, _peer_rx) = mpsc::unbounded_channel();

        // Register peer
        state.register_peer(peer_id, peer_tx);
        assert_eq!(state.peer_count(), 1);
        assert!(state.connected_peers().contains(&peer_id));

        // Unregister peer
        state.unregister_peer(&peer_id);
        assert_eq!(state.peer_count(), 0);
    }
}
