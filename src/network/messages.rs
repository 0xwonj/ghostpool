//! GhostProtocol message types.
//!
//! Defines the wire protocol messages for GhostPool P2P communication.

use crate::types::{AggregateStarkProof, GhostTransaction, GhostTxId};

use alloy_primitives::Bytes;
use serde::{Deserialize, Serialize};

/// Message IDs for the GhostProtocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum GhostMessageId {
    /// Transaction data (encrypted blob + proof)
    TxData = 0x01,

    /// Aggregate STARK proof
    AggProof = 0x02,

    /// Request transactions by hash
    GetTxData = 0x03,

    /// Announce new transaction hashes
    NewTxHashes = 0x04,
}

impl TryFrom<u8> for GhostMessageId {
    type Error = ();

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0x01 => Ok(Self::TxData),
            0x02 => Ok(Self::AggProof),
            0x03 => Ok(Self::GetTxData),
            0x04 => Ok(Self::NewTxHashes),
            _ => Err(()),
        }
    }
}

/// GhostProtocol messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum GhostMessage {
    /// Transaction data broadcast.
    ///
    /// Contains the full encrypted transaction blob, metadata, and leaf proof.
    TxData { transaction: Box<GhostTransaction> },

    /// Aggregate proof broadcast.
    ///
    /// Contains a recursive STARK proof aggregating multiple transactions.
    AggProof { proof: AggregateStarkProof },

    /// Request for specific transactions.
    ///
    /// Used when we receive tx hashes but don't have the full data.
    GetTxData { tx_ids: Vec<GhostTxId> },

    /// Announce new transaction hashes.
    ///
    /// Lightweight announcement for efficient propagation.
    NewTxHashes { hashes: Vec<GhostTxId> },
}

impl GhostMessage {
    /// Get the message ID.
    pub fn id(&self) -> GhostMessageId {
        match self {
            Self::TxData { .. } => GhostMessageId::TxData,
            Self::AggProof { .. } => GhostMessageId::AggProof,
            Self::GetTxData { .. } => GhostMessageId::GetTxData,
            Self::NewTxHashes { .. } => GhostMessageId::NewTxHashes,
        }
    }

    /// Create a new TxData message.
    pub fn new_tx_data(tx: &GhostTransaction) -> Self {
        Self::TxData {
            transaction: Box::new(tx.clone()),
        }
    }

    /// Create a new AggProof message.
    pub fn new_agg_proof(proof: &AggregateStarkProof) -> Self {
        Self::AggProof {
            proof: proof.clone(),
        }
    }

    /// Create a new GetTxData message.
    pub fn new_get_tx_data(tx_ids: Vec<GhostTxId>) -> Self {
        Self::GetTxData { tx_ids }
    }

    /// Create a new NewTxHashes message.
    pub fn new_tx_hashes(hashes: Vec<GhostTxId>) -> Self {
        Self::NewTxHashes { hashes }
    }

    /// Encode the message to bytes.
    ///
    /// Format: [message_id: 1 byte][length: 4 bytes][payload: variable]
    pub fn encode(&self) -> Bytes {
        let payload = serde_json::to_vec(self).expect("message serialization should not fail");
        let mut encoded = Vec::with_capacity(5 + payload.len());

        // Message ID
        encoded.push(self.id() as u8);

        // Payload length (4 bytes, big-endian)
        let len = payload.len() as u32;
        encoded.extend_from_slice(&len.to_be_bytes());

        // Payload
        encoded.extend_from_slice(&payload);

        Bytes::from(encoded)
    }

    /// Decode a message from bytes.
    pub fn decode(data: &[u8]) -> Result<Self, DecodeError> {
        if data.len() < 5 {
            return Err(DecodeError::TooShort);
        }

        let _msg_id = GhostMessageId::try_from(data[0]).map_err(|_| DecodeError::UnknownMessage)?;

        let len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;

        if data.len() < 5 + len {
            return Err(DecodeError::TooShort);
        }

        let payload = &data[5..5 + len];

        serde_json::from_slice(payload).map_err(|e| DecodeError::InvalidPayload(e.to_string()))
    }

    /// Estimate the size of the message in bytes.
    pub fn size(&self) -> usize {
        match self {
            Self::TxData { transaction } => transaction.size + 100, // overhead
            Self::AggProof { proof } => proof.proof_data.len() + 200,
            Self::GetTxData { tx_ids } => tx_ids.len() * 32 + 10,
            Self::NewTxHashes { hashes } => hashes.len() * 32 + 10,
        }
    }
}

/// Errors that can occur when decoding messages.
#[derive(Debug, Clone, thiserror::Error)]
pub enum DecodeError {
    #[error("Message too short")]
    TooShort,

    #[error("Unknown message type")]
    UnknownMessage,

    #[error("Invalid payload: {0}")]
    InvalidPayload(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{GhostTxMeta, LeafStarkProof};
    use alloy_primitives::{B256, U256};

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
    fn test_encode_decode_tx_data() {
        let tx = create_test_tx();
        let msg = GhostMessage::new_tx_data(&tx);

        let encoded = msg.encode();
        let decoded = GhostMessage::decode(&encoded).unwrap();

        match decoded {
            GhostMessage::TxData { transaction } => {
                assert_eq!(transaction.id, tx.id);
            }
            _ => panic!("Wrong message type"),
        }
    }

    #[test]
    fn test_encode_decode_agg_proof() {
        let proof = AggregateStarkProof::stub(42);
        let msg = GhostMessage::new_agg_proof(&proof);

        let encoded = msg.encode();
        let decoded = GhostMessage::decode(&encoded).unwrap();

        match decoded {
            GhostMessage::AggProof {
                proof: decoded_proof,
            } => {
                assert_eq!(decoded_proof.tx_count, 42);
            }
            _ => panic!("Wrong message type"),
        }
    }

    #[test]
    fn test_encode_decode_get_tx_data() {
        let tx_ids = vec![B256::random(), B256::random()];
        let msg = GhostMessage::new_get_tx_data(tx_ids.clone());

        let encoded = msg.encode();
        let decoded = GhostMessage::decode(&encoded).unwrap();

        match decoded {
            GhostMessage::GetTxData {
                tx_ids: decoded_ids,
            } => {
                assert_eq!(decoded_ids.len(), 2);
                assert_eq!(decoded_ids, tx_ids);
            }
            _ => panic!("Wrong message type"),
        }
    }
}
