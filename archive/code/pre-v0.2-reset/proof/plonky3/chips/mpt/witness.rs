//! Merkle Patricia Trie (MPT) inclusion proof verification.
//!
//! Verifies that an account exists in the Ethereum state trie at a given
//! state root. The witness consists of:
//! - State root hash
//! - Account address (key = Keccak256(address))
//! - Account proof: sequence of RLP-encoded trie nodes from root to leaf
//! - Expected account fields (nonce, balance)
//!
//! The verification process:
//! 1. Keccak256-hash each proof node
//! 2. Verify the hash chain from root to leaf
//! 3. Decode the leaf value as an RLP-encoded account
//! 4. Extract nonce and balance
//!
//! This is witness-side computation. AIR constraints will be composed
//! in the leaf circuit (Phase 10).

use alloy_primitives::{Address, B256, U256};

use super::super::keccak::KeccakChip;

/// Maximum MPT proof depth (Ethereum state trie is typically ≤ 12 levels).
pub const MAX_PROOF_DEPTH: usize = 16;

/// Nibble length of a full Keccak256 key (64 nibbles = 32 bytes).
const KEY_NIBBLES: usize = 64;

/// An Ethereum account as stored in the state trie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub nonce: u64,
    pub balance: U256,
    pub storage_root: B256,
    pub code_hash: B256,
}

/// Witness data for MPT account inclusion proof.
#[derive(Debug, Clone)]
pub struct MptWitness {
    /// The state root that the proof is verified against.
    pub state_root: B256,
    /// The account address being proved.
    pub address: Address,
    /// The proof path: RLP-encoded trie nodes from root to leaf.
    pub proof_nodes: Vec<Vec<u8>>,
}

/// Result of MPT proof verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MptVerifyResult {
    /// Account exists with the given fields.
    AccountExists(Account),
    /// Account does not exist (exclusion proof).
    AccountAbsent,
    /// Proof is invalid.
    Invalid(String),
}

/// Verify an MPT account inclusion proof.
///
/// Walks the proof path from root to leaf, verifying each node's hash
/// and following the key path through branch/extension/leaf nodes.
pub fn verify_mpt_proof(witness: &MptWitness) -> MptVerifyResult {
    if witness.proof_nodes.is_empty() {
        return MptVerifyResult::Invalid("empty proof".into());
    }

    // Compute the key: Keccak256(address)
    let (key_hash, _) = KeccakChip::keccak256(witness.address.as_slice());
    let key_nibbles = bytes_to_nibbles(key_hash.as_slice());

    // Walk the proof path
    let mut expected_hash = witness.state_root;
    let mut key_offset = 0;

    for (depth, node_rlp) in witness.proof_nodes.iter().enumerate() {
        // Verify node hash matches expected
        let (node_hash, _) = KeccakChip::keccak256(node_rlp);

        // For the root node, if it's < 32 bytes, it's stored inline (no hash check)
        if depth == 0 && node_rlp.len() < 32 {
            // Small root: stored directly in the parent
        } else if node_hash != expected_hash {
            return MptVerifyResult::Invalid(format!(
                "hash mismatch at depth {depth}: expected {expected_hash}, got {node_hash}"
            ));
        }

        // Decode the RLP node
        match decode_node(node_rlp) {
            NodeType::Branch(children, value) => {
                if key_offset >= KEY_NIBBLES {
                    // We've consumed all key nibbles; the value should be in this branch
                    return if let Some(account_rlp) = value {
                        decode_account(&account_rlp)
                    } else {
                        MptVerifyResult::AccountAbsent
                    };
                }

                let nibble = key_nibbles[key_offset] as usize;
                key_offset += 1;

                if nibble >= 16 {
                    return MptVerifyResult::Invalid("invalid nibble".into());
                }

                if let Some(child_hash) = &children[nibble] {
                    expected_hash = *child_hash;
                } else {
                    return MptVerifyResult::AccountAbsent;
                }
            }
            NodeType::Extension(shared_nibbles, next_hash) => {
                // Verify the shared nibbles match our key
                let end = key_offset + shared_nibbles.len();
                if end > KEY_NIBBLES {
                    return MptVerifyResult::Invalid("extension exceeds key length".into());
                }

                if key_nibbles[key_offset..end] != shared_nibbles[..] {
                    return MptVerifyResult::AccountAbsent;
                }

                key_offset = end;
                expected_hash = next_hash;
            }
            NodeType::Leaf(path_nibbles, value_rlp) => {
                // Verify remaining key matches
                let remaining = &key_nibbles[key_offset..];
                if remaining == path_nibbles.as_slice() {
                    return decode_account(&value_rlp);
                } else {
                    return MptVerifyResult::AccountAbsent;
                }
            }
            NodeType::Invalid(msg) => {
                return MptVerifyResult::Invalid(msg);
            }
        }
    }

    // If we've consumed the entire proof without finding a leaf, the proof is incomplete
    MptVerifyResult::Invalid("incomplete proof".into())
}

/// Decoded trie node types.
enum NodeType {
    /// Branch node: 16 child slots + optional value.
    Branch(Box<[Option<B256>; 16]>, Option<Vec<u8>>),
    /// Extension node: shared nibble path + child hash.
    Extension(Vec<u8>, B256),
    /// Leaf node: remaining key nibbles + value.
    Leaf(Vec<u8>, Vec<u8>),
    /// Undecodable node.
    Invalid(String),
}

/// Decode an RLP-encoded trie node.
///
/// This is a simplified RLP decoder that handles the three Ethereum
/// trie node types: branch (17 items), extension (2 items with even prefix),
/// and leaf (2 items with odd prefix).
fn decode_node(data: &[u8]) -> NodeType {
    let items = match rlp_decode_list(data) {
        Ok(items) => items,
        Err(e) => return NodeType::Invalid(e),
    };

    match items.len() {
        17 => {
            // Branch node: 16 children + value
            let mut children: [Option<B256>; 16] = [None; 16];
            for (i, item) in items[..16].iter().enumerate() {
                if item.len() == 32 {
                    children[i] = Some(B256::from_slice(item));
                }
                // Empty items (len 0) mean no child at this index
            }

            let value = if items[16].is_empty() {
                None
            } else {
                Some(items[16].clone())
            };

            NodeType::Branch(Box::new(children), value)
        }
        2 => {
            // Extension or leaf node
            let (nibbles, is_leaf) = decode_compact_path(&items[0]);

            if is_leaf {
                NodeType::Leaf(nibbles, items[1].clone())
            } else if items[1].len() == 32 {
                NodeType::Extension(nibbles, B256::from_slice(&items[1]))
            } else {
                NodeType::Invalid("extension node has non-hash child".into())
            }
        }
        _ => NodeType::Invalid(format!("unexpected item count: {}", items.len())),
    }
}

/// Decode hex-prefix (compact) encoding used for trie node paths.
///
/// Returns (nibbles, is_leaf).
fn decode_compact_path(encoded: &[u8]) -> (Vec<u8>, bool) {
    if encoded.is_empty() {
        return (vec![], false);
    }

    let first_nibble = encoded[0] >> 4;
    let is_leaf = first_nibble >= 2;
    let odd_length = first_nibble & 1 == 1;

    let mut nibbles = Vec::new();

    if odd_length {
        nibbles.push(encoded[0] & 0x0F);
    }

    for &byte in &encoded[1..] {
        nibbles.push(byte >> 4);
        nibbles.push(byte & 0x0F);
    }

    (nibbles, is_leaf)
}

/// Convert bytes to nibbles (4-bit values).
fn bytes_to_nibbles(bytes: &[u8]) -> Vec<u8> {
    let mut nibbles = Vec::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        nibbles.push(byte >> 4);
        nibbles.push(byte & 0x0F);
    }
    nibbles
}

/// Decode an RLP-encoded account into its fields.
fn decode_account(data: &[u8]) -> MptVerifyResult {
    let items = match rlp_decode_list(data) {
        Ok(items) => items,
        Err(e) => return MptVerifyResult::Invalid(format!("account decode: {e}")),
    };

    if items.len() != 4 {
        return MptVerifyResult::Invalid(format!("account has {} fields, expected 4", items.len()));
    }

    let nonce = decode_u64(&items[0]);
    let balance = decode_u256(&items[1]);
    let storage_root = if items[2].len() == 32 {
        B256::from_slice(&items[2])
    } else {
        return MptVerifyResult::Invalid("invalid storage root".into());
    };
    let code_hash = if items[3].len() == 32 {
        B256::from_slice(&items[3])
    } else {
        return MptVerifyResult::Invalid("invalid code hash".into());
    };

    MptVerifyResult::AccountExists(Account {
        nonce,
        balance,
        storage_root,
        code_hash,
    })
}

/// Minimal RLP list decoder.
///
/// Returns the items of an RLP list as raw byte vectors.
fn rlp_decode_list(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    if data.is_empty() {
        return Err("empty RLP data".into());
    }

    let (payload, _consumed) = decode_rlp_item(data)?;

    // The payload is a list; decode each item
    let mut items = Vec::new();
    let mut offset = 0;

    while offset < payload.len() {
        let first = payload[offset];

        if first < 0x80 {
            // Single byte
            items.push(vec![first]);
            offset += 1;
        } else if first <= 0xB7 {
            // Short string (0-55 bytes)
            let len = (first - 0x80) as usize;
            if offset + 1 + len > payload.len() {
                return Err("short string overflow".into());
            }
            items.push(payload[offset + 1..offset + 1 + len].to_vec());
            offset += 1 + len;
        } else if first <= 0xBF {
            // Long string
            let len_bytes = (first - 0xB7) as usize;
            if offset + 1 + len_bytes > payload.len() {
                return Err("long string len overflow".into());
            }
            let len = decode_be_uint(&payload[offset + 1..offset + 1 + len_bytes]);
            if offset + 1 + len_bytes + len > payload.len() {
                return Err("long string data overflow".into());
            }
            items.push(payload[offset + 1 + len_bytes..offset + 1 + len_bytes + len].to_vec());
            offset += 1 + len_bytes + len;
        } else if first <= 0xF7 {
            // Short list (encode as raw bytes for nested lists)
            let len = (first - 0xC0) as usize;
            if offset + 1 + len > payload.len() {
                return Err("short list overflow".into());
            }
            items.push(payload[offset..offset + 1 + len].to_vec());
            offset += 1 + len;
        } else {
            // Long list
            let len_bytes = (first - 0xF7) as usize;
            if offset + 1 + len_bytes > payload.len() {
                return Err("long list len overflow".into());
            }
            let len = decode_be_uint(&payload[offset + 1..offset + 1 + len_bytes]);
            items.push(payload[offset..offset + 1 + len_bytes + len].to_vec());
            offset += 1 + len_bytes + len;
        }
    }

    Ok(items)
}

/// Decode a single RLP item, returning its payload and total consumed bytes.
fn decode_rlp_item(data: &[u8]) -> Result<(Vec<u8>, usize), String> {
    if data.is_empty() {
        return Err("empty data".into());
    }

    let first = data[0];

    if first <= 0x7F {
        Ok((vec![first], 1))
    } else if first <= 0xB7 {
        let len = (first - 0x80) as usize;
        if data.len() < 1 + len {
            return Err("short string truncated".into());
        }
        Ok((data[1..1 + len].to_vec(), 1 + len))
    } else if first <= 0xBF {
        let len_bytes = (first - 0xB7) as usize;
        if data.len() < 1 + len_bytes {
            return Err("long string len truncated".into());
        }
        let len = decode_be_uint(&data[1..1 + len_bytes]);
        if data.len() < 1 + len_bytes + len {
            return Err("long string truncated".into());
        }
        Ok((
            data[1 + len_bytes..1 + len_bytes + len].to_vec(),
            1 + len_bytes + len,
        ))
    } else if first <= 0xF7 {
        let len = (first - 0xC0) as usize;
        if data.len() < 1 + len {
            return Err("short list truncated".into());
        }
        Ok((data[1..1 + len].to_vec(), 1 + len))
    } else {
        let len_bytes = (first - 0xF7) as usize;
        if data.len() < 1 + len_bytes {
            return Err("long list len truncated".into());
        }
        let len = decode_be_uint(&data[1..1 + len_bytes]);
        if data.len() < 1 + len_bytes + len {
            return Err("long list truncated".into());
        }
        Ok((
            data[1 + len_bytes..1 + len_bytes + len].to_vec(),
            1 + len_bytes + len,
        ))
    }
}

/// Decode a big-endian unsigned integer from bytes.
fn decode_be_uint(bytes: &[u8]) -> usize {
    let mut result = 0usize;
    for &b in bytes {
        result = (result << 8) | b as usize;
    }
    result
}

/// Decode a u64 from RLP bytes.
fn decode_u64(data: &[u8]) -> u64 {
    if data.is_empty() {
        return 0;
    }
    let mut result = 0u64;
    for &b in data {
        result = (result << 8) | b as u64;
    }
    result
}

/// Decode a U256 from RLP bytes.
fn decode_u256(data: &[u8]) -> U256 {
    if data.is_empty() {
        return U256::ZERO;
    }
    U256::from_be_slice(data)
}

// --- RLP encoding helpers (used by tests to build proof fixtures) ---

#[cfg(test)]
fn rlp_encode_u64(value: u64) -> Vec<u8> {
    if value == 0 {
        return vec![0x80]; // empty string
    }
    if value < 0x80 {
        return vec![value as u8];
    }

    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(8);
    let significant = &bytes[start..];
    let len = significant.len();

    let mut encoded = Vec::with_capacity(1 + len);
    encoded.push(0x80 + len as u8);
    encoded.extend_from_slice(significant);
    encoded
}

#[cfg(test)]
fn rlp_encode_u256(value: U256) -> Vec<u8> {
    if value.is_zero() {
        return vec![0x80]; // empty string
    }

    let bytes = value.to_be_bytes::<32>();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(32);
    let significant = &bytes[start..];

    if significant.len() == 1 && significant[0] < 0x80 {
        return vec![significant[0]];
    }

    let len = significant.len();
    let mut encoded = Vec::with_capacity(1 + len);
    encoded.push(0x80 + len as u8);
    encoded.extend_from_slice(significant);
    encoded
}

#[cfg(test)]
fn rlp_encode_b256(value: &B256) -> Vec<u8> {
    let mut encoded = Vec::with_capacity(33);
    encoded.push(0x80 + 32);
    encoded.extend_from_slice(value.as_slice());
    encoded
}

#[cfg(test)]
fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let payload_len: usize = items.iter().map(|i| i.len()).sum();

    let mut result = Vec::with_capacity(1 + payload_len);
    if payload_len < 56 {
        result.push(0xC0 + payload_len as u8);
    } else {
        let len_bytes = encode_be_uint(payload_len);
        result.push(0xF7 + len_bytes.len() as u8);
        result.extend_from_slice(&len_bytes);
    }

    for item in items {
        result.extend_from_slice(item);
    }

    result
}

#[cfg(test)]
fn encode_be_uint(value: usize) -> Vec<u8> {
    if value == 0 {
        return vec![0];
    }
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    bytes[start..].to_vec()
}

#[cfg(test)]
fn rlp_encode_account(account: &Account) -> Vec<u8> {
    let nonce = rlp_encode_u64(account.nonce);
    let balance = rlp_encode_u256(account.balance);
    let storage_root = rlp_encode_b256(&account.storage_root);
    let code_hash = rlp_encode_b256(&account.code_hash);

    rlp_encode_list(&[nonce, balance, storage_root, code_hash])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Empty trie hash (Keccak256 of RLP-encoded empty string = 0x80).
    fn empty_trie_hash() -> B256 {
        let (hash, _) = KeccakChip::keccak256(&[0x80]);
        hash
    }

    fn test_account() -> Account {
        Account {
            nonce: 42,
            balance: U256::from(1_000_000_000_000_000_000u64), // 1 ETH
            storage_root: empty_trie_hash(),
            code_hash: {
                let (h, _) = KeccakChip::keccak256(&[]);
                h
            },
        }
    }

    #[test]
    fn compact_path_decoding() {
        // Leaf with even key: prefix 0x20
        let (nibbles, is_leaf) = decode_compact_path(&[0x20, 0xAB, 0xCD]);
        assert!(is_leaf);
        assert_eq!(nibbles, vec![0x0A, 0x0B, 0x0C, 0x0D]);

        // Leaf with odd key: prefix 0x3X
        let (nibbles, is_leaf) = decode_compact_path(&[0x35, 0xAB]);
        assert!(is_leaf);
        assert_eq!(nibbles, vec![0x05, 0x0A, 0x0B]);

        // Extension with even key: prefix 0x00
        let (nibbles, is_leaf) = decode_compact_path(&[0x00, 0xAB]);
        assert!(!is_leaf);
        assert_eq!(nibbles, vec![0x0A, 0x0B]);

        // Extension with odd key: prefix 0x1X
        let (nibbles, is_leaf) = decode_compact_path(&[0x1A, 0xBC]);
        assert!(!is_leaf);
        assert_eq!(nibbles, vec![0x0A, 0x0B, 0x0C]);
    }

    #[test]
    fn bytes_to_nibbles_conversion() {
        assert_eq!(
            bytes_to_nibbles(&[0xAB, 0xCD]),
            vec![0x0A, 0x0B, 0x0C, 0x0D]
        );
        assert_eq!(
            bytes_to_nibbles(&[0x00, 0xFF]),
            vec![0x00, 0x00, 0x0F, 0x0F]
        );
    }

    #[test]
    fn rlp_encode_decode_u64() {
        assert_eq!(rlp_encode_u64(0), vec![0x80]);
        assert_eq!(rlp_encode_u64(1), vec![0x01]);
        assert_eq!(rlp_encode_u64(127), vec![0x7F]);
        assert_eq!(rlp_encode_u64(128), vec![0x81, 0x80]);
        assert_eq!(rlp_encode_u64(256), vec![0x82, 0x01, 0x00]);
    }

    #[test]
    fn rlp_account_roundtrip() {
        let account = test_account();
        let encoded = rlp_encode_account(&account);

        // Should be a valid RLP list
        assert!(encoded[0] >= 0xC0, "should start with list prefix");

        // Decode it back
        let result = decode_account(&encoded);
        assert_eq!(result, MptVerifyResult::AccountExists(account));
    }

    #[test]
    fn simple_leaf_proof() {
        // Construct a minimal single-leaf trie proof
        let address = Address::repeat_byte(0x42);
        let account = test_account();

        // Compute key = Keccak256(address)
        let (key_hash, _) = KeccakChip::keccak256(address.as_slice());
        let key_nibbles = bytes_to_nibbles(key_hash.as_slice());

        // Build a leaf node: compact-encoded full key path + account RLP
        let mut compact_path = Vec::new();
        // Leaf flag (0x20) + even length
        compact_path.push(0x20);
        for chunk in key_nibbles.chunks(2) {
            compact_path.push((chunk[0] << 4) | chunk[1]);
        }

        let account_rlp = rlp_encode_account(&account);

        // RLP-encode the leaf node: [compact_path, account_rlp]
        let path_encoded = rlp_encode_bytes(&compact_path);
        let value_encoded = rlp_encode_bytes(&account_rlp);
        let leaf_node = rlp_encode_list(&[path_encoded, value_encoded]);

        // Compute root = Keccak256(leaf_node)
        let (root, _) = KeccakChip::keccak256(&leaf_node);

        let witness = MptWitness {
            state_root: root,
            address,
            proof_nodes: vec![leaf_node],
        };

        let result = verify_mpt_proof(&witness);
        assert_eq!(result, MptVerifyResult::AccountExists(account));
    }

    #[test]
    fn wrong_root_fails() {
        let address = Address::repeat_byte(0x42);
        let account = test_account();

        let (key_hash, _) = KeccakChip::keccak256(address.as_slice());
        let key_nibbles = bytes_to_nibbles(key_hash.as_slice());

        let mut compact_path = Vec::new();
        compact_path.push(0x20);
        for chunk in key_nibbles.chunks(2) {
            compact_path.push((chunk[0] << 4) | chunk[1]);
        }

        let account_rlp = rlp_encode_account(&account);
        let path_encoded = rlp_encode_bytes(&compact_path);
        let value_encoded = rlp_encode_bytes(&account_rlp);
        let leaf_node = rlp_encode_list(&[path_encoded, value_encoded]);

        // Wrong root hash
        let witness = MptWitness {
            state_root: B256::repeat_byte(0xFF),
            address,
            proof_nodes: vec![leaf_node],
        };

        let result = verify_mpt_proof(&witness);
        assert!(matches!(result, MptVerifyResult::Invalid(_)));
    }

    #[test]
    fn empty_proof_fails() {
        let witness = MptWitness {
            state_root: B256::ZERO,
            address: Address::ZERO,
            proof_nodes: vec![],
        };

        let result = verify_mpt_proof(&witness);
        assert!(matches!(result, MptVerifyResult::Invalid(_)));
    }

    /// Helper: RLP-encode raw bytes as a string.
    fn rlp_encode_bytes(data: &[u8]) -> Vec<u8> {
        if data.len() == 1 && data[0] < 0x80 {
            return data.to_vec();
        }

        let len = data.len();
        if len < 56 {
            let mut encoded = Vec::with_capacity(1 + len);
            encoded.push(0x80 + len as u8);
            encoded.extend_from_slice(data);
            encoded
        } else {
            let len_bytes = encode_be_uint(len);
            let mut encoded = Vec::with_capacity(1 + len_bytes.len() + len);
            encoded.push(0xB7 + len_bytes.len() as u8);
            encoded.extend_from_slice(&len_bytes);
            encoded.extend_from_slice(data);
            encoded
        }
    }
}
