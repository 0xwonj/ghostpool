use alloy_primitives::Bytes;
use ghostpool_crypto::SigningScalar;
use ghostpool_primitives::PublicMeta;
use serde::{Deserialize, Serialize};

/// Private witness for native reference checking.
pub struct LeafWitness {
    /// Exact EIP-2718 signed transaction bytes.
    pub signed_eip1559_tx: Bytes,

    /// Public metadata opening from the envelope.
    pub public_meta: PublicMeta,

    /// EIP-1186 account proof witness.
    pub account_proof: AccountProofWitness,

    /// Nullifier witness.
    pub nullifier_witness: NullifierWitness,

    /// Payload opening.
    pub payload_opening: PayloadOpening,
}

/// Account trie proof witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountProofWitness {
    /// Claimed account RLP. `None` represents an absence/default-account proof.
    pub account_rlp: Option<Vec<u8>>,

    /// RLP-encoded trie proof nodes.
    pub proof_nodes: Vec<Bytes>,
}

/// Nullifier witness.
#[derive(Clone)]
pub struct NullifierWitness {
    /// Ethereum account signing scalar.
    pub signing_scalar: SigningScalar,
}

/// Payload opening witness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadOpening {
    /// Exact payload bytes committed by `payload_commitment`.
    pub payload: Bytes,
}
