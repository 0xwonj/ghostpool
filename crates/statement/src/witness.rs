use alloy_primitives::Bytes;
use ghostpool_crypto::SigningScalar;
use ghostpool_primitives::{EncryptionHeader, PublicMeta};
use serde::{Deserialize, Serialize};

/// Private witness for native reference checking.
pub struct LeafWitness {
    /// Exact EIP-2718 signed transaction bytes.
    pub signed_eip1559_tx: Bytes,

    /// Public metadata opening from the envelope.
    pub public_meta: PublicMeta,

    /// EIP-1186 account proof witness.
    pub account_proof: AccountProofWitness,

    /// RLP-encoded anchor block header. The statement asserts that this header
    /// hashes to `anchor.block_hash` and carries the public anchor fields.
    pub anchor_header_rlp: Bytes,

    /// Nullifier witness.
    pub nullifier_witness: NullifierWitness,

    /// Encrypted-envelope binding witness.
    pub encryption_binding: EncryptionBindingWitness,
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

/// Encrypted-envelope binding witness.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptionBindingWitness {
    /// Public encryption header from the envelope.
    pub encryption_header: EncryptionHeader,

    /// Ciphertext bytes from the envelope.
    pub ciphertext: Bytes,

    /// Scheme-specific private witness bytes for the binding relation. For the
    /// production ECIES suite this is the ephemeral secret scalar, so it must
    /// never appear in logs or error output.
    pub scheme_witness: Bytes,
}

impl core::fmt::Debug for EncryptionBindingWitness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EncryptionBindingWitness")
            .field("encryption_header", &self.encryption_header)
            .field("ciphertext_len", &self.ciphertext.len())
            .field("scheme_witness", &"<redacted>")
            .finish()
    }
}
