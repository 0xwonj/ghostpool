//! Domain-separated hashing functions.

use alloy_primitives::B256;

use crate::poseidon2::{digest_to_b256, poseidon2_hash};
use crate::{DomainBinding, Nullifier, PublicMeta, PurposeTag, TxCommit};

/// Compute a domain-separated Poseidon2 hash.
///
/// Format: `Poseidon2(tag, binding_prefix || data)`.
pub fn hash_with_domain(binding: &DomainBinding, tag: PurposeTag, data: &[u8]) -> B256 {
    let prefix = binding.prefix_bytes();
    let mut input = Vec::with_capacity(prefix.len() + data.len());
    input.extend_from_slice(&prefix);
    input.extend_from_slice(data);
    let digest = poseidon2_hash(tag.domain_tag(), &input);
    digest_to_b256(&digest)
}

/// Compute a transaction commitment.
///
/// `tx_commit = Poseidon2("TX_COMMIT", binding || ct_commit || N || meta_commit || anchor)`.
pub fn compute_tx_commit(
    binding: &DomainBinding,
    ciphertext_commitment: &B256,
    nullifier: &Nullifier,
    meta_commitment: &B256,
    anchor_block_hash: &B256,
) -> TxCommit {
    let mut data = Vec::with_capacity(128);
    data.extend_from_slice(ciphertext_commitment.as_slice());
    data.extend_from_slice(nullifier.as_bytes().as_slice());
    data.extend_from_slice(meta_commitment.as_slice());
    data.extend_from_slice(anchor_block_hash.as_slice());

    let hash = hash_with_domain(binding, PurposeTag::TxCommit, &data);
    TxCommit::from_raw(hash)
}

/// Compute a ciphertext commitment.
pub fn compute_ciphertext_commit(binding: &DomainBinding, ciphertext: &[u8]) -> B256 {
    hash_with_domain(binding, PurposeTag::CiphertextCommit, ciphertext)
}

/// Compute a metadata commitment.
pub fn compute_meta_commit(binding: &DomainBinding, meta: &PublicMeta) -> B256 {
    hash_with_domain(binding, PurposeTag::MetaCommit, &meta.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_commit_binding() {
        let binding = DomainBinding::mainnet();
        let ciphertext_commitment = B256::repeat_byte(0xCC);
        let nullifier = Nullifier::from_raw(B256::repeat_byte(0x01));
        let meta_commitment = B256::repeat_byte(0xDD);
        let anchor = B256::repeat_byte(0xAA);

        let commit1 = compute_tx_commit(
            &binding,
            &ciphertext_commitment,
            &nullifier,
            &meta_commitment,
            &anchor,
        );

        let commit2 = compute_tx_commit(
            &binding,
            &B256::repeat_byte(0xCD),
            &nullifier,
            &meta_commitment,
            &anchor,
        );
        assert_ne!(commit1, commit2);
    }

    #[test]
    fn hash_with_domain_purpose_separation() {
        let binding = DomainBinding::mainnet();
        let data = b"same data";

        let h1 = hash_with_domain(&binding, PurposeTag::Nullifier, data);
        let h2 = hash_with_domain(&binding, PurposeTag::TxCommit, data);

        assert_ne!(h1, h2);
    }

    #[test]
    fn ciphertext_commit_deterministic() {
        let binding = DomainBinding::mainnet();
        let ct = b"encrypted payload";

        let c1 = compute_ciphertext_commit(&binding, ct);
        let c2 = compute_ciphertext_commit(&binding, ct);
        assert_eq!(c1, c2);
    }
}
