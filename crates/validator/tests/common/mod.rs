use alloy_primitives::{B256, U256};
use ghostpool_primitives::{
    DomainBinding, Nullifier, PROTOCOL_VERSION, PublicMeta, TxEnvelope, TxEnvelopeBuilder,
    compute_ciphertext_commit, compute_meta_commit, compute_tx_commit,
};
use ghostpool_proof::{LeafPublicInputs, StubBackend};

pub fn build_stub_envelope(
    domain: &DomainBinding,
    ciphertext: impl Into<Vec<u8>>,
    nullifier: Nullifier,
    anchor_block_hash: B256,
    gas_limit: u64,
    max_fee_per_gas: U256,
    max_priority_fee_per_gas: U256,
) -> TxEnvelope {
    let ciphertext = ciphertext.into();
    let public_meta = PublicMeta::new(
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        PROTOCOL_VERSION,
    );
    let ciphertext_commitment = compute_ciphertext_commit(domain, &ciphertext);
    let public_meta_commitment = compute_meta_commit(domain, &public_meta);
    let tx_commit = compute_tx_commit(
        domain,
        &ciphertext_commitment,
        &nullifier,
        &public_meta_commitment,
        &anchor_block_hash,
    );

    let inputs = LeafPublicInputs::new(
        nullifier,
        ciphertext_commitment,
        anchor_block_hash,
        domain.chain_id,
        domain.params_hash(),
        domain.version,
        public_meta_commitment,
        tx_commit,
    );
    let leaf_proof = StubBackend::make_leaf_proof(&inputs);

    TxEnvelopeBuilder::new()
        .ciphertext(ciphertext)
        .ciphertext_commitment(ciphertext_commitment)
        .nullifier(nullifier)
        .leaf_proof(leaf_proof)
        .public_meta(public_meta)
        .tx_commit(tx_commit)
        .anchor_block_hash(anchor_block_hash)
        .chain_id(domain.chain_id)
        .build()
        .unwrap()
}
