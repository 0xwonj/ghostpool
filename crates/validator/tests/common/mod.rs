use alloy_primitives::{B256, U256};
use ghostpool_commitments::{
    CiphertextCommitmentInput, CommitmentSuite, Keccak256WireV1, TxCommitInput,
};
use ghostpool_primitives::{
    ChainAnchor, DomainBinding, EncryptionHeader, LeafPublicInputs, NullifierIndex, PublicMeta,
    TxEnvelope, TxEnvelopeBuilder,
};
use ghostpool_verifier::LeafVerifier;
use ghostpool_verifier_backends::{InsecureFixtureVerifier, fixtures};

pub fn build_fixture_envelope(
    domain: &DomainBinding,
    ciphertext: impl Into<Vec<u8>>,
    nullifier: NullifierIndex,
    anchor_block_hash: B256,
    gas_limit: u64,
    max_fee_per_gas: U256,
    max_priority_fee_per_gas: U256,
) -> TxEnvelope {
    let ciphertext = ciphertext.into();
    let payload = vec![0x02, 0xAA, 0xBB, nullifier.as_bytes().as_slice()[0]];
    let anchor = ChainAnchor::new(anchor_block_hash, 100, B256::ZERO, U256::from(10));
    let encryption_header =
        EncryptionHeader::new(1, B256::repeat_byte(0xA1), vec![0x01], vec![0x02, 0x03]);
    let public_meta = PublicMeta::new(gas_limit, max_fee_per_gas, max_priority_fee_per_gas);
    let suite = Keccak256WireV1;
    let payload_commitment = suite.payload_commitment(domain.chain_id, domain.version, &payload);
    let public_meta_commitment = suite.public_meta_commitment(&public_meta);
    let ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
        chain_id: domain.chain_id,
        protocol_version: domain.version,
        encryption_header: &encryption_header,
        anchor: &anchor,
        public_meta_commitment,
        nullifier,
        payload_commitment,
        ciphertext: &ciphertext,
    });
    let protocol_hash = InsecureFixtureVerifier::new().protocol_hash().unwrap();
    let tx_commit = suite.tx_commit(TxCommitInput {
        chain_id: domain.chain_id,
        protocol_version: domain.version,
        protocol_hash,
        payload_commitment,
        ciphertext_commitment,
        nullifier,
        public_meta_commitment,
        anchor: &anchor,
    });

    let inputs = LeafPublicInputs::new(
        nullifier,
        payload_commitment,
        ciphertext_commitment,
        public_meta_commitment,
        tx_commit,
        anchor,
        domain.chain_id,
        protocol_hash,
        domain.version,
    );
    let leaf_proof = fixtures::make_insecure_leaf_proof(&inputs);

    TxEnvelopeBuilder::new()
        .ciphertext(ciphertext)
        .encryption_header(encryption_header)
        .payload_commitment(payload_commitment)
        .ciphertext_commitment(ciphertext_commitment)
        .nullifier(nullifier)
        .leaf_proof(leaf_proof)
        .public_meta(public_meta)
        .tx_commit(tx_commit)
        .anchor(anchor)
        .chain_id(domain.chain_id)
        .protocol_version(domain.version)
        .build()
        .unwrap()
}
