//! Test helpers and unit tests for commitment suites.

#[cfg(any(test, feature = "test-utils"))]
use ghostpool_primitives::{ProtocolBinding, ProtocolHash};

#[cfg(any(test, feature = "test-utils"))]
use crate::{CommitmentSuite, Keccak256WireV1};

/// Compute the default protocol hash used by local test fixtures.
#[cfg(any(test, feature = "test-utils"))]
pub fn default_protocol_hash() -> ProtocolHash {
    Keccak256WireV1.protocol_hash(&ProtocolBinding::default())
}

#[cfg(test)]
mod unit {
    use alloy_primitives::{B256, U256, hex};
    use ghostpool_primitives::{
        ChainAnchor, CommitmentSuiteId, EncryptionHeader, LeafPublicInputs, NullifierIndex,
        PublicMeta,
    };

    use crate::{
        CiphertextCommitmentInput, CommitmentError, CommitmentSuite, Keccak256WireV1,
        TxCommitInput, default_protocol_hash, resolve_commitment_suite,
    };

    fn sample_inputs() -> (
        u64,
        u8,
        Vec<u8>,
        PublicMeta,
        EncryptionHeader,
        ChainAnchor,
        NullifierIndex,
    ) {
        (
            31337,
            1,
            vec![0x02, 0xAA, 0xBB, 0xCC],
            PublicMeta::new(21_000, U256::from(100), U256::from(2)),
            EncryptionHeader::new(
                7,
                B256::repeat_byte(0xA1),
                vec![0x01, 0x02],
                vec![0x03, 0x04, 0x05],
            ),
            ChainAnchor::new(
                B256::repeat_byte(0xB1),
                100,
                B256::repeat_byte(0xB2),
                U256::from(10),
            ),
            NullifierIndex::from_raw(B256::repeat_byte(0xC1)),
        )
    }

    #[test]
    fn commitment_inputs_are_domain_separated() {
        let suite = Keccak256WireV1;
        let (chain_id, protocol_version, payload, meta, header, anchor, nullifier) =
            sample_inputs();
        let public_meta_commitment = suite.public_meta_commitment(&meta);
        let payload_commitment = suite.payload_commitment(chain_id, protocol_version, &payload);

        let c1 = suite.ciphertext_commitment(CiphertextCommitmentInput {
            chain_id,
            protocol_version,
            encryption_header: &header,
            anchor: &anchor,
            public_meta_commitment,
            nullifier,
            payload_commitment,
            ciphertext: b"ciphertext",
        });
        let c2 = suite.ciphertext_commitment(CiphertextCommitmentInput {
            ciphertext: b"other",
            ..CiphertextCommitmentInput {
                chain_id,
                protocol_version,
                encryption_header: &header,
                anchor: &anchor,
                public_meta_commitment,
                nullifier,
                payload_commitment,
                ciphertext: b"ciphertext",
            }
        });
        assert_ne!(c1, c2);
    }

    #[test]
    fn tx_commit_binds_anchor_state_root() {
        let suite = Keccak256WireV1;
        let (chain_id, protocol_version, payload, meta, header, anchor, nullifier) =
            sample_inputs();
        let public_meta_commitment = suite.public_meta_commitment(&meta);
        let payload_commitment = suite.payload_commitment(chain_id, protocol_version, &payload);
        let ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
            chain_id,
            protocol_version,
            encryption_header: &header,
            anchor: &anchor,
            public_meta_commitment,
            nullifier,
            payload_commitment,
            ciphertext: b"ciphertext",
        });
        let protocol_hash = default_protocol_hash();

        let commit1 = suite.tx_commit(TxCommitInput {
            chain_id,
            protocol_version,
            protocol_hash,
            payload_commitment,
            ciphertext_commitment,
            nullifier,
            public_meta_commitment,
            anchor: &anchor,
        });
        let changed_anchor = ChainAnchor::new(
            anchor.block_hash,
            anchor.block_number,
            B256::repeat_byte(0x99),
            anchor.base_fee_per_gas,
        );
        let commit2 = suite.tx_commit(TxCommitInput {
            anchor: &changed_anchor,
            ..TxCommitInput {
                chain_id,
                protocol_version,
                protocol_hash,
                payload_commitment,
                ciphertext_commitment,
                nullifier,
                public_meta_commitment,
                anchor: &anchor,
            }
        });

        assert_ne!(commit1, commit2);
    }

    #[test]
    fn unsupported_suite_is_typed_error() {
        let id = CommitmentSuiteId::from_bytes(bytes::Bytes::from_static(b"poseidon2/v1"));
        assert!(matches!(
            resolve_commitment_suite(&id),
            Err(CommitmentError::UnsupportedCommitmentSuite { .. })
        ));
    }

    #[test]
    fn commitment_vectors_are_stable() {
        let suite = Keccak256WireV1;
        let (chain_id, protocol_version, payload, meta, header, anchor, nullifier) =
            sample_inputs();
        let payload_commitment = suite.payload_commitment(chain_id, protocol_version, &payload);
        let public_meta_commitment = suite.public_meta_commitment(&meta);
        let protocol_hash = default_protocol_hash();
        let ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
            chain_id,
            protocol_version,
            encryption_header: &header,
            anchor: &anchor,
            public_meta_commitment,
            nullifier,
            payload_commitment,
            ciphertext: b"ciphertext",
        });
        let tx_commit = suite.tx_commit(TxCommitInput {
            chain_id,
            protocol_version,
            protocol_hash,
            payload_commitment,
            ciphertext_commitment,
            nullifier,
            public_meta_commitment,
            anchor: &anchor,
        });
        let nullifier_index = suite.nullifier_index_from_sec1_gamma(&[0x02; 33]);
        let leaf_inputs = LeafPublicInputs::new(
            nullifier,
            payload_commitment,
            ciphertext_commitment,
            public_meta_commitment,
            tx_commit,
            anchor,
            chain_id,
            protocol_hash,
            protocol_version,
        );
        let leaf_public_input_encoding_hash = suite.leaf_public_input_encoding_hash();
        let leaf_public_inputs_hash = suite.leaf_public_inputs_hash(&leaf_inputs);

        assert_eq!(
            payload_commitment.as_bytes(),
            &B256::from_slice(&hex!(
                "5ca10e2b2bc689cdfaa8b6655e5906c2a8728359a314910c1a18306b7ccf8a5c"
            ))
        );
        assert_eq!(
            public_meta_commitment.as_bytes(),
            &B256::from_slice(&hex!(
                "523529f3b9b119514988ba20395c8c53ea151247e8fa171499e8ca3b0d622802"
            ))
        );
        assert_eq!(
            ciphertext_commitment.as_bytes(),
            &B256::from_slice(&hex!(
                "79d05b5c1c72d5544d978adfb904c7877bd5f1c45bb14550722809a51014d069"
            ))
        );
        assert_eq!(
            protocol_hash.as_bytes(),
            &B256::from_slice(&hex!(
                "a7479dbfd57a3490b77a28158209696f016cbda2b2b1ff628971968d01178603"
            ))
        );
        assert_eq!(
            tx_commit.as_bytes(),
            &B256::from_slice(&hex!(
                "ef170a3962784110ffdecec0792a6036316804c231da129143781732296f4576"
            ))
        );
        assert_eq!(
            nullifier_index.as_bytes(),
            &B256::from_slice(&hex!(
                "4f203b21eaf70528b10da3bf14afdb19a6ee1e0a2fb8f2192a5a1bc61346c227"
            ))
        );
        assert_eq!(
            leaf_public_input_encoding_hash,
            B256::from_slice(&hex!(
                "c09f8983fbc892af42598fb72c93cd252f9e4d2f66d729492efdd0d4fc12d451"
            ))
        );
        assert_eq!(
            leaf_public_inputs_hash,
            B256::from_slice(&hex!(
                "c3a8da626fa2e9be11b07bd2fbebe1c08357c30e9d9a543c66b6fb772c7494f8"
            ))
        );
    }
}
