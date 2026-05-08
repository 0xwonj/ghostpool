//! Bridge between leaf circuit witness and public input types.
//!
//! Converts between the internal `LeafWitness` (used by the prover)
//! and the `LeafPublicInputs` (used by the verifier interface).

use ghostpool_primitives::{Nullifier, TxCommit};

use super::circuits::leaf::LeafWitness;
use crate::statement::LeafPublicInputs;

/// Extract `LeafPublicInputs` from a `LeafWitness`.
///
/// Maps the public fields of the witness to the protocol-level public input type.
pub fn extract_public_inputs(witness: &LeafWitness) -> LeafPublicInputs {
    LeafPublicInputs::new(
        Nullifier::from_raw(witness.nullifier),
        witness.ciphertext_commit,
        witness.anchor_hash,
        witness.chain_id,
        witness.protocol_hash,
        witness.version as u8,
        witness.meta_commit,
        TxCommit::from_raw(witness.tx_commit),
    )
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{B256, U256};

    use super::*;
    use crate::plonky3::chips::ecdsa::EcdsaSignature;

    #[test]
    fn extract_public_inputs_roundtrip() {
        let witness = LeafWitness {
            secret_key: U256::from(1),
            nonce: 1,
            tx_data: vec![0x42],
            nullifier_sig: EcdsaSignature::new(U256::from(1), U256::from(1)),
            value: U256::ZERO,
            gas_limit: 21000,
            gas_price: U256::from(1),
            account_proof: vec![],
            domain_prefix: b"ghostpool".to_vec(),

            nullifier: B256::repeat_byte(0x01),
            ciphertext_commit: B256::repeat_byte(0x02),
            anchor_hash: B256::repeat_byte(0x03),
            chain_id: 1,
            protocol_hash: B256::repeat_byte(0x04),
            version: 1,
            meta_commit: B256::repeat_byte(0x05),
            tx_commit: B256::repeat_byte(0x06),
            ref_digest: B256::repeat_byte(0x07),
        };

        let inputs = extract_public_inputs(&witness);
        assert_eq!(inputs.nullifier.as_bytes(), &witness.nullifier);
        assert_eq!(inputs.ciphertext_commit, witness.ciphertext_commit);
        assert_eq!(inputs.anchor_hash, witness.anchor_hash);
        assert_eq!(inputs.chain_id, witness.chain_id);
        assert_eq!(inputs.protocol_hash, witness.protocol_hash);
        assert_eq!(inputs.version, witness.version as u8);
        assert_eq!(inputs.public_meta_commit, witness.meta_commit);
        assert_eq!(inputs.tx_commit.as_bytes(), &witness.tx_commit);
    }
}
