use alloy_primitives::{Address, keccak256};
use alloy_rlp::Decodable;
use alloy_trie::{Nibbles, TrieAccount, proof::verify_proof};
use ghostpool_primitives::LeafPublicInputs;

use crate::{AccountProofWitness, StatementError};

pub(crate) fn ethereum_account_trie_key(sender: Address) -> Nibbles {
    Nibbles::unpack(keccak256(sender))
}

pub(crate) fn verify_account_proof(
    sender: Address,
    proof: &AccountProofWitness,
    inputs: &LeafPublicInputs,
) -> Result<TrieAccount, StatementError> {
    let key = ethereum_account_trie_key(sender);
    let expected = proof.account_rlp.clone();
    verify_proof(
        inputs.anchor.state_root,
        key,
        expected.clone(),
        proof.proof_nodes.iter(),
    )
    .map_err(|_| StatementError::AccountProofInvalid)?;

    match expected {
        Some(account_rlp) => {
            let mut raw = account_rlp.as_slice();
            let account =
                TrieAccount::decode(&mut raw).map_err(|_| StatementError::AccountRlpInvalid)?;
            if raw.is_empty() {
                Ok(account)
            } else {
                Err(StatementError::AccountRlpInvalid)
            }
        }
        None => Ok(TrieAccount::default()),
    }
}
