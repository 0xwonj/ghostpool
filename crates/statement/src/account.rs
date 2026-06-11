use alloy_primitives::{Address, B256, keccak256};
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
    verify_account_proof_witness(sender, proof, inputs.anchor.state_root)
}

/// Verify an EIP-1186 account-proof witness against a state root.
///
/// Clients use this for fail-fast witness validation before proving; the
/// statement enforces the same relation in-proof.
pub fn verify_account_proof_witness(
    sender: Address,
    proof: &AccountProofWitness,
    state_root: B256,
) -> Result<TrieAccount, StatementError> {
    let key = ethereum_account_trie_key(sender);
    let expected = proof.account_rlp.clone();
    verify_proof(state_root, key, expected.clone(), proof.proof_nodes.iter())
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

#[cfg(test)]
mod tests {
    use alloy_primitives::{Address, U256};
    use alloy_trie::{EMPTY_ROOT_HASH, HashBuilder, KECCAK_EMPTY, proof::ProofRetainer};

    use super::*;
    use crate::AccountProofWitness;

    fn account(nonce: u64) -> TrieAccount {
        TrieAccount {
            nonce,
            balance: U256::from(1_000u64 + nonce),
            storage_root: EMPTY_ROOT_HASH,
            code_hash: KECCAK_EMPTY,
        }
    }

    /// Build a multi-account trie (branch + extension/leaf structure) and
    /// retain proofs for every requested key.
    fn multi_account_trie(
        members: &[(Address, TrieAccount)],
        retain: &[Address],
    ) -> (alloy_primitives::B256, Vec<(Nibbles, Vec<u8>)>, HashBuilder) {
        let mut leaves: Vec<(Nibbles, Vec<u8>)> = members
            .iter()
            .map(|(address, account)| {
                (
                    ethereum_account_trie_key(*address),
                    alloy_rlp::encode(account).to_vec(),
                )
            })
            .collect();
        leaves.sort_by_key(|leaf| leaf.0);

        let retainer =
            ProofRetainer::from_iter(retain.iter().map(|a| ethereum_account_trie_key(*a)));
        let mut builder = HashBuilder::default().with_proof_retainer(retainer);
        for (key, value) in &leaves {
            builder.add_leaf(*key, value);
        }
        let root = builder.root();
        (root, leaves, builder)
    }

    fn proof_nodes_for(builder: &mut HashBuilder) -> Vec<alloy_primitives::Bytes> {
        builder
            .take_proof_nodes()
            .into_nodes_sorted()
            .into_iter()
            .map(|(_, node)| node)
            .collect()
    }

    fn member_addresses() -> Vec<Address> {
        // Enough accounts to force branch nodes plus extension/leaf paths.
        (1u8..=8).map(|i| Address::from_slice(&[i; 20])).collect()
    }

    #[test]
    fn membership_proof_in_multi_account_trie_verifies() {
        let members: Vec<(Address, TrieAccount)> = member_addresses()
            .into_iter()
            .enumerate()
            .map(|(i, address)| (address, account(i as u64)))
            .collect();
        let target = members[3].0;
        let expected_account = members[3].1;
        let (root, _, mut builder) = multi_account_trie(&members, &[target]);

        let witness = AccountProofWitness {
            account_rlp: Some(alloy_rlp::encode(expected_account).to_vec()),
            proof_nodes: proof_nodes_for(&mut builder),
        };
        let decoded =
            verify_account_proof_witness(target, &witness, root).expect("membership proof");
        assert_eq!(decoded, expected_account);
    }

    #[test]
    fn absence_proof_yields_default_account() {
        let members: Vec<(Address, TrieAccount)> = member_addresses()
            .into_iter()
            .enumerate()
            .map(|(i, address)| (address, account(i as u64)))
            .collect();
        let absent = Address::from_slice(&[0xEE; 20]);
        let (root, _, mut builder) = multi_account_trie(&members, &[absent]);

        let witness = AccountProofWitness {
            account_rlp: None,
            proof_nodes: proof_nodes_for(&mut builder),
        };
        let decoded = verify_account_proof_witness(absent, &witness, root).expect("absence proof");
        assert_eq!(decoded, TrieAccount::default());
    }

    #[test]
    fn absence_claim_for_member_is_rejected() {
        let members: Vec<(Address, TrieAccount)> = member_addresses()
            .into_iter()
            .enumerate()
            .map(|(i, address)| (address, account(i as u64)))
            .collect();
        let target = members[2].0;
        let (root, _, mut builder) = multi_account_trie(&members, &[target]);

        let witness = AccountProofWitness {
            account_rlp: None,
            proof_nodes: proof_nodes_for(&mut builder),
        };
        assert_eq!(
            verify_account_proof_witness(target, &witness, root).unwrap_err(),
            StatementError::AccountProofInvalid
        );
    }

    #[test]
    fn tampered_proof_node_is_rejected() {
        let members: Vec<(Address, TrieAccount)> = member_addresses()
            .into_iter()
            .enumerate()
            .map(|(i, address)| (address, account(i as u64)))
            .collect();
        let target = members[3].0;
        let expected_account = members[3].1;
        let (root, _, mut builder) = multi_account_trie(&members, &[target]);

        let mut proof_nodes = proof_nodes_for(&mut builder);
        let mut tampered = proof_nodes
            .last()
            .expect("at least one proof node")
            .to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let last_index = proof_nodes.len() - 1;
        proof_nodes[last_index] = tampered.into();

        let witness = AccountProofWitness {
            account_rlp: Some(alloy_rlp::encode(expected_account).to_vec()),
            proof_nodes,
        };
        assert_eq!(
            verify_account_proof_witness(target, &witness, root).unwrap_err(),
            StatementError::AccountProofInvalid
        );
    }

    #[test]
    fn wrong_account_value_is_rejected() {
        let members: Vec<(Address, TrieAccount)> = member_addresses()
            .into_iter()
            .enumerate()
            .map(|(i, address)| (address, account(i as u64)))
            .collect();
        let target = members[3].0;
        let (root, _, mut builder) = multi_account_trie(&members, &[target]);

        let witness = AccountProofWitness {
            account_rlp: Some(alloy_rlp::encode(account(99)).to_vec()),
            proof_nodes: proof_nodes_for(&mut builder),
        };
        assert_eq!(
            verify_account_proof_witness(target, &witness, root).unwrap_err(),
            StatementError::AccountProofInvalid
        );
    }
}
