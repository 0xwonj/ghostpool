use alloy_primitives::{Address, B256, U256};
use ghostpool_primitives::{PayloadCommitment, PublicMetaCommitment, TxCommit};
use serde::{Deserialize, Serialize};

/// Successful native statement report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatementReport {
    /// Recovered sender.
    pub sender: Address,

    /// EIP-2718 transaction hash.
    pub tx_hash: B256,

    /// EIP-1559 signing hash.
    pub tx_signing_hash: B256,

    /// Intrinsic gas.
    pub intrinsic_gas: u64,

    /// Worst-case upfront cost.
    pub max_cost: U256,

    /// Payload commitment.
    pub payload_commitment: PayloadCommitment,

    /// Public metadata commitment.
    pub public_meta_commitment: PublicMetaCommitment,

    /// Transaction commitment.
    pub tx_commit: TxCommit,
}
