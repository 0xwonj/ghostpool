//! Optional validator submission boundary.

use async_trait::async_trait;
use ghostpool_primitives::{NullifierIndex, TxCommit};
use serde::{Deserialize, Serialize};

use crate::{ClientResult, PreparedEncryptedTransaction};

/// Receipt from submitting a prepared transaction to a validator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitReceipt {
    /// Submitted nullifier.
    pub nullifier: NullifierIndex,
    /// Submitted transaction commitment.
    pub tx_commit: TxCommit,
    /// Whether the validator accepted the envelope.
    pub accepted: bool,
    /// Validator-side result label.
    pub result: String,
}

/// Optional submitter for prepared encrypted transactions.
#[async_trait]
pub trait PreparedTransactionSubmitter: Send + Sync {
    /// Submit a prepared transaction.
    async fn submit(&self, prepared: &PreparedEncryptedTransaction) -> ClientResult<SubmitReceipt>;
}
