//! Client-side privacy and preparation reports.

use ghostpool_primitives::EncryptionBindingSuiteId;
use serde::{Deserialize, Serialize};

/// Privacy facts for a prepared transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientPrivacyReport {
    /// Whether proving happened on the user's local machine.
    pub local_prover: bool,
    /// Whether validator or mempool received private witness material.
    pub validator_receives_witness: bool,
    /// Whether a remote prover received private witness material.
    pub remote_prover_receives_witness: bool,
    /// Whether the witness provider saw the queried account address.
    pub witness_provider_receives_address: bool,
    /// Whether local account secret material was exported outside the local
    /// client/prover trust boundary.
    pub signing_secret_exported: bool,
    /// Human-readable disclosure statement.
    pub disclosure: String,
}

impl ClientPrivacyReport {
    /// Report profile for local proving with JSON-RPC witness access.
    pub fn local_json_rpc_witness(disclosure: impl Into<String>) -> Self {
        Self {
            local_prover: true,
            validator_receives_witness: false,
            remote_prover_receives_witness: false,
            witness_provider_receives_address: true,
            signing_secret_exported: false,
            disclosure: disclosure.into(),
        }
    }

    /// Report profile from witness-provider and prover disclosure facts.
    pub fn from_preparation_facts(
        witness_provider_receives_address: bool,
        signing_secret_exported: bool,
        local_prover: bool,
        remote_prover_receives_witness: bool,
        disclosure: impl Into<String>,
    ) -> Self {
        Self {
            local_prover,
            validator_receives_witness: false,
            remote_prover_receives_witness,
            witness_provider_receives_address,
            signing_secret_exported,
            disclosure: disclosure.into(),
        }
    }
}

/// High-level report for one prepared encrypted transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparationReport {
    /// Encryption binding suite used by the adapter output.
    pub encryption_binding_suite_id: EncryptionBindingSuiteId,
    /// Encryption adapter profile label, such as `local-test` or `production`.
    pub encryption_label: String,
    /// Whether the encrypted payload path is a production encryption scheme.
    pub production_encryption: bool,
    /// Privacy facts for this preparation.
    pub privacy: ClientPrivacyReport,
}
