//! Per-transaction preparation request and output types.

use bytes::Bytes;
use ghostpool_primitives::{ChainAnchor, LeafPublicInputs, TxEnvelope};
use ghostpool_prover::ProverReport;

use crate::{PreparationReport, SigningWitnessReport, WitnessProviderReport};

/// Per-transaction request to prepare an encrypted GhostPool transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrepareEncryptedTransactionRequest {
    /// Exact EIP-2718 signed transaction bytes.
    pub signed_eip1559_tx: Bytes,
    /// Exact public anchor used for witness fetching and proof public inputs.
    pub anchor: ChainAnchor,
    /// Adapter-specific encryption context or recipient bytes.
    pub encryption_context: Bytes,
}

/// Prepared output for one encrypted GhostPool transaction.
#[derive(Debug, Clone)]
pub struct PreparedEncryptedTransaction {
    /// Validator-submittable envelope.
    pub envelope: TxEnvelope,
    /// Public inputs proven by the leaf proof.
    pub public_inputs: LeafPublicInputs,
    /// Prover report.
    pub prover_report: ProverReport,
    /// Witness provider report.
    pub witness_report: WitnessProviderReport,
    /// Local signing witness provider report.
    pub signing_witness_report: SigningWitnessReport,
    /// Client preparation report.
    pub preparation_report: PreparationReport,
}
