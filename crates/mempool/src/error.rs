//! Pool-specific errors.

use alloy_primitives::{B256, U256};
use bytes::Bytes;
use ghostpool_commitments::CommitmentError;
use ghostpool_primitives::{CiphertextCommitment, NullifierIndex, TxCommit};
use ghostpool_verifier::VerifyError;
use serde::{Deserialize, Serialize};

/// Result type for pool operations.
pub type Result<T> = std::result::Result<T, Error>;

/// Stable rejection code for admission and pool errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum RejectionCode {
    PoolFull,
    DuplicateTransaction,
    TransactionNotFound,
    NullifierUsed,
    PostProofNullifierUsed,
    ConflictingConfirmedNullifier,
    StaleOpening,
    TerminalOpeningState,
    ProofVerificationFailed,
    CommitmentError,
    ChainProviderError,
    StaleLeafAnchor,
    CandidateRevalidationRejected,
    InvalidAnchorBlockNumber,
    InvalidAnchorStateRoot,
    InvalidAnchorBaseFee,
    InvalidPublicFeeCaps,
    FeeCapBelowAnchorBaseFee,
    GasLimitBelowMinimum,
    PublicMaxCostOverflow,
    InvalidCiphertextCommitment,
    InvalidTxCommitment,
    InvalidConfirmedNullifierArtifact,
    ConfirmedNullifierChainMismatch,
    ConfirmedNullifierVersionMismatch,
    ConfirmedNullifierAdmissionDomainMismatch,
    ConfirmedNullifierCommitmentSuiteMismatch,
    ConfirmedNullifierH2cSuiteMismatch,
    EnvelopeTooLarge,
    InvalidDomainBinding,
    VersionMismatch,
    ReplacementRejected,
    InvalidConfig,
}

impl RejectionCode {
    /// Stable snake-case string used by RPC and artifacts.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PoolFull => "pool_full",
            Self::DuplicateTransaction => "duplicate_transaction",
            Self::TransactionNotFound => "transaction_not_found",
            Self::NullifierUsed => "nullifier_used",
            Self::PostProofNullifierUsed => "post_proof_nullifier_used",
            Self::ConflictingConfirmedNullifier => "conflicting_confirmed_nullifier",
            Self::StaleOpening => "stale_opening",
            Self::TerminalOpeningState => "terminal_opening_state",
            Self::ProofVerificationFailed => "proof_verification_failed",
            Self::CommitmentError => "commitment_error",
            Self::ChainProviderError => "chain_provider_error",
            Self::StaleLeafAnchor => "stale_leaf_anchor",
            Self::CandidateRevalidationRejected => "candidate_revalidation_rejected",
            Self::InvalidAnchorBlockNumber => "invalid_anchor_block_number",
            Self::InvalidAnchorStateRoot => "invalid_anchor_state_root",
            Self::InvalidAnchorBaseFee => "invalid_anchor_base_fee",
            Self::InvalidPublicFeeCaps => "invalid_public_fee_caps",
            Self::FeeCapBelowAnchorBaseFee => "fee_cap_below_anchor_base_fee",
            Self::GasLimitBelowMinimum => "gas_limit_below_minimum",
            Self::PublicMaxCostOverflow => "public_max_cost_overflow",
            Self::InvalidCiphertextCommitment => "invalid_ciphertext_commitment",
            Self::InvalidTxCommitment => "invalid_tx_commitment",
            Self::InvalidConfirmedNullifierArtifact => "invalid_confirmed_nullifier_artifact",
            Self::ConfirmedNullifierChainMismatch => "confirmed_nullifier_chain_mismatch",
            Self::ConfirmedNullifierVersionMismatch => "confirmed_nullifier_version_mismatch",
            Self::ConfirmedNullifierAdmissionDomainMismatch => {
                "confirmed_nullifier_admission_domain_mismatch"
            }
            Self::ConfirmedNullifierCommitmentSuiteMismatch => {
                "confirmed_nullifier_commitment_suite_mismatch"
            }
            Self::ConfirmedNullifierH2cSuiteMismatch => "confirmed_nullifier_h2c_suite_mismatch",
            Self::EnvelopeTooLarge => "envelope_too_large",
            Self::InvalidDomainBinding => "invalid_domain_binding",
            Self::VersionMismatch => "version_mismatch",
            Self::ReplacementRejected => "replacement_rejected",
            Self::InvalidConfig => "invalid_config",
        }
    }
}

/// Detailed replacement-policy rejection data.
#[derive(Debug, Clone)]
pub struct ReplacementRejection {
    /// Existing transaction max fee per gas.
    pub existing_max_fee_per_gas: U256,
    /// Existing transaction max priority fee per gas.
    pub existing_max_priority_fee_per_gas: U256,
    /// New transaction max fee per gas.
    pub new_max_fee_per_gas: U256,
    /// New transaction max priority fee per gas.
    pub new_max_priority_fee_per_gas: U256,
    /// Required percentage bump.
    pub min_bump_pct: u64,
}

impl core::fmt::Display for ReplacementRejection {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "new fees (max {}, priority {}) do not sufficiently bump existing fees (max {}, priority {}) by {}%",
            self.new_max_fee_per_gas,
            self.new_max_priority_fee_per_gas,
            self.existing_max_fee_per_gas,
            self.existing_max_priority_fee_per_gas,
            self.min_bump_pct
        )
    }
}

/// Errors that can occur during pool operations.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Pool is at capacity.
    #[error("pool full: {current}/{max}")]
    PoolFull { current: usize, max: usize },

    /// Transaction with this nullifier already exists.
    #[error("duplicate transaction: {0}")]
    DuplicateTransaction(NullifierIndex),

    /// Transaction not found in pool.
    #[error("transaction not found: {0}")]
    TransactionNotFound(NullifierIndex),

    /// NullifierIndex already confirmed in the GhostPool admission domain.
    #[error("nullifier already used in admission domain: {0}")]
    NullifierUsed(NullifierIndex),

    /// NullifierIndex became confirmed after proof verification and before insertion.
    #[error("nullifier confirmed before final insertion: {0}")]
    PostProofNullifierUsed(NullifierIndex),

    /// A retained nullifier was confirmed again without first rolling back the
    /// earlier canonical block.
    #[error(
        "conflicting confirmation for nullifier {nullifier}: existing block {existing_block_hash}, new block {new_block_hash}"
    )]
    ConflictingConfirmedNullifier {
        /// Nullifier confirmed in conflicting blocks.
        nullifier: NullifierIndex,
        /// Existing retained confirmation block.
        existing_block_hash: B256,
        /// New conflicting confirmation block.
        new_block_hash: B256,
    },

    /// Opening result targeted an entry that has already been replaced.
    #[error(
        "stale opening for nullifier {nullifier}: targeted {tx_commit}, current {current_tx_commit}"
    )]
    StaleOpening {
        /// Target nullifier.
        nullifier: NullifierIndex,
        /// Opening target transaction commitment.
        tx_commit: TxCommit,
        /// Current transaction commitment in the pool.
        current_tx_commit: TxCommit,
    },

    /// Opening result attempted to rewrite an already-terminal opening state.
    #[error("opening state is already terminal for nullifier {nullifier}, tx {tx_commit}")]
    TerminalOpeningState {
        /// Target nullifier.
        nullifier: NullifierIndex,
        /// Opening target transaction commitment.
        tx_commit: TxCommit,
    },

    /// Proof verification failed.
    #[error("proof verification failed")]
    ProofVerification(#[source] VerifyError),

    /// Commitment suite operation failed.
    #[error("commitment error: {0}")]
    Commitment(#[from] CommitmentError),

    /// Chain provider error.
    #[error("chain provider error")]
    Chain(#[from] ghostpool_chain::Error),

    /// Anchor block is outside the freshness window or not canonical.
    #[error(
        "stale or non-canonical leaf anchor {anchor} at height {current_height} (window {window})"
    )]
    StaleLeafAnchor {
        anchor: B256,
        current_height: u64,
        window: u64,
    },

    /// Candidate is no longer eligible under current chain policy.
    #[error("candidate revalidation rejected: {0}")]
    CandidateRevalidationRejected(String),

    /// Anchor block number does not match the canonical block.
    #[error("invalid anchor block number: expected {expected}, got {got}")]
    InvalidAnchorBlockNumber { expected: u64, got: u64 },

    /// Anchor state root does not match the canonical block.
    #[error("invalid anchor state root: expected {expected}, got {got}")]
    InvalidAnchorStateRoot { expected: B256, got: B256 },

    /// Anchor base fee does not match the canonical block.
    #[error("invalid anchor base fee: expected {expected}, got {got}")]
    InvalidAnchorBaseFee { expected: U256, got: U256 },

    /// Public EIP-1559 fee cap is lower than the priority fee cap.
    #[error(
        "invalid public fee caps: max fee {max_fee_per_gas} < priority fee {max_priority_fee_per_gas}"
    )]
    InvalidPublicFeeCaps {
        /// EIP-1559 maximum fee per gas.
        max_fee_per_gas: U256,
        /// EIP-1559 maximum priority fee per gas.
        max_priority_fee_per_gas: U256,
    },

    /// Public EIP-1559 fee cap is lower than the canonical anchor base fee.
    #[error(
        "public fee cap below anchor base fee: max fee {max_fee_per_gas} < base fee {base_fee_per_gas}"
    )]
    FeeCapBelowAnchorBaseFee {
        /// EIP-1559 maximum fee per gas.
        max_fee_per_gas: U256,
        /// Canonical anchor base fee.
        base_fee_per_gas: U256,
    },

    /// Public gas limit is below the minimum possible intrinsic gas.
    #[error(
        "public gas limit below minimum intrinsic gas: gas limit {gas_limit} < minimum {minimum}"
    )]
    GasLimitBelowMinimum {
        /// Public gas limit.
        gas_limit: u64,
        /// Minimum possible intrinsic gas.
        minimum: u64,
    },

    /// Public gas limit multiplied by fee cap overflows the fee-liability type.
    #[error(
        "public max-cost overflow: gas limit {gas_limit} * max fee {max_fee_per_gas} does not fit"
    )]
    PublicMaxCostOverflow {
        /// Public gas limit.
        gas_limit: u64,
        /// EIP-1559 maximum fee per gas.
        max_fee_per_gas: U256,
    },

    /// Ciphertext commitment does not match the encrypted payload.
    #[error("invalid ciphertext commitment: expected {expected}, got {got}")]
    InvalidCiphertextCommitment {
        expected: CiphertextCommitment,
        got: CiphertextCommitment,
    },

    /// Transaction commitment does not match the canonical envelope commitment.
    #[error("invalid transaction commitment: expected {expected}, got {got}")]
    InvalidTxCommitment { expected: TxCommit, got: TxCommit },

    /// Confirmed-nullifier artifact has invalid source-kind shape.
    #[error("invalid confirmed-nullifier artifact: {reason}")]
    InvalidConfirmedNullifierArtifact {
        /// Static validation reason.
        reason: &'static str,
    },

    /// Confirmed-nullifier artifact targets the wrong chain.
    #[error("confirmed-nullifier artifact chain mismatch: expected {expected}, got {got}")]
    ConfirmedNullifierChainMismatch {
        /// Expected chain ID.
        expected: u64,
        /// Artifact chain ID.
        got: u64,
    },

    /// Confirmed-nullifier artifact targets the wrong GhostPool protocol version.
    #[error("confirmed-nullifier artifact version mismatch: expected {expected}, got {got}")]
    ConfirmedNullifierVersionMismatch {
        /// Expected protocol version.
        expected: u8,
        /// Artifact protocol version.
        got: u8,
    },

    /// Confirmed-nullifier artifact targets the wrong admission domain.
    #[error(
        "confirmed-nullifier artifact admission-domain mismatch: expected {expected}, got {got}"
    )]
    ConfirmedNullifierAdmissionDomainMismatch {
        /// Expected admission-domain ID.
        expected: B256,
        /// Artifact admission-domain ID.
        got: B256,
    },

    /// Confirmed-nullifier artifact uses the wrong commitment suite.
    #[error(
        "confirmed-nullifier artifact commitment-suite mismatch: expected {expected:?}, got {got:?}"
    )]
    ConfirmedNullifierCommitmentSuiteMismatch {
        /// Expected commitment suite ID.
        expected: Bytes,
        /// Artifact commitment suite ID.
        got: Bytes,
    },

    /// Confirmed-nullifier artifact uses the wrong nullifier H2C suite.
    #[error("confirmed-nullifier artifact H2C-suite mismatch: expected {expected:?}, got {got:?}")]
    ConfirmedNullifierH2cSuiteMismatch {
        /// Expected nullifier H2C suite ID.
        expected: Bytes,
        /// Artifact nullifier H2C suite ID.
        got: Bytes,
    },

    /// Envelope exceeds maximum size.
    #[error("envelope too large: {size} > {max}")]
    EnvelopeTooLarge { size: usize, max: usize },

    /// Domain binding mismatch.
    #[error("invalid domain binding: expected chain {expected_chain}, got {got_chain}")]
    InvalidDomainBinding { expected_chain: u64, got_chain: u64 },

    /// Protocol version mismatch.
    #[error("version mismatch: expected {expected}, got {got}")]
    VersionMismatch { expected: u8, got: u8 },

    /// Replacement transaction does not meet minimum fee bump.
    #[error("replacement rejected: {details}")]
    ReplacementRejected { details: Box<ReplacementRejection> },

    /// Invalid configuration value.
    #[error("invalid config: {0}")]
    InvalidConfig(String),
}

impl Error {
    /// Stable rejection code for API responses and metrics.
    pub fn rejection_code(&self) -> RejectionCode {
        match self {
            Self::PoolFull { .. } => RejectionCode::PoolFull,
            Self::DuplicateTransaction(_) => RejectionCode::DuplicateTransaction,
            Self::TransactionNotFound(_) => RejectionCode::TransactionNotFound,
            Self::NullifierUsed(_) => RejectionCode::NullifierUsed,
            Self::PostProofNullifierUsed(_) => RejectionCode::PostProofNullifierUsed,
            Self::ConflictingConfirmedNullifier { .. } => {
                RejectionCode::ConflictingConfirmedNullifier
            }
            Self::StaleOpening { .. } => RejectionCode::StaleOpening,
            Self::TerminalOpeningState { .. } => RejectionCode::TerminalOpeningState,
            Self::ProofVerification(_) => RejectionCode::ProofVerificationFailed,
            Self::Commitment(_) => RejectionCode::CommitmentError,
            Self::Chain(_) => RejectionCode::ChainProviderError,
            Self::StaleLeafAnchor { .. } => RejectionCode::StaleLeafAnchor,
            Self::CandidateRevalidationRejected(_) => RejectionCode::CandidateRevalidationRejected,
            Self::InvalidAnchorBlockNumber { .. } => RejectionCode::InvalidAnchorBlockNumber,
            Self::InvalidAnchorStateRoot { .. } => RejectionCode::InvalidAnchorStateRoot,
            Self::InvalidAnchorBaseFee { .. } => RejectionCode::InvalidAnchorBaseFee,
            Self::InvalidPublicFeeCaps { .. } => RejectionCode::InvalidPublicFeeCaps,
            Self::FeeCapBelowAnchorBaseFee { .. } => RejectionCode::FeeCapBelowAnchorBaseFee,
            Self::GasLimitBelowMinimum { .. } => RejectionCode::GasLimitBelowMinimum,
            Self::PublicMaxCostOverflow { .. } => RejectionCode::PublicMaxCostOverflow,
            Self::InvalidCiphertextCommitment { .. } => RejectionCode::InvalidCiphertextCommitment,
            Self::InvalidTxCommitment { .. } => RejectionCode::InvalidTxCommitment,
            Self::InvalidConfirmedNullifierArtifact { .. } => {
                RejectionCode::InvalidConfirmedNullifierArtifact
            }
            Self::ConfirmedNullifierChainMismatch { .. } => {
                RejectionCode::ConfirmedNullifierChainMismatch
            }
            Self::ConfirmedNullifierVersionMismatch { .. } => {
                RejectionCode::ConfirmedNullifierVersionMismatch
            }
            Self::ConfirmedNullifierAdmissionDomainMismatch { .. } => {
                RejectionCode::ConfirmedNullifierAdmissionDomainMismatch
            }
            Self::ConfirmedNullifierCommitmentSuiteMismatch { .. } => {
                RejectionCode::ConfirmedNullifierCommitmentSuiteMismatch
            }
            Self::ConfirmedNullifierH2cSuiteMismatch { .. } => {
                RejectionCode::ConfirmedNullifierH2cSuiteMismatch
            }
            Self::EnvelopeTooLarge { .. } => RejectionCode::EnvelopeTooLarge,
            Self::InvalidDomainBinding { .. } => RejectionCode::InvalidDomainBinding,
            Self::VersionMismatch { .. } => RejectionCode::VersionMismatch,
            Self::ReplacementRejected { .. } => RejectionCode::ReplacementRejected,
            Self::InvalidConfig(_) => RejectionCode::InvalidConfig,
        }
    }

    /// Whether this error is transient and the operation may succeed on retry.
    pub fn is_retriable(&self) -> bool {
        matches!(self, Self::PoolFull { .. } | Self::Chain(_))
    }

    /// Whether the transaction should be permanently dropped.
    pub fn should_drop(&self) -> bool {
        matches!(
            self,
            Self::ProofVerification(_)
                | Self::NullifierUsed(_)
                | Self::PostProofNullifierUsed(_)
                | Self::StaleOpening { .. }
                | Self::TerminalOpeningState { .. }
                | Self::StaleLeafAnchor { .. }
                | Self::InvalidAnchorBlockNumber { .. }
                | Self::InvalidAnchorStateRoot { .. }
                | Self::InvalidAnchorBaseFee { .. }
                | Self::InvalidPublicFeeCaps { .. }
                | Self::FeeCapBelowAnchorBaseFee { .. }
                | Self::GasLimitBelowMinimum { .. }
                | Self::PublicMaxCostOverflow { .. }
                | Self::InvalidCiphertextCommitment { .. }
                | Self::InvalidTxCommitment { .. }
                | Self::InvalidConfirmedNullifierArtifact { .. }
                | Self::ConfirmedNullifierChainMismatch { .. }
                | Self::ConfirmedNullifierVersionMismatch { .. }
                | Self::ConfirmedNullifierAdmissionDomainMismatch { .. }
                | Self::ConfirmedNullifierCommitmentSuiteMismatch { .. }
                | Self::ConfirmedNullifierH2cSuiteMismatch { .. }
                | Self::InvalidDomainBinding { .. }
                | Self::VersionMismatch { .. }
                | Self::EnvelopeTooLarge { .. }
        )
    }
}
