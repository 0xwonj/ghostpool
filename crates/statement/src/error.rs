use ghostpool_commitments::CommitmentError;
use ghostpool_crypto::CryptoError;
use thiserror::Error;

/// Native statement errors.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum StatementError {
    /// Witness exceeded configured limits.
    #[error("statement witness limit exceeded: {0}")]
    LimitExceeded(&'static str),

    /// Transaction is not EIP-1559 typed.
    #[error("not an EIP-1559 transaction")]
    NonEip1559Transaction,

    /// Transaction encoding is invalid.
    #[error("invalid transaction encoding")]
    InvalidTransactionEncoding,

    /// Transaction encoding is not canonical.
    #[error("non-canonical transaction encoding")]
    NonCanonicalTransactionEncoding,

    /// Transaction bytes contain trailing data.
    #[error("trailing transaction bytes")]
    TrailingTransactionBytes,

    /// Contract creation is out of scope.
    #[error("contract creation unsupported")]
    ContractCreationUnsupported,

    /// Chain ID mismatch.
    #[error("chain id mismatch")]
    ChainIdMismatch,

    /// Protocol binding mismatch.
    #[error("protocol binding mismatch")]
    ProtocolBindingMismatch,

    /// Invalid signature scalar.
    #[error("invalid signature scalar")]
    InvalidSignatureScalar,

    /// High-s signature.
    #[error("high-s signature")]
    HighSSignature,

    /// Signature recovery failed.
    #[error("signature recovery failed")]
    SignatureRecoveryFailed,

    /// Signing scalar does not match recovered sender.
    #[error("sender address mismatch")]
    SenderAddressMismatch,

    /// Anchor header witness does not hash to the public anchor block hash.
    #[error("anchor header hash mismatch")]
    AnchorHeaderHashMismatch,

    /// Anchor header witness is not canonical header RLP.
    #[error("invalid anchor header RLP")]
    AnchorHeaderRlpInvalid,

    /// Anchor header number does not match the public anchor block number.
    #[error("anchor block number mismatch")]
    AnchorBlockNumberMismatch,

    /// Anchor header state root does not match the public anchor state root.
    #[error("anchor state root mismatch")]
    AnchorStateRootMismatch,

    /// Anchor header carries no base fee (pre-EIP-1559 header).
    #[error("anchor base fee missing")]
    AnchorBaseFeeMissing,

    /// Anchor header base fee does not match the public anchor base fee.
    #[error("anchor base fee mismatch")]
    AnchorBaseFeeMismatch,

    /// Account proof failed.
    #[error("invalid account proof")]
    AccountProofInvalid,

    /// Account RLP is invalid.
    #[error("invalid account RLP")]
    AccountRlpInvalid,

    /// Nonce mismatch.
    #[error("nonce mismatch")]
    NonceMismatch,

    /// Nonce exceeds the scoped rule.
    #[error("nonce limit exceeded")]
    NonceLimitExceeded,

    /// Sender has code.
    #[error("sender has code")]
    SenderHasCode,

    /// Intrinsic gas exceeds gas limit.
    #[error("intrinsic gas too low")]
    IntrinsicGasTooLow,

    /// Fee cap is below tip cap.
    #[error("fee cap below tip cap")]
    FeeCapBelowTipCap,

    /// Fee cap is below anchor base fee.
    #[error("fee cap below base fee")]
    FeeCapBelowBaseFee,

    /// Cost arithmetic overflowed.
    #[error("cost overflow")]
    CostOverflow,

    /// Balance is insufficient.
    #[error("insufficient balance")]
    InsufficientBalance,

    /// Public metadata does not match the transaction.
    #[error("public metadata mismatch")]
    PublicMetadataMismatch,

    /// Payload commitment mismatch.
    #[error("payload commitment mismatch")]
    PayloadCommitmentMismatch,

    /// Public metadata commitment mismatch.
    #[error("public metadata commitment mismatch")]
    PublicMetaCommitmentMismatch,

    /// Encryption binding suite is unsupported by the native checker.
    #[error("unsupported encryption binding suite")]
    UnsupportedEncryptionBindingSuite,

    /// Encryption binding witness is malformed for the configured suite.
    #[error("invalid encryption witness")]
    InvalidEncryptionWitness,

    /// Encryption binding relation does not bind the signed payload to ciphertext.
    #[error("encryption binding mismatch")]
    EncryptionBindingMismatch,

    /// Ciphertext commitment mismatch.
    #[error("ciphertext commitment mismatch")]
    CiphertextCommitmentMismatch,

    /// Transaction commitment mismatch.
    #[error("transaction commitment mismatch")]
    TxCommitMismatch,

    /// Nullifier mismatch.
    #[error("nullifier mismatch")]
    NullifierMismatch,

    /// Crypto primitive failed.
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),

    /// Commitment suite operation failed.
    #[error("commitment error: {0}")]
    Commitment(#[from] CommitmentError),
}
