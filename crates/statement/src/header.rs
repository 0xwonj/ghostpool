//! Anchor block header verification.
//!
//! Binds the public anchor tuple `(block_hash, block_number, state_root,
//! base_fee_per_gas)` inside the statement: the witness header must hash to
//! `anchor.block_hash`, and the anchor fields must equal the decoded header
//! fields. With this check the validator only remains trusted for anchor
//! canonicality and freshness, which cannot be proven in-statement.

use alloy_consensus::Header;
use alloy_primitives::{U256, keccak256};
use alloy_rlp::Decodable;
use ghostpool_primitives::{ChainAnchor, LeafPublicInputs};

use crate::error::StatementError;

/// Verify that an RLP-encoded header hashes to `anchor.block_hash` and carries
/// the anchor's block number, state root, and base fee.
///
/// Clients use this for fail-fast witness validation before proving; the
/// statement enforces the same relation in-proof.
pub fn verify_anchor_header_witness(
    header_rlp: &[u8],
    anchor: &ChainAnchor,
) -> Result<(), StatementError> {
    if keccak256(header_rlp) != anchor.block_hash {
        return Err(StatementError::AnchorHeaderHashMismatch);
    }
    let mut raw = header_rlp;
    let header = Header::decode(&mut raw).map_err(|_| StatementError::AnchorHeaderRlpInvalid)?;
    if !raw.is_empty() {
        return Err(StatementError::AnchorHeaderRlpInvalid);
    }
    if header.number != anchor.block_number {
        return Err(StatementError::AnchorBlockNumberMismatch);
    }
    if header.state_root != anchor.state_root {
        return Err(StatementError::AnchorStateRootMismatch);
    }
    let base_fee = header
        .base_fee_per_gas
        .ok_or(StatementError::AnchorBaseFeeMissing)?;
    if U256::from(base_fee) != anchor.base_fee_per_gas {
        return Err(StatementError::AnchorBaseFeeMismatch);
    }
    Ok(())
}

pub(crate) fn verify_anchor_header(
    header_rlp: &[u8],
    inputs: &LeafPublicInputs,
) -> Result<(), StatementError> {
    verify_anchor_header_witness(header_rlp, &inputs.anchor)
}
