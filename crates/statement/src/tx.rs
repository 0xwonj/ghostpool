use alloy_consensus::{TxEip1559, transaction::RlpEcdsaDecodableTx};
use alloy_eips::Encodable2718;
use alloy_primitives::{Bytes, Signature, U256, uint};

use crate::StatementError;

const EIP1559_TX_TYPE: u8 = 0x02;
const TX_BASE_GAS: u64 = 21_000;
const TX_DATA_ZERO_GAS: u64 = 4;
const TX_DATA_NON_ZERO_GAS: u64 = 16;
const ACCESS_LIST_ADDRESS_GAS: u64 = 2_400;
const ACCESS_LIST_STORAGE_KEY_GAS: u64 = 1_900;
const SECP256K1_N: U256 =
    uint!(0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141_U256);

pub(crate) fn decode_signed_eip1559(
    bytes: &Bytes,
) -> Result<alloy_consensus::Signed<TxEip1559>, StatementError> {
    if bytes.first().copied() != Some(EIP1559_TX_TYPE) {
        return Err(StatementError::NonEip1559Transaction);
    }

    let mut raw = bytes.as_ref();
    let signed = TxEip1559::eip2718_decode(&mut raw)
        .map_err(|_| StatementError::InvalidTransactionEncoding)?;

    if !raw.is_empty() {
        return Err(StatementError::TrailingTransactionBytes);
    }

    if signed.encoded_2718().as_slice() != bytes.as_ref() {
        return Err(StatementError::NonCanonicalTransactionEncoding);
    }

    Ok(signed)
}

pub(crate) fn check_signature_scalars(signature: &Signature) -> Result<(), StatementError> {
    let r = signature.r();
    let s = signature.s();

    if r == U256::ZERO || s == U256::ZERO || r >= SECP256K1_N || s >= SECP256K1_N {
        return Err(StatementError::InvalidSignatureScalar);
    }

    if signature.normalize_s().is_some() {
        return Err(StatementError::HighSSignature);
    }

    Ok(())
}

pub(crate) fn intrinsic_gas(tx: &TxEip1559) -> Result<u64, StatementError> {
    let mut gas = TX_BASE_GAS;

    for byte in tx.input.as_ref() {
        gas = gas
            .checked_add(if *byte == 0 {
                TX_DATA_ZERO_GAS
            } else {
                TX_DATA_NON_ZERO_GAS
            })
            .ok_or(StatementError::CostOverflow)?;
    }

    let address_gas = u64::try_from(tx.access_list.len())
        .map_err(|_| StatementError::CostOverflow)?
        .checked_mul(ACCESS_LIST_ADDRESS_GAS)
        .ok_or(StatementError::CostOverflow)?;
    gas = gas
        .checked_add(address_gas)
        .ok_or(StatementError::CostOverflow)?;

    let storage_key_gas = u64::try_from(tx.access_list.storage_keys_count())
        .map_err(|_| StatementError::CostOverflow)?
        .checked_mul(ACCESS_LIST_STORAGE_KEY_GAS)
        .ok_or(StatementError::CostOverflow)?;
    gas.checked_add(storage_key_gas)
        .ok_or(StatementError::CostOverflow)
}
