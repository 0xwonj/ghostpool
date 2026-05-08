//! Trace generation for the NonNativeChip.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::util::{min_trace_log_size, pad_trace};
use crate::plonky3::config::Val;

use super::columns::{NUM_NONNATIVE_COLS, col, op};
use super::witness::{BigUint256, NUM_LIMBS, mulmod_trace_witness};

/// A single non-native arithmetic request for the trace.
#[derive(Debug, Clone)]
pub struct NonNativeRequest {
    /// Operation type.
    pub op_type: u32,
    /// First operand (a).
    pub a: BigUint256,
    /// Second operand (b).
    pub b: BigUint256,
    /// Modulus (p or n).
    pub modulus: BigUint256,
}

/// Generate the non-native arithmetic trace from a set of requests.
///
/// Each request becomes one row. The trace is padded to a power of 2.
pub fn generate_nonnative_trace(
    requests: &[NonNativeRequest],
    min_log_rows: usize,
) -> RowMajorMatrix<Val> {
    let log_rows = min_trace_log_size(requests.len().max(1), min_log_rows);
    let height = 1usize << log_rows;
    let width = NUM_NONNATIVE_COLS;

    let mut values = vec![Val::ZERO; height * width];

    for (row, req) in requests.iter().enumerate() {
        let offset = row * width;
        let witness = mulmod_trace_witness(&req.a, &req.b, &req.modulus);

        // Op type
        values[offset + col::OP_TYPE] = Val::from_u32(req.op_type);

        // Operand limbs
        for i in 0..NUM_LIMBS {
            values[offset + col::A_START + i] = Val::from_u32(req.a.limbs[i]);
            values[offset + col::B_START + i] = Val::from_u32(req.b.limbs[i]);
            values[offset + col::Q_START + i] = Val::from_u32(witness.q.limbs[i]);
            values[offset + col::R_START + i] = Val::from_u32(witness.r.limbs[i]);
        }

        // Carries (can be negative, so we handle sign in BabyBear)
        for i in 0..witness.carries.len().min(super::columns::NUM_CARRIES) {
            let carry = witness.carries[i];
            if carry >= 0 {
                values[offset + col::CARRIES_START + i] = Val::from_u64(carry as u64);
            } else {
                // Negative carry: represent as p - |carry| in BabyBear
                // BabyBear prime is 2^31 - 1 = 2013265921
                let neg = Val::ZERO - Val::from_u64((-carry) as u64);
                values[offset + col::CARRIES_START + i] = neg;
            }
        }

        // Active flag
        values[offset + col::IS_ACTIVE] = Val::ONE;
    }

    let trace = RowMajorMatrix::new(values, width);
    pad_trace(trace, log_rows)
}

/// Create a mulmod request.
pub fn mulmod_request(a: BigUint256, b: BigUint256, modulus: BigUint256) -> NonNativeRequest {
    NonNativeRequest {
        op_type: op::MULMOD,
        a,
        b,
        modulus,
    }
}

/// Create an addmod request.
pub fn addmod_request(a: BigUint256, b: BigUint256, modulus: BigUint256) -> NonNativeRequest {
    NonNativeRequest {
        op_type: op::ADDMOD,
        a,
        b,
        modulus,
    }
}

/// Create a modinv request: a * a_inv ≡ 1 (mod p).
pub fn modinv_request(a: BigUint256, a_inv: BigUint256, modulus: BigUint256) -> NonNativeRequest {
    NonNativeRequest {
        op_type: op::MODINV,
        a,
        b: a_inv,
        modulus,
    }
}

#[cfg(test)]
mod tests {
    use alloy_primitives::U256;
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;

    use super::super::witness::SECP256K1_P;
    use super::*;

    #[test]
    fn trace_mulmod_basic() {
        let a = BigUint256::from_u256(U256::from(0xDEADBEEFu64));
        let b = BigUint256::from_u256(U256::from(0xCAFEBABEu64));
        let p = BigUint256::from_u256(SECP256K1_P);

        let requests = vec![mulmod_request(a, b, p)];
        let trace = generate_nonnative_trace(&requests, 3);

        assert_eq!(trace.width(), NUM_NONNATIVE_COLS);
        assert!(trace.height().is_power_of_two());

        // Row 0 should be active
        let row = &trace.values[0..NUM_NONNATIVE_COLS];
        assert_eq!(row[col::IS_ACTIVE].as_canonical_u32(), 1);
        assert_eq!(row[col::OP_TYPE].as_canonical_u32(), op::MULMOD);

        // Verify a limbs
        assert_eq!(row[col::A_START].as_canonical_u32(), a.limbs[0]);
    }

    #[test]
    fn trace_padding_is_inactive() {
        let a = BigUint256::from_u256(U256::from(42));
        let b = BigUint256::from_u256(U256::from(7));
        let p = BigUint256::from_u256(SECP256K1_P);

        let requests = vec![mulmod_request(a, b, p)];
        let trace = generate_nonnative_trace(&requests, 3);

        assert_eq!(trace.height(), 8);

        // Row 0 active
        assert_eq!(trace.values[col::IS_ACTIVE].as_canonical_u32(), 1);
        // Row 1 inactive (padding)
        assert_eq!(
            trace.values[NUM_NONNATIVE_COLS + col::IS_ACTIVE].as_canonical_u32(),
            0
        );
    }

    #[test]
    fn trace_multiple_requests() {
        let p = BigUint256::from_u256(SECP256K1_P);
        let requests = vec![
            mulmod_request(
                BigUint256::from_u256(U256::from(100)),
                BigUint256::from_u256(U256::from(200)),
                p,
            ),
            mulmod_request(
                BigUint256::from_u256(U256::from(42)),
                BigUint256::from_u256(U256::from(7)),
                p,
            ),
        ];
        let trace = generate_nonnative_trace(&requests, 0);

        assert!(trace.height() >= 2);

        // Both rows active
        assert_eq!(trace.values[col::IS_ACTIVE].as_canonical_u32(), 1);
        assert_eq!(
            trace.values[NUM_NONNATIVE_COLS + col::IS_ACTIVE].as_canonical_u32(),
            1
        );
    }
}
