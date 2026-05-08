//! Trace generation for the EcdsaChip.

use alloy_primitives::U256;
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::util::{min_trace_log_size, pad_trace};
use crate::plonky3::config::Val;

use super::super::nonnative::witness::{
    BigUint256, NUM_LIMBS, SECP256K1_N, modinv_witness, mulmod,
};
use super::super::secp256k1::witness::{AffinePoint, point_add, scalar_mul};
use super::columns::{NUM_ECDSA_COLS, col};
use super::witness::EcdsaWitness;

/// A single ECDSA verification request for the trace.
#[derive(Debug, Clone)]
pub struct EcdsaRequest {
    /// The ECDSA witness data.
    pub witness: EcdsaWitness,
}

/// Generate the ECDSA trace from a set of verification requests.
pub fn generate_ecdsa_trace(requests: &[EcdsaRequest], min_log_rows: usize) -> RowMajorMatrix<Val> {
    let log_rows = min_trace_log_size(requests.len().max(1), min_log_rows);
    let height = 1usize << log_rows;
    let width = NUM_ECDSA_COLS;

    let mut values = vec![Val::ZERO; height * width];

    for (row, req) in requests.iter().enumerate() {
        let offset = row * width;
        let w = &req.witness;
        let sig = &w.signature;
        let n = SECP256K1_N;

        // Message hash
        let z = U256::from_be_bytes(w.message_hash.0);
        let z_limbs = BigUint256::from_u256(z);
        for i in 0..NUM_LIMBS {
            values[offset + col::Z_START + i] = Val::from_u32(z_limbs.limbs[i]);
        }

        // Signature r
        let r_limbs = BigUint256::from_u256(sig.r);
        for i in 0..NUM_LIMBS {
            values[offset + col::R_START + i] = Val::from_u32(r_limbs.limbs[i]);
        }

        // Signature s
        let s_limbs = BigUint256::from_u256(sig.s);
        for i in 0..NUM_LIMBS {
            values[offset + col::S_START + i] = Val::from_u32(s_limbs.limbs[i]);
        }

        // s_inv
        let s_inv = modinv_witness(sig.s, n);
        let s_inv_u256 = s_inv.to_u256();
        for i in 0..NUM_LIMBS {
            values[offset + col::S_INV_START + i] = Val::from_u32(s_inv.limbs[i]);
        }

        // u1 = z * s_inv mod n
        let u1 = mulmod(z, s_inv_u256, n);
        let u1_limbs = BigUint256::from_u256(u1);
        for i in 0..NUM_LIMBS {
            values[offset + col::U1_START + i] = Val::from_u32(u1_limbs.limbs[i]);
        }

        // u2 = r * s_inv mod n
        let u2 = mulmod(sig.r, s_inv_u256, n);
        let u2_limbs = BigUint256::from_u256(u2);
        for i in 0..NUM_LIMBS {
            values[offset + col::U2_START + i] = Val::from_u32(u2_limbs.limbs[i]);
        }

        // R = u1*G + u2*Q
        let g = AffinePoint::generator();
        let r1 = scalar_mul(u1, &g);
        let r2 = scalar_mul(u2, &w.public_key);
        let r_point = point_add(&r1, &r2);

        let rx_limbs = BigUint256::from_u256(r_point.x);
        let ry_limbs = BigUint256::from_u256(r_point.y);
        for i in 0..NUM_LIMBS {
            values[offset + col::RX_START + i] = Val::from_u32(rx_limbs.limbs[i]);
            values[offset + col::RY_START + i] = Val::from_u32(ry_limbs.limbs[i]);
        }

        // is_valid
        let is_valid = if !r_point.infinity {
            let rx_mod_n = r_point.x % n;
            u32::from(rx_mod_n == sig.r)
        } else {
            0
        };
        values[offset + col::IS_VALID] = Val::from_u32(is_valid);

        // Active flag
        values[offset + col::IS_ACTIVE] = Val::ONE;
    }

    let trace = RowMajorMatrix::new(values, width);
    pad_trace(trace, log_rows)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::B256;
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;

    use super::super::witness::{EcdsaSignature, EcdsaWitness, addmod_u256};
    use super::*;

    fn make_test_request() -> EcdsaRequest {
        let g = AffinePoint::generator();
        let priv_key = U256::from(1);
        let k_nonce = U256::from(42);
        let message_hash = B256::repeat_byte(0xAB);
        let z = U256::from_be_bytes(message_hash.0);
        let n = SECP256K1_N;

        let r_point = scalar_mul(k_nonce, &g);
        let r = r_point.x % n;
        let k_inv = modinv_witness(k_nonce, n).to_u256();
        let z_plus_rd = addmod_u256(z, mulmod(r, priv_key, n), n);
        let s = mulmod(k_inv, z_plus_rd, n);

        EcdsaRequest {
            witness: EcdsaWitness {
                message_hash,
                signature: EcdsaSignature::new(r, s),
                public_key: g,
            },
        }
    }

    #[test]
    fn trace_ecdsa_verify() {
        let requests = vec![make_test_request()];
        let trace = generate_ecdsa_trace(&requests, 3);

        assert_eq!(trace.width(), NUM_ECDSA_COLS);
        assert!(trace.height().is_power_of_two());

        let row = &trace.values[0..NUM_ECDSA_COLS];
        assert_eq!(row[col::IS_ACTIVE].as_canonical_u32(), 1);
        assert_eq!(row[col::IS_VALID].as_canonical_u32(), 1);
    }

    #[test]
    fn trace_padding_is_inactive() {
        let requests = vec![make_test_request()];
        let trace = generate_ecdsa_trace(&requests, 3);

        assert_eq!(trace.height(), 8);
        assert_eq!(
            trace.values[NUM_ECDSA_COLS + col::IS_ACTIVE].as_canonical_u32(),
            0
        );
    }
}
