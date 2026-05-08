//! Trace generation for the Secp256k1Chip.

use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::util::{min_trace_log_size, pad_trace};
use crate::plonky3::config::Val;

use super::super::nonnative::witness::{
    BigUint256, NUM_LIMBS, SECP256K1_P, modinv_witness, mulmod,
};
use super::columns::{NUM_SECP256K1_COLS, col, op};
use super::witness::{AffinePoint, addmod, point_add, point_double, submod};

/// A single secp256k1 EC operation request.
#[derive(Debug, Clone)]
pub struct Secp256k1Request {
    /// Operation type.
    pub op_type: u32,
    /// First point P.
    pub p: AffinePoint,
    /// Second point Q (unused for doubling).
    pub q: AffinePoint,
}

/// Compute the lambda (slope) for a point addition.
fn compute_add_lambda(p: &AffinePoint, q: &AffinePoint) -> BigUint256 {
    let modulus = SECP256K1_P;
    let dy = submod(q.y, p.y, modulus);
    let dx = submod(q.x, p.x, modulus);
    let dx_inv = modinv_witness(dx, modulus).to_u256();
    let lambda = mulmod(dy, dx_inv, modulus);
    BigUint256::from_u256(lambda)
}

/// Compute the lambda (slope) for a point doubling.
fn compute_double_lambda(p: &AffinePoint) -> BigUint256 {
    let modulus = SECP256K1_P;
    let x_sq = mulmod(p.x, p.x, modulus);
    let three_x_sq = mulmod(alloy_primitives::U256::from(3), x_sq, modulus);
    let two_y = addmod(p.y, p.y, modulus);
    let two_y_inv = modinv_witness(two_y, modulus).to_u256();
    let lambda = mulmod(three_x_sq, two_y_inv, modulus);
    BigUint256::from_u256(lambda)
}

/// Generate the secp256k1 trace from a set of EC operation requests.
pub fn generate_secp256k1_trace(
    requests: &[Secp256k1Request],
    min_log_rows: usize,
) -> RowMajorMatrix<Val> {
    let log_rows = min_trace_log_size(requests.len().max(1), min_log_rows);
    let height = 1usize << log_rows;
    let width = NUM_SECP256K1_COLS;

    let mut values = vec![Val::ZERO; height * width];

    for (row, req) in requests.iter().enumerate() {
        let offset = row * width;

        values[offset + col::OP_TYPE] = Val::from_u32(req.op_type);

        // P coordinates
        let px = BigUint256::from_u256(req.p.x);
        let py = BigUint256::from_u256(req.p.y);
        for i in 0..NUM_LIMBS {
            values[offset + col::PX_START + i] = Val::from_u32(px.limbs[i]);
            values[offset + col::PY_START + i] = Val::from_u32(py.limbs[i]);
        }

        // Q coordinates
        let qx = BigUint256::from_u256(req.q.x);
        let qy = BigUint256::from_u256(req.q.y);
        for i in 0..NUM_LIMBS {
            values[offset + col::QX_START + i] = Val::from_u32(qx.limbs[i]);
            values[offset + col::QY_START + i] = Val::from_u32(qy.limbs[i]);
        }

        // Compute result and lambda
        let (result, lambda) = match req.op_type {
            op::POINT_ADD => {
                let result = point_add(&req.p, &req.q);
                let lambda = if req.p.infinity
                    || req.q.infinity
                    || (req.p.x == req.q.x && req.p.y != req.q.y)
                {
                    BigUint256::ZERO
                } else if req.p.x == req.q.x && req.p.y == req.q.y {
                    compute_double_lambda(&req.p)
                } else {
                    compute_add_lambda(&req.p, &req.q)
                };
                (result, lambda)
            }
            op::POINT_DOUBLE => {
                let result = point_double(&req.p);
                let lambda = if req.p.infinity || req.p.y == alloy_primitives::U256::ZERO {
                    BigUint256::ZERO
                } else {
                    compute_double_lambda(&req.p)
                };
                (result, lambda)
            }
            _ => (AffinePoint::IDENTITY, BigUint256::ZERO),
        };

        // Lambda
        for i in 0..NUM_LIMBS {
            values[offset + col::LAMBDA_START + i] = Val::from_u32(lambda.limbs[i]);
        }

        // Result coordinates
        let rx = BigUint256::from_u256(result.x);
        let ry = BigUint256::from_u256(result.y);
        for i in 0..NUM_LIMBS {
            values[offset + col::RX_START + i] = Val::from_u32(rx.limbs[i]);
            values[offset + col::RY_START + i] = Val::from_u32(ry.limbs[i]);
        }

        // Infinity flags
        values[offset + col::IS_INFINITY_P] = Val::from_u32(u32::from(req.p.infinity));
        values[offset + col::IS_INFINITY_Q] = Val::from_u32(u32::from(req.q.infinity));

        // Active flag
        values[offset + col::IS_ACTIVE] = Val::ONE;
    }

    let trace = RowMajorMatrix::new(values, width);
    pad_trace(trace, log_rows)
}

/// Create a point addition request.
pub fn point_add_request(p: AffinePoint, q: AffinePoint) -> Secp256k1Request {
    Secp256k1Request {
        op_type: op::POINT_ADD,
        p,
        q,
    }
}

/// Create a point doubling request.
pub fn point_double_request(p: AffinePoint) -> Secp256k1Request {
    Secp256k1Request {
        op_type: op::POINT_DOUBLE,
        p,
        q: AffinePoint::IDENTITY,
    }
}

#[cfg(test)]
mod tests {
    use p3_field::PrimeField32;
    use p3_matrix::Matrix;

    use super::*;

    #[test]
    fn trace_point_add() {
        let g = AffinePoint::generator();
        let g2 = point_double(&g);

        let requests = vec![point_add_request(g, g2)];
        let trace = generate_secp256k1_trace(&requests, 3);

        assert_eq!(trace.width(), NUM_SECP256K1_COLS);
        assert!(trace.height().is_power_of_two());

        let row = &trace.values[0..NUM_SECP256K1_COLS];
        assert_eq!(row[col::IS_ACTIVE].as_canonical_u32(), 1);
        assert_eq!(row[col::OP_TYPE].as_canonical_u32(), op::POINT_ADD);
    }

    #[test]
    fn trace_point_double() {
        let g = AffinePoint::generator();

        let requests = vec![point_double_request(g)];
        let trace = generate_secp256k1_trace(&requests, 3);

        let row = &trace.values[0..NUM_SECP256K1_COLS];
        assert_eq!(row[col::IS_ACTIVE].as_canonical_u32(), 1);
        assert_eq!(row[col::OP_TYPE].as_canonical_u32(), op::POINT_DOUBLE);
    }

    #[test]
    fn trace_padding_is_inactive() {
        let g = AffinePoint::generator();
        let requests = vec![point_double_request(g)];
        let trace = generate_secp256k1_trace(&requests, 3);

        assert_eq!(trace.height(), 8);
        // Row 1+ should be inactive
        assert_eq!(
            trace.values[NUM_SECP256K1_COLS + col::IS_ACTIVE].as_canonical_u32(),
            0
        );
    }
}
