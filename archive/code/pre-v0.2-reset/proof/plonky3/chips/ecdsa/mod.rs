//! EcdsaChip: proves ECDSA signature verification over secp256k1.
//!
//! Orchestrates NonNative (modular arithmetic) and Secp256k1 (EC ops)
//! chips to verify Ethereum-style ECDSA signatures.

pub mod air;
pub mod columns;
pub mod trace;
pub mod witness;

// Re-export commonly used witness items for backward compatibility.
pub use witness::{EcdsaSignature, EcdsaWitness, ecdsa_verify, ecrecover};

use p3_matrix::dense::RowMajorMatrix;

use crate::plonky3::air::chip::{GhostChip, TraceGenerator};
use crate::plonky3::config::Val;

use self::columns::NUM_ECDSA_COLS;
use self::trace::{EcdsaRequest, generate_ecdsa_trace};

/// The ECDSA chip.
pub struct EcdsaChip;

impl GhostChip for EcdsaChip {
    fn name(&self) -> &'static str {
        "ecdsa"
    }

    fn trace_width(&self) -> usize {
        NUM_ECDSA_COLS
    }
}

impl TraceGenerator<Vec<EcdsaRequest>> for EcdsaChip {
    fn generate_trace(
        &self,
        witness: &Vec<EcdsaRequest>,
        min_log_rows: usize,
    ) -> RowMajorMatrix<Val> {
        generate_ecdsa_trace(witness, min_log_rows)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use alloy_primitives::{B256, U256};
    use openvm_stark_sdk::config::baby_bear_poseidon2::BabyBearPoseidon2Engine;
    use openvm_stark_sdk::engine::StarkFriEngine;
    use p3_matrix::Matrix;

    use super::super::nonnative::witness::{SECP256K1_N, modinv_witness, mulmod};
    use super::super::secp256k1::witness::{AffinePoint, scalar_mul};
    use super::air::EcdsaAir;
    use super::witness::addmod_u256;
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
    fn chip_metadata() {
        let chip = EcdsaChip;
        assert_eq!(chip.name(), "ecdsa");
        assert_eq!(chip.trace_width(), NUM_ECDSA_COLS);
    }

    #[test]
    fn prove_verify_ecdsa() {
        let requests = vec![make_test_request()];
        let trace = generate_ecdsa_trace(&requests, 3);

        assert!(trace.height().is_power_of_two());

        let air = EcdsaAir;
        BabyBearPoseidon2Engine::run_simple_test_no_pis_fast(
            vec![Arc::new(air)],
            vec![trace],
        )
        .expect("valid ECDSA should verify");
    }
}
