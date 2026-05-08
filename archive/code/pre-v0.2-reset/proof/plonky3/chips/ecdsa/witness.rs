//! ECDSA signature verification witness computations.
//!
//! Implements the ECDSA verification algorithm used by Ethereum:
//! 1. Parse signature (r, s) and recover public key
//! 2. Compute u1 = hash * s⁻¹ mod n, u2 = r * s⁻¹ mod n
//! 3. Compute R = u1*G + u2*Q (two scalar multiplications + point addition)
//! 4. Check R.x ≡ r (mod n)

use alloy_primitives::{B256, U256};

use super::super::nonnative::{SECP256K1_N, modinv_witness, mulmod};
use super::super::secp256k1::{AffinePoint, point_add, scalar_mul};

/// ECDSA signature (r, s) components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcdsaSignature {
    pub r: U256,
    pub s: U256,
}

impl EcdsaSignature {
    /// Create a new signature from (r, s) components.
    pub fn new(r: U256, s: U256) -> Self {
        Self { r, s }
    }

    /// Check basic validity: r, s in [1, n-1].
    pub fn is_valid_range(&self) -> bool {
        self.r > U256::ZERO && self.r < SECP256K1_N && self.s > U256::ZERO && self.s < SECP256K1_N
    }
}

/// Witness data for ECDSA verification inside a STARK.
#[derive(Debug, Clone)]
pub struct EcdsaWitness {
    /// Message hash (32 bytes, typically Keccak256 of the transaction).
    pub message_hash: B256,
    /// The ECDSA signature.
    pub signature: EcdsaSignature,
    /// The signer's public key (uncompressed affine point).
    pub public_key: AffinePoint,
}

/// Verify an ECDSA signature over secp256k1.
///
/// Returns `true` if the signature is valid for the given message hash
/// and public key.
pub fn ecdsa_verify(witness: &EcdsaWitness) -> bool {
    let sig = &witness.signature;

    // Step 0: range check
    if !sig.is_valid_range() {
        return false;
    }

    // Step 1: public key must be on curve
    if !witness.public_key.is_on_curve() || witness.public_key.infinity {
        return false;
    }

    let n = SECP256K1_N;
    let z = U256::from_be_bytes(witness.message_hash.0);

    // Step 2: compute s⁻¹ mod n
    let s_inv = modinv_witness(sig.s, n).to_u256();

    // Step 3: compute u1 = z * s⁻¹ mod n, u2 = r * s⁻¹ mod n
    let u1 = mulmod(z, s_inv, n);
    let u2 = mulmod(sig.r, s_inv, n);

    // Step 4: compute R = u1*G + u2*Q
    let g = AffinePoint::generator();
    let r1 = scalar_mul(u1, &g);
    let r2 = scalar_mul(u2, &witness.public_key);
    let r_point = point_add(&r1, &r2);

    if r_point.infinity {
        return false;
    }

    // Step 5: check r ≡ R.x (mod n)
    let rx_mod_n = r_point.x % n;
    rx_mod_n == sig.r
}

/// Recover the Ethereum address from a message hash and signature.
///
/// Performs ECDSA public key recovery and returns the address
/// (last 20 bytes of Keccak256 of the uncompressed public key).
pub fn ecrecover(message_hash: &B256, sig: &EcdsaSignature, recovery_id: u8) -> Option<B256> {
    let n = SECP256K1_N;

    if !sig.is_valid_range() || recovery_id > 1 {
        return None;
    }

    // Step 1: compute R point from r and recovery_id
    let x = sig.r;
    let r_point = recover_point(x, recovery_id)?;

    // Step 2: compute r⁻¹ mod n
    let r_inv = modinv_witness(sig.r, n).to_u256();

    // Step 3: compute u1 = -z * r⁻¹ mod n, u2 = s * r⁻¹ mod n
    let z = U256::from_be_bytes(message_hash.0);
    let neg_z = n - (z % n);
    let u1 = mulmod(neg_z, r_inv, n);
    let u2 = mulmod(sig.s, r_inv, n);

    // Step 4: Q = u1*G + u2*R
    let g = AffinePoint::generator();
    let p1 = scalar_mul(u1, &g);
    let p2 = scalar_mul(u2, &r_point);
    let q = point_add(&p1, &p2);

    if q.infinity {
        return None;
    }

    // Step 5: compute address = Keccak256(pubkey_x || pubkey_y)[12..32]
    let mut pubkey_bytes = [0u8; 64];
    pubkey_bytes[..32].copy_from_slice(&q.x.to_be_bytes::<32>());
    pubkey_bytes[32..].copy_from_slice(&q.y.to_be_bytes::<32>());

    let hash = sha3_keccak256(&pubkey_bytes);
    Some(hash)
}

/// Recover a curve point from an x-coordinate and recovery bit.
fn recover_point(x: U256, recovery_id: u8) -> Option<AffinePoint> {
    use super::super::nonnative::SECP256K1_P;

    let p = SECP256K1_P;

    // y² = x³ + 7 mod p
    let x2 = mulmod(x, x, p);
    let x3 = mulmod(x2, x, p);
    let y_sq = addmod_u256(x3, U256::from(7), p);

    // Compute square root: p ≡ 3 (mod 4), so y = y_sq^((p+1)/4) mod p
    let exp = (p + U256::from(1)) >> 1;
    let exp = (exp + U256::from(1)) >> 1; // (p+1)/4
    let y = modpow_u256(y_sq, exp, p);

    // Verify y² ≡ y_sq (mod p)
    if mulmod(y, y, p) != y_sq {
        return None;
    }

    // Choose the correct y based on recovery_id (parity)
    let y_is_odd = y.bit(0);
    let final_y = if (recovery_id & 1 == 1) != y_is_odd {
        p - y
    } else {
        y
    };

    Some(AffinePoint::new(x, final_y))
}

/// Keccak256 hash (using our chip's implementation).
pub fn sha3_keccak256(data: &[u8]) -> B256 {
    use super::super::keccak::KeccakChip;
    let (hash, _) = KeccakChip::keccak256(data);
    hash
}

/// Modular addition for U256.
pub fn addmod_u256(a: U256, b: U256, p: U256) -> U256 {
    let (sum, overflow) = a.overflowing_add(b);
    if overflow || sum >= p {
        sum.wrapping_sub(p)
    } else {
        sum
    }
}

/// Modular exponentiation for U256.
fn modpow_u256(mut base: U256, mut exp: U256, modulus: U256) -> U256 {
    let mut result = U256::from(1);
    base %= modulus;

    while exp > U256::ZERO {
        if exp & U256::from(1) == U256::from(1) {
            result = mulmod(result, base, modulus);
        }
        exp >>= 1;
        base = mulmod(base, base, modulus);
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_witness() -> EcdsaWitness {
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

        EcdsaWitness {
            message_hash,
            signature: EcdsaSignature::new(r, s),
            public_key: g,
        }
    }

    #[test]
    fn valid_signature() {
        let witness = make_test_witness();
        assert!(ecdsa_verify(&witness), "valid signature should verify");
    }

    #[test]
    fn wrong_message_fails() {
        let mut witness = make_test_witness();
        witness.message_hash = B256::repeat_byte(0xCD);
        assert!(!ecdsa_verify(&witness), "wrong message should fail");
    }

    #[test]
    fn wrong_pubkey_fails() {
        let mut witness = make_test_witness();
        witness.public_key = scalar_mul(U256::from(2), &AffinePoint::generator());
        assert!(!ecdsa_verify(&witness), "wrong public key should fail");
    }

    #[test]
    fn zero_r_fails() {
        let mut witness = make_test_witness();
        witness.signature.r = U256::ZERO;
        assert!(!ecdsa_verify(&witness), "r=0 should fail");
    }

    #[test]
    fn zero_s_fails() {
        let mut witness = make_test_witness();
        witness.signature.s = U256::ZERO;
        assert!(!ecdsa_verify(&witness), "s=0 should fail");
    }

    #[test]
    fn different_private_key() {
        let g = AffinePoint::generator();
        let priv_key = U256::from(12345);
        let pub_key = scalar_mul(priv_key, &g);
        let k_nonce = U256::from(67890);
        let message_hash = B256::repeat_byte(0x42);
        let z = U256::from_be_bytes(message_hash.0);
        let n = SECP256K1_N;

        let r_point = scalar_mul(k_nonce, &g);
        let r = r_point.x % n;
        let k_inv = modinv_witness(k_nonce, n).to_u256();
        let z_plus_rd = addmod_u256(z, mulmod(r, priv_key, n), n);
        let s = mulmod(k_inv, z_plus_rd, n);

        let witness = EcdsaWitness {
            message_hash,
            signature: EcdsaSignature::new(r, s),
            public_key: pub_key,
        };

        assert!(ecdsa_verify(&witness), "should verify with different key");
    }

    #[test]
    fn signature_range_check() {
        let sig = EcdsaSignature::new(U256::from(42), U256::from(100));
        assert!(sig.is_valid_range());

        let sig_zero_r = EcdsaSignature::new(U256::ZERO, U256::from(100));
        assert!(!sig_zero_r.is_valid_range());

        let sig_large = EcdsaSignature::new(SECP256K1_N, U256::from(100));
        assert!(!sig_large.is_valid_range());
    }

    #[test]
    fn ecrecover_roundtrip() {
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

        let sig = EcdsaSignature::new(r, s);
        let recovery_id = if r_point.y.bit(0) { 1u8 } else { 0u8 };

        let recovered_hash = ecrecover(&message_hash, &sig, recovery_id);
        assert!(recovered_hash.is_some(), "ecrecover should succeed");

        let mut pubkey_bytes = [0u8; 64];
        pubkey_bytes[..32].copy_from_slice(&g.x.to_be_bytes::<32>());
        pubkey_bytes[32..].copy_from_slice(&g.y.to_be_bytes::<32>());
        let expected = sha3_keccak256(&pubkey_bytes);

        assert_eq!(recovered_hash.unwrap(), expected);
    }
}
