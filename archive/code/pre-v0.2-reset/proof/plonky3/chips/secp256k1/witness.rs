//! secp256k1 elliptic curve witness computations.
//!
//! Provides point addition, doubling, and scalar multiplication on secp256k1
//! using the non-native field arithmetic from the nonnative chip.
//!
//! Curve: y² = x³ + 7 over Fp where p = 2^256 - 2^32 - 977.

use alloy_primitives::U256;

use super::super::nonnative::{SECP256K1_P, modinv_witness, mulmod};

/// secp256k1 generator point x-coordinate.
pub const GX: U256 = U256::from_be_bytes([
    0x79, 0xBE, 0x66, 0x7E, 0xF9, 0xDC, 0xBB, 0xAC, 0x55, 0xA0, 0x62, 0x95, 0xCE, 0x87, 0x0B, 0x07,
    0x02, 0x9B, 0xFC, 0xDB, 0x2D, 0xCE, 0x28, 0xD9, 0x59, 0xF2, 0x81, 0x5B, 0x16, 0xF8, 0x17, 0x98,
]);

/// secp256k1 generator point y-coordinate.
pub const GY: U256 = U256::from_be_bytes([
    0x48, 0x3A, 0xDA, 0x77, 0x26, 0xA3, 0xC4, 0x65, 0x5D, 0xA4, 0xFB, 0xFC, 0x0E, 0x11, 0x08, 0xA8,
    0xFD, 0x17, 0xB4, 0x48, 0xA6, 0x85, 0x54, 0x19, 0x9C, 0x47, 0xD0, 0x8F, 0xFB, 0x10, 0xD4, 0xB8,
]);

/// A point on the secp256k1 curve in affine coordinates.
///
/// The point at infinity is represented with `infinity = true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AffinePoint {
    pub x: U256,
    pub y: U256,
    pub infinity: bool,
}

impl AffinePoint {
    /// The point at infinity (additive identity).
    pub const IDENTITY: Self = Self {
        x: U256::ZERO,
        y: U256::ZERO,
        infinity: true,
    };

    /// Create a finite point.
    pub fn new(x: U256, y: U256) -> Self {
        Self {
            x,
            y,
            infinity: false,
        }
    }

    /// The generator point G.
    pub fn generator() -> Self {
        Self::new(GX, GY)
    }

    /// Check if this point is on the curve: y² ≡ x³ + 7 (mod p).
    pub fn is_on_curve(&self) -> bool {
        if self.infinity {
            return true;
        }
        let p = SECP256K1_P;
        let y2 = mulmod(self.y, self.y, p);
        let x2 = mulmod(self.x, self.x, p);
        let x3 = mulmod(x2, self.x, p);
        let rhs = addmod(x3, U256::from(7), p);
        y2 == rhs
    }

    /// Negate a point: -P = (x, -y).
    pub fn negate(&self) -> Self {
        if self.infinity {
            return *self;
        }
        Self::new(self.x, SECP256K1_P - self.y)
    }
}

/// Point addition: P + Q on secp256k1.
pub fn point_add(p: &AffinePoint, q: &AffinePoint) -> AffinePoint {
    if p.infinity {
        return *q;
    }
    if q.infinity {
        return *p;
    }

    // P == -Q => return identity
    if p.x == q.x && p.y != q.y {
        return AffinePoint::IDENTITY;
    }

    // P == Q => use doubling
    if p.x == q.x && p.y == q.y {
        return point_double(p);
    }

    let modulus = SECP256K1_P;

    // λ = (y₂ - y₁) / (x₂ - x₁) mod p
    let dy = submod(q.y, p.y, modulus);
    let dx = submod(q.x, p.x, modulus);
    let dx_inv = modinv_witness(dx, modulus).to_u256();
    let lambda = mulmod(dy, dx_inv, modulus);

    // x₃ = λ² - x₁ - x₂ mod p
    let lambda_sq = mulmod(lambda, lambda, modulus);
    let x3 = submod(submod(lambda_sq, p.x, modulus), q.x, modulus);

    // y₃ = λ(x₁ - x₃) - y₁ mod p
    let y3 = submod(
        mulmod(lambda, submod(p.x, x3, modulus), modulus),
        p.y,
        modulus,
    );

    AffinePoint::new(x3, y3)
}

/// Point doubling: 2P on secp256k1.
pub fn point_double(p: &AffinePoint) -> AffinePoint {
    if p.infinity || p.y == U256::ZERO {
        return AffinePoint::IDENTITY;
    }

    let modulus = SECP256K1_P;

    // λ = (3x² + a) / (2y) mod p
    // For secp256k1, a = 0, so λ = 3x² / 2y
    let x_sq = mulmod(p.x, p.x, modulus);
    let three_x_sq = mulmod(U256::from(3), x_sq, modulus);
    let two_y = addmod(p.y, p.y, modulus);
    let two_y_inv = modinv_witness(two_y, modulus).to_u256();
    let lambda = mulmod(three_x_sq, two_y_inv, modulus);

    // x₃ = λ² - 2x mod p
    let lambda_sq = mulmod(lambda, lambda, modulus);
    let two_x = addmod(p.x, p.x, modulus);
    let x3 = submod(lambda_sq, two_x, modulus);

    // y₃ = λ(x - x₃) - y mod p
    let y3 = submod(
        mulmod(lambda, submod(p.x, x3, modulus), modulus),
        p.y,
        modulus,
    );

    AffinePoint::new(x3, y3)
}

/// Scalar multiplication: k * P using double-and-add.
pub fn scalar_mul(k: U256, p: &AffinePoint) -> AffinePoint {
    if k == U256::ZERO || p.infinity {
        return AffinePoint::IDENTITY;
    }

    let mut result = AffinePoint::IDENTITY;
    let mut current = *p;

    for bit in 0..256 {
        if k.bit(bit) {
            result = point_add(&result, &current);
        }
        current = point_double(&current);
    }

    result
}

/// Modular addition: (a + b) mod p.
pub fn addmod(a: U256, b: U256, p: U256) -> U256 {
    let (sum, overflow) = a.overflowing_add(b);
    if overflow || sum >= p {
        sum.wrapping_sub(p)
    } else {
        sum
    }
}

/// Modular subtraction: (a - b) mod p.
pub fn submod(a: U256, b: U256, p: U256) -> U256 {
    if a >= b { a - b } else { p - (b - a) }
}

#[cfg(test)]
mod tests {
    use super::super::super::nonnative::SECP256K1_N;
    use super::*;

    #[test]
    fn generator_on_curve() {
        let g = AffinePoint::generator();
        assert!(g.is_on_curve(), "generator must be on curve");
    }

    #[test]
    fn identity_on_curve() {
        assert!(AffinePoint::IDENTITY.is_on_curve());
    }

    #[test]
    fn double_generator() {
        let g = AffinePoint::generator();
        let g2 = point_double(&g);
        assert!(g2.is_on_curve(), "2G must be on curve");
        assert!(!g2.infinity);
        assert_ne!(g2, g);
    }

    #[test]
    fn add_generator_to_itself() {
        let g = AffinePoint::generator();
        let g2_add = point_add(&g, &g);
        let g2_dbl = point_double(&g);
        assert_eq!(g2_add, g2_dbl, "G + G must equal 2G");
    }

    #[test]
    fn add_identity() {
        let g = AffinePoint::generator();
        assert_eq!(point_add(&g, &AffinePoint::IDENTITY), g);
        assert_eq!(point_add(&AffinePoint::IDENTITY, &g), g);
    }

    #[test]
    fn add_inverse() {
        let g = AffinePoint::generator();
        let neg_g = g.negate();
        assert!(neg_g.is_on_curve());

        let result = point_add(&g, &neg_g);
        assert!(result.infinity, "G + (-G) must be identity");
    }

    #[test]
    fn scalar_mul_one() {
        let g = AffinePoint::generator();
        let result = scalar_mul(U256::from(1), &g);
        assert_eq!(result, g);
    }

    #[test]
    fn scalar_mul_two() {
        let g = AffinePoint::generator();
        let g2 = point_double(&g);
        let result = scalar_mul(U256::from(2), &g);
        assert_eq!(result, g2);
    }

    #[test]
    fn scalar_mul_three() {
        let g = AffinePoint::generator();
        let g2 = point_double(&g);
        let g3 = point_add(&g2, &g);
        let result = scalar_mul(U256::from(3), &g);
        assert_eq!(result, g3);
        assert!(result.is_on_curve());
    }

    #[test]
    fn scalar_mul_zero() {
        let g = AffinePoint::generator();
        let result = scalar_mul(U256::ZERO, &g);
        assert!(result.infinity);
    }

    #[test]
    fn scalar_mul_order_gives_identity() {
        let g = AffinePoint::generator();
        let result = scalar_mul(SECP256K1_N, &g);
        assert!(result.infinity, "n * G must be identity");
    }

    #[test]
    fn associativity() {
        let g = AffinePoint::generator();
        let g2 = point_double(&g);
        let g3 = point_add(&g, &g2);

        let lhs = point_add(&g2, &g);
        assert_eq!(lhs, g3);
    }

    #[test]
    fn commutativity() {
        let g = AffinePoint::generator();
        let g2 = point_double(&g);

        let lhs = point_add(&g, &g2);
        let rhs = point_add(&g2, &g);
        assert_eq!(lhs, rhs);
    }

    #[test]
    fn double_on_curve_and_distinct() {
        let g = AffinePoint::generator();
        let g2 = point_double(&g);

        assert!(g2.is_on_curve(), "2G must satisfy y² = x³ + 7");
        assert_ne!(g2, g);
        assert!(!g2.infinity);
        let g3 = point_add(&g, &g2);
        assert!(g3.is_on_curve());
    }
}
