//! Goldilocks field implementation for Plonky3.
//!
//! Goldilocks is a 64-bit prime field: p = 2^64 - 2^32 + 1
//! It's chosen for its efficient modular arithmetic on 64-bit CPUs.

use crate::prover::air::FieldElement;

/// The Goldilocks prime: p = 2^64 - 2^32 + 1
pub const GOLDILOCKS_PRIME: u64 = 0xFFFFFFFF00000001;

/// Goldilocks field element.
///
/// This is a placeholder implementation. When integrating plonky3,
/// this will be replaced with the actual field type from the library.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GoldilocksField(pub u64);

impl GoldilocksField {
    /// The modulus.
    pub const MODULUS: u64 = GOLDILOCKS_PRIME;

    /// Create a new field element.
    pub fn new(value: u64) -> Self {
        Self(value % Self::MODULUS)
    }

    /// Get the inner value.
    pub fn value(&self) -> u64 {
        self.0
    }

    /// Modular reduction.
    fn reduce(x: u128) -> u64 {
        // Simple reduction: x mod p
        // For correctness over speed in this placeholder implementation
        (x % (Self::MODULUS as u128)) as u64
    }

    /// Modular exponentiation.
    pub fn pow(&self, mut exp: u64) -> Self {
        let mut base = *self;
        let mut result = Self::one();

        while exp > 0 {
            if exp & 1 == 1 {
                result = result.mul(&base);
            }
            base = base.mul(&base);
            exp >>= 1;
        }

        result
    }
}

impl FieldElement for GoldilocksField {
    fn zero() -> Self {
        Self(0)
    }

    fn one() -> Self {
        Self(1)
    }

    fn add(&self, other: &Self) -> Self {
        let sum = (self.0 as u128) + (other.0 as u128);
        Self(Self::reduce(sum))
    }

    fn sub(&self, other: &Self) -> Self {
        if self.0 >= other.0 {
            Self(self.0 - other.0)
        } else {
            Self(Self::MODULUS - other.0 + self.0)
        }
    }

    fn mul(&self, other: &Self) -> Self {
        let product = (self.0 as u128) * (other.0 as u128);
        Self(Self::reduce(product))
    }

    fn inv(&self) -> Option<Self> {
        if self.0 == 0 {
            return None;
        }

        // Fermat's little theorem: a^(-1) = a^(p-2) mod p
        Some(self.pow(Self::MODULUS - 2))
    }

    fn from_u64(value: u64) -> Self {
        Self::new(value)
    }

    fn from_u32(value: u32) -> Self {
        Self::new(value as u64)
    }

    fn from_bytes(bytes: &[u8]) -> Self {
        // Take first 8 bytes (or pad with zeros)
        let mut arr = [0u8; 8];
        let len = bytes.len().min(8);
        arr[..len].copy_from_slice(&bytes[..len]);
        Self::new(u64::from_le_bytes(arr))
    }

    fn modulus_bits() -> usize {
        64
    }
}

impl std::fmt::Display for GoldilocksField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u64> for GoldilocksField {
    fn from(value: u64) -> Self {
        Self::new(value)
    }
}

impl From<u32> for GoldilocksField {
    fn from(value: u32) -> Self {
        Self::new(value as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_field_basics() {
        let zero = GoldilocksField::zero();
        let one = GoldilocksField::one();

        assert_eq!(zero.0, 0);
        assert_eq!(one.0, 1);
    }

    #[test]
    fn test_add() {
        let a = GoldilocksField::new(5);
        let b = GoldilocksField::new(7);
        let c = a.add(&b);
        assert_eq!(c.0, 12);
    }

    #[test]
    fn test_sub() {
        let a = GoldilocksField::new(10);
        let b = GoldilocksField::new(3);
        let c = a.sub(&b);
        assert_eq!(c.0, 7);
    }

    #[test]
    fn test_sub_underflow() {
        let a = GoldilocksField::new(3);
        let b = GoldilocksField::new(10);
        let c = a.sub(&b);
        // 3 - 10 mod p = p - 7
        assert_eq!(c.0, GOLDILOCKS_PRIME - 7);
    }

    #[test]
    fn test_mul() {
        let a = GoldilocksField::new(5);
        let b = GoldilocksField::new(7);
        let c = a.mul(&b);
        assert_eq!(c.0, 35);
    }

    #[test]
    fn test_inv() {
        let a = GoldilocksField::new(7);
        let a_inv = a.inv().unwrap();
        let product = a.mul(&a_inv);
        assert_eq!(product.0, 1);
    }

    #[test]
    fn test_zero_inv() {
        let zero = GoldilocksField::zero();
        assert!(zero.inv().is_none());
    }

    #[test]
    fn test_from_bytes() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8];
        let f = GoldilocksField::from_bytes(&bytes);
        assert_eq!(f.0, u64::from_le_bytes(bytes) % GOLDILOCKS_PRIME);
    }

    #[test]
    fn test_modulus_bits() {
        assert_eq!(GoldilocksField::modulus_bits(), 64);
    }
}
