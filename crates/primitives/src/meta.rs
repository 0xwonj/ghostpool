//! Public metadata for transaction envelopes.
//!
//! These fields are visible because they are needed for DoS-resistant admission,
//! replacement, and builder policy. Sender and nonce remain hidden.

use alloy_primitives::U256;
use serde::{Deserialize, Serialize};

use crate::encoding::{CanonicalEncode, encode_u64, encode_u256};

/// Public metadata included in a transaction envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicMeta {
    /// Gas limit for the encrypted transaction.
    pub gas_limit: u64,

    /// EIP-1559 maximum fee per gas.
    pub max_fee_per_gas: U256,

    /// EIP-1559 maximum priority fee per gas.
    pub max_priority_fee_per_gas: U256,
}

impl PublicMeta {
    /// Create new public metadata.
    pub fn new(gas_limit: u64, max_fee_per_gas: U256, max_priority_fee_per_gas: U256) -> Self {
        Self {
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
        }
    }

    /// Calculate worst-case fee liability: `gas_limit * max_fee_per_gas`.
    ///
    /// Returns `None` on overflow so admission can reject instead of saturating.
    pub fn checked_max_cost(&self) -> Option<U256> {
        self.max_fee_per_gas.checked_mul(U256::from(self.gas_limit))
    }

    /// Max fee cap exposed for pool scoring and legacy callers.
    ///
    /// Replacement policy checks this value and `max_priority_fee_per_gas`.
    pub fn replacement_fee_cap(&self) -> U256 {
        self.max_fee_per_gas
    }

    /// Serialize to canonical bytes for commitment computation.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_canonical_bytes()
    }

    /// Check if this metadata has a sufficient replacement fee bump.
    ///
    /// Both the EIP-1559 max fee and priority fee must be bumped by at least
    /// `min_bump_pct`, using checked integer arithmetic.
    pub fn has_replacement_bump(&self, other: &Self, min_bump_pct: u64) -> bool {
        let Some(required_max_fee) = checked_bumped_fee(other.max_fee_per_gas, min_bump_pct) else {
            return false;
        };
        let Some(required_priority_fee) =
            checked_bumped_fee(other.max_priority_fee_per_gas, min_bump_pct)
        else {
            return false;
        };

        self.max_fee_per_gas >= required_max_fee
            && self.max_priority_fee_per_gas >= required_priority_fee
    }
}

fn checked_bumped_fee(value: U256, bump_pct: u64) -> Option<U256> {
    let bump = value.checked_mul(U256::from(bump_pct))?;
    let bump = div_ceil_u256(bump, U256::from(100u64))?;
    value.checked_add(bump)
}

fn div_ceil_u256(value: U256, divisor: U256) -> Option<U256> {
    if divisor.is_zero() {
        return None;
    }

    let quotient = value / divisor;
    if value % divisor == U256::ZERO {
        Some(quotient)
    } else {
        quotient.checked_add(U256::from(1u64))
    }
}

impl CanonicalEncode for PublicMeta {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_u64(out, self.gas_limit);
        encode_u256(out, self.max_fee_per_gas);
        encode_u256(out, self.max_priority_fee_per_gas);
    }
}

impl Default for PublicMeta {
    fn default() -> Self {
        Self {
            gas_limit: 21_000,
            max_fee_per_gas: U256::ZERO,
            max_priority_fee_per_gas: U256::ZERO,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_max_cost_calculation() {
        let meta = PublicMeta::new(21_000, U256::from(100), U256::from(2));
        assert_eq!(meta.checked_max_cost(), Some(U256::from(2_100_000)));
    }

    #[test]
    fn checked_max_cost_overflow() {
        let meta = PublicMeta::new(u64::MAX, U256::MAX, U256::from(2));
        assert_eq!(meta.checked_max_cost(), None);
    }

    #[test]
    fn replacement_comparison() {
        let low = PublicMeta::new(21_000, U256::from(100), U256::from(10));
        let high = PublicMeta::new(21_000, U256::from(120), U256::from(12));
        let min_bump = 10;

        assert!(high.has_replacement_bump(&low, min_bump));
        assert!(!low.has_replacement_bump(&high, min_bump));
    }

    #[test]
    fn replacement_comparison_requires_priority_fee_bump() {
        let previous = PublicMeta::new(21_000, U256::from(100), U256::from(10));
        let max_fee_only = PublicMeta::new(21_000, U256::from(120), U256::from(10));

        assert!(!max_fee_only.has_replacement_bump(&previous, 10));
    }

    #[test]
    fn replacement_comparison_requires_max_fee_bump() {
        let previous = PublicMeta::new(21_000, U256::from(100), U256::from(10));
        let priority_fee_only = PublicMeta::new(21_000, U256::from(100), U256::from(12));

        assert!(!priority_fee_only.has_replacement_bump(&previous, 10));
    }

    #[test]
    fn replacement_comparison_rejects_overflow() {
        let previous = PublicMeta::new(21_000, U256::MAX, U256::from(2));
        let next = PublicMeta::new(21_000, U256::MAX, U256::from(2));

        assert!(!next.has_replacement_bump(&previous, 1));
    }

    #[test]
    fn canonical_bytes_exclude_protocol_version() {
        let meta = PublicMeta::new(21_000, U256::from(100), U256::from(2));
        assert_eq!(meta.to_bytes().len(), 72);
    }
}
