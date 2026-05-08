//! Public metadata for transaction envelopes.
//!
//! These fields are visible because they are needed for DoS-resistant admission,
//! replacement, and builder policy. Sender and nonce remain hidden.

use alloy_primitives::U256;
use serde::{Deserialize, Serialize};

/// Public metadata included in a transaction envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicMeta {
    /// Gas limit for the encrypted transaction.
    pub gas_limit: u64,

    /// EIP-1559 maximum fee per gas.
    pub max_fee_per_gas: U256,

    /// EIP-1559 maximum priority fee per gas.
    pub max_priority_fee_per_gas: U256,

    /// Protocol version for compatibility.
    pub version: u8,
}

impl PublicMeta {
    /// Create new public metadata.
    pub fn new(
        gas_limit: u64,
        max_fee_per_gas: U256,
        max_priority_fee_per_gas: U256,
        version: u8,
    ) -> Self {
        Self {
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            version,
        }
    }

    /// Calculate worst-case fee liability: `gas_limit * max_fee_per_gas`.
    pub fn max_cost(&self) -> U256 {
        self.max_fee_per_gas
            .saturating_mul(U256::from(self.gas_limit))
    }

    /// Fee cap used by the active replacement policy.
    pub fn replacement_fee_cap(&self) -> U256 {
        self.max_fee_per_gas
    }

    /// Serialize to bytes for commitment computation.
    ///
    /// Format:
    /// `gas_limit (8 bytes BE) || max_fee_per_gas (32 bytes BE) ||
    /// max_priority_fee_per_gas (32 bytes BE) || version (1 byte)`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(73);
        buf.extend_from_slice(&self.gas_limit.to_be_bytes());
        buf.extend_from_slice(&self.max_fee_per_gas.to_be_bytes::<32>());
        buf.extend_from_slice(&self.max_priority_fee_per_gas.to_be_bytes::<32>());
        buf.push(self.version);
        buf
    }

    /// Check if this metadata has a sufficient replacement fee-cap bump.
    pub fn has_replacement_bump(&self, other: &Self, min_bump: U256) -> bool {
        self.replacement_fee_cap() >= other.replacement_fee_cap().saturating_add(min_bump)
    }
}

impl Default for PublicMeta {
    fn default() -> Self {
        Self {
            gas_limit: 21_000,
            max_fee_per_gas: U256::ZERO,
            max_priority_fee_per_gas: U256::ZERO,
            version: 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn max_cost_calculation() {
        let meta = PublicMeta::new(21_000, U256::from(100), U256::from(2), 1);
        assert_eq!(meta.max_cost(), U256::from(2_100_000));
    }

    #[test]
    fn replacement_comparison() {
        let low = PublicMeta::new(21_000, U256::from(100), U256::from(2), 1);
        let high = PublicMeta::new(21_000, U256::from(120), U256::from(2), 1);
        let min_bump = U256::from(10);

        assert!(high.has_replacement_bump(&low, min_bump));
        assert!(!low.has_replacement_bump(&high, min_bump));
    }
}
