//! Pool configuration.

use serde::{Deserialize, Serialize};

/// Configuration for the transaction pool.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolConfig {
    /// Maximum number of transactions in the verified pool.
    pub max_verified_size: usize,

    /// Maximum envelope size in bytes.
    pub max_envelope_size: usize,

    /// Block window for anchor freshness (how many blocks back is acceptable).
    pub block_window: u64,

    /// Minimum price bump percentage for replacement (e.g. 10 = 10%).
    pub min_price_bump: u64,

    /// Maximum number of confirmed nullifiers to retain.
    pub max_confirmed_size: usize,
}

impl PoolConfig {
    /// Validate configuration values.
    pub fn validate(&self) -> crate::Result<()> {
        if self.max_verified_size == 0 {
            return Err(crate::Error::InvalidConfig(
                "max_verified_size must be > 0".into(),
            ));
        }
        if self.max_envelope_size == 0 {
            return Err(crate::Error::InvalidConfig(
                "max_envelope_size must be > 0".into(),
            ));
        }
        if self.block_window == 0 {
            return Err(crate::Error::InvalidConfig(
                "block_window must be > 0".into(),
            ));
        }
        Ok(())
    }
}

impl Default for PoolConfig {
    fn default() -> Self {
        Self {
            max_verified_size: 4096,
            max_envelope_size: 131_072, // 128 KB
            block_window: 64,
            min_price_bump: 10, // 10%
            max_confirmed_size: 100_000,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        PoolConfig::default().validate().unwrap();
    }

    #[test]
    fn zero_pool_size_rejected() {
        let cfg = PoolConfig {
            max_verified_size: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn zero_envelope_size_rejected() {
        let cfg = PoolConfig {
            max_envelope_size: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn zero_window_rejected() {
        let cfg = PoolConfig {
            block_window: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }
}
