//! State Bridge - Read-only access to Ethereum state via reth-db.
//!
//! Provides state verification capabilities for:
//! - Account balance verification (75% occupancy fee check)
//! - Nonce validation
//! - Nullifier freshness verification

mod provider;

pub use provider::StateProvider;

use crate::config::StateConfig;
use crate::error::{GhostPoolError, Result};

use alloy_primitives::{Address, B256, U256};
use std::sync::Arc;

/// Account state information needed for transaction validation.
#[derive(Debug, Clone, Default)]
pub struct AccountState {
    /// Account balance in wei
    pub balance: U256,

    /// Current nonce
    pub nonce: u64,

    /// Code hash (for contract detection)
    pub code_hash: B256,

    /// Storage root (for ZK nullifier verification)
    pub storage_root: B256,
}

impl AccountState {
    /// Check if this is an EOA (Externally Owned Account).
    pub fn is_eoa(&self) -> bool {
        self.code_hash == B256::ZERO || self.code_hash == EMPTY_CODE_HASH
    }

    /// Check if the account has sufficient balance for the occupancy fee.
    ///
    /// The occupancy fee must be at least 75% of max_gas_price * gas_limit.
    pub fn can_pay_occupancy_fee(&self, max_gas_price: U256, gas_limit: u64) -> bool {
        let max_cost = max_gas_price.saturating_mul(U256::from(gas_limit));
        let min_fee = max_cost.saturating_mul(U256::from(75)) / U256::from(100);
        self.balance >= min_fee
    }
}

/// Empty code hash (keccak256 of empty bytes).
pub const EMPTY_CODE_HASH: B256 = B256::new([
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
]);

/// State bridge for reading Ethereum state.
///
/// Uses reth-db to read from the actual Ethereum mainnet MDBX database.
pub struct StateBridge {
    /// State provider instance
    provider: Arc<StateProvider>,

    /// Configuration
    config: StateConfig,
}

impl StateBridge {
    /// Create a new state bridge with the given configuration.
    pub fn new(config: StateConfig) -> Result<Self> {
        let provider = StateProvider::new(&config)?;

        Ok(Self {
            provider: Arc::new(provider),
            config,
        })
    }

    /// Get account state for an address.
    pub fn get_account(&self, address: &Address) -> Result<Option<AccountState>> {
        self.provider.get_account(address)
    }

    /// Get account balance.
    pub fn get_balance(&self, address: &Address) -> Result<U256> {
        self.provider
            .get_account(address)?
            .map(|a| a.balance)
            .ok_or_else(|| GhostPoolError::AccountNotFound(*address))
    }

    /// Get account nonce.
    pub fn get_nonce(&self, address: &Address) -> Result<u64> {
        self.provider
            .get_account(address)?
            .map(|a| a.nonce)
            .ok_or_else(|| GhostPoolError::AccountNotFound(*address))
    }

    /// Verify that an account can pay the 75% occupancy fee.
    ///
    /// This is a key DoS prevention mechanism: transactions must prove
    /// they have sufficient balance to pay at least 75% of the maximum
    /// possible gas cost.
    pub fn verify_occupancy_fee(
        &self,
        address: &Address,
        max_gas_price: U256,
        gas_limit: u64,
        claimed_fee: U256,
    ) -> Result<bool> {
        let account = self
            .provider
            .get_account(address)?
            .ok_or(GhostPoolError::AccountNotFound(*address))?;

        // Calculate minimum required fee (75% of max cost)
        let max_cost = max_gas_price.saturating_mul(U256::from(gas_limit));
        let min_fee = max_cost.saturating_mul(U256::from(75)) / U256::from(100);

        // Check if claimed fee meets minimum
        if claimed_fee < min_fee {
            return Err(GhostPoolError::InsufficientOccupancyFee {
                provided: claimed_fee.try_into().unwrap_or(u128::MAX),
                required: min_fee.try_into().unwrap_or(u128::MAX),
            });
        }

        // Check if account has sufficient balance
        if account.balance < claimed_fee {
            return Err(GhostPoolError::InsufficientBalance { address: *address });
        }

        Ok(true)
    }

    /// Verify nonce for an account.
    ///
    /// For ZK transactions, we verify the nonce commitment matches.
    pub fn verify_nonce(&self, address: &Address, expected_nonce: u64) -> Result<bool> {
        let account = self
            .provider
            .get_account(address)?
            .ok_or(GhostPoolError::AccountNotFound(*address))?;

        if account.nonce != expected_nonce {
            return Err(GhostPoolError::InvalidNonce {
                expected: expected_nonce,
                actual: account.nonce,
            });
        }

        Ok(true)
    }

    /// Check if a nullifier has been used (for ZK double-spend prevention).
    ///
    /// This would check a nullifier registry contract or storage slot.
    pub fn is_nullifier_used(&self, _nullifier: &B256) -> Result<bool> {
        // TODO: Implement actual nullifier registry lookup
        // This would read from a specific contract's storage
        Ok(false)
    }

    /// Get the current block number from the database.
    pub fn current_block(&self) -> Result<u64> {
        self.provider.current_block()
    }

    /// Get the state root at a specific block.
    pub fn state_root_at(&self, block_number: u64) -> Result<B256> {
        self.provider.state_root_at(block_number)
    }

    /// Check if the state is fresh enough.
    ///
    /// Returns an error if the state is more than `max_block_lag` blocks behind.
    pub fn verify_state_freshness(&self, expected_block: u64) -> Result<()> {
        let current = self.current_block()?;

        if expected_block > current + self.config.max_block_lag {
            return Err(GhostPoolError::StateDb(format!(
                "State too stale: expected block {} but current is {}",
                expected_block, current
            )));
        }

        Ok(())
    }

    /// Get storage value at a specific slot for an address.
    pub fn get_storage(&self, address: &Address, slot: B256) -> Result<U256> {
        self.provider.get_storage(address, slot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_account_state_eoa_detection() {
        let eoa = AccountState {
            balance: U256::from(1_000_000_000_000_000_000u64), // 1 ETH
            nonce: 5,
            code_hash: EMPTY_CODE_HASH,
            storage_root: B256::ZERO,
        };

        assert!(eoa.is_eoa());

        let contract = AccountState {
            balance: U256::ZERO,
            nonce: 1,
            code_hash: B256::random(),
            storage_root: B256::random(),
        };

        assert!(!contract.is_eoa());
    }

    #[test]
    fn test_occupancy_fee_calculation() {
        let account = AccountState {
            balance: U256::from(1_000_000_000_000_000_000u64), // 1 ETH
            nonce: 0,
            code_hash: EMPTY_CODE_HASH,
            storage_root: B256::ZERO,
        };

        // 100 gwei * 21000 gas = 2.1 gwei total
        // 75% of that = 1.575 gwei minimum
        let max_gas_price = U256::from(100_000_000_000u64); // 100 gwei
        let gas_limit = 21000u64;

        assert!(account.can_pay_occupancy_fee(max_gas_price, gas_limit));

        // Account with insufficient balance
        let poor_account = AccountState {
            balance: U256::from(1_000_000_000_000u64), // 0.000001 ETH (1000 gwei)
            nonce: 0,
            code_hash: EMPTY_CODE_HASH,
            storage_root: B256::ZERO,
        };

        // This should fail - balance is less than 75% occupancy fee
        // min_fee = 100 gwei * 21000 * 75% = 1,575,000,000,000,000 wei
        // balance = 1,000,000,000,000 wei < min_fee
        assert!(!poor_account.can_pay_occupancy_fee(max_gas_price, gas_limit));
    }
}
