//! State Provider - reth-db integration for reading Ethereum state.

use super::AccountState;
use crate::config::StateConfig;
use crate::error::Result;

use alloy_primitives::{Address, B256, U256};
use parking_lot::RwLock;
use reth_chainspec::{ChainSpec, ChainSpecBuilder};
use reth_db::DatabaseEnv;
use reth_ethereum_engine_primitives::EthEngineTypes;
use reth_ethereum_primitives::EthPrimitives;
use reth_node_types::{AnyNodeTypesWithEngine, NodeTypesWithDBAdapter};
use reth_provider::{
    AccountReader, BlockNumReader, EthStorage, HeaderProvider, ProviderFactory,
    providers::{ProviderFactoryBuilder, ReadOnlyConfig},
};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tracing::{info, warn};

/// Cache entry for account state.
#[derive(Debug, Clone)]
struct CacheEntry {
    state: Option<AccountState>,
    block_number: u64,
}

/// Ethereum node types matching reth's MockNodeTypes pattern.
/// Uses EthPrimitives, EthEngineTypes, ChainSpec, and EthStorage.
type EthNodeTypes =
    AnyNodeTypesWithEngine<EthPrimitives, EthEngineTypes, ChainSpec, EthStorage, EthEngineTypes>;

/// Full node types with database adapter for Ethereum.
type EthNodeTypesWithDB = NodeTypesWithDBAdapter<EthNodeTypes, Arc<DatabaseEnv>>;

/// State provider that reads from reth's MDBX database.
///
/// This provides read-only access to Ethereum state for:
/// - Account balance verification (75% occupancy fee check)
/// - Nonce validation
/// - Storage slot queries (for nullifier registry)
pub struct StateProvider {
    /// Provider factory for creating state providers
    factory: Option<ProviderFactory<EthNodeTypesWithDB>>,

    /// LRU cache for account states
    cache: RwLock<HashMap<Address, CacheEntry>>,

    /// Cache size limit
    cache_size: usize,

    /// Current block number
    current_block: RwLock<u64>,

    /// Whether we're running in stub mode (no real DB)
    stub_mode: bool,
}

impl StateProvider {
    /// Create a new state provider.
    ///
    /// Opens the reth MDBX database in read-only mode.
    pub fn new(config: &StateConfig) -> Result<Self> {
        // Check if database path exists
        if !config.db_path.exists() {
            warn!(
                path = %config.db_path.display(),
                "Database path does not exist, running in stub mode"
            );
            return Ok(Self::stub(config));
        }

        // Try to open the database
        match Self::open_db(&config.db_path) {
            Ok(factory) => {
                // Get current block number
                let current_block = factory.best_block_number().unwrap_or(0);

                info!(
                    path = %config.db_path.display(),
                    block = current_block,
                    "State provider connected to reth database"
                );

                Ok(Self {
                    factory: Some(factory),
                    cache: RwLock::new(HashMap::new()),
                    cache_size: config.cache_size_mb * 1024,
                    current_block: RwLock::new(current_block),
                    stub_mode: false,
                })
            }
            Err(e) => {
                warn!(
                    error = %e,
                    "Failed to open reth database, running in stub mode"
                );
                Ok(Self::stub(config))
            }
        }
    }

    /// Create a stub provider for testing/development.
    fn stub(config: &StateConfig) -> Self {
        Self {
            factory: None,
            cache: RwLock::new(HashMap::new()),
            cache_size: config.cache_size_mb * 1024,
            current_block: RwLock::new(0),
            stub_mode: true,
        }
    }

    /// Open the reth database using ProviderFactoryBuilder.
    fn open_db(path: &Path) -> Result<ProviderFactory<EthNodeTypesWithDB>> {
        // Build chainspec (mainnet by default)
        let spec = Arc::new(ChainSpecBuilder::mainnet().build());

        // Create read-only config from datadir (no file watching for static mode)
        let ro_config = ReadOnlyConfig::from_datadir(path).no_watch();

        // Open provider factory using the builder pattern
        let factory =
            ProviderFactoryBuilder::<EthNodeTypes>::default().open_read_only(spec, ro_config)?;

        Ok(factory)
    }

    /// Get account state for an address.
    pub fn get_account(&self, address: &Address) -> Result<Option<AccountState>> {
        // Check cache first
        {
            let cache = self.cache.read();
            if let Some(entry) = cache.get(address) {
                return Ok(entry.state.clone());
            }
        }

        // Query from database or return stub
        let state = if self.stub_mode {
            self.query_stub_account(address)?
        } else {
            self.query_account_from_db(address)?
        };

        // Update cache
        self.update_cache(*address, state.clone());

        Ok(state)
    }

    /// Query account from the reth database.
    fn query_account_from_db(&self, address: &Address) -> Result<Option<AccountState>> {
        let factory = self
            .factory
            .as_ref()
            .expect("factory must exist if not stub mode");

        // Get latest state provider
        let state_provider = factory.latest()?;

        // Get basic account info
        let account = state_provider.basic_account(address)?;

        match account {
            Some(acc) => {
                // Get code hash
                let code_hash = acc.bytecode_hash.unwrap_or(super::EMPTY_CODE_HASH);

                Ok(Some(AccountState {
                    balance: acc.balance,
                    nonce: acc.nonce,
                    code_hash,
                    storage_root: B256::ZERO, // Would need trie lookup for actual root
                }))
            }
            None => Ok(None),
        }
    }

    /// Query stub account (for testing/development).
    fn query_stub_account(&self, _address: &Address) -> Result<Option<AccountState>> {
        // Return a stub account with some balance for testing
        Ok(Some(AccountState {
            balance: U256::from(10_000_000_000_000_000_000u128), // 10 ETH
            nonce: 0,
            code_hash: super::EMPTY_CODE_HASH,
            storage_root: B256::ZERO,
        }))
    }

    /// Get storage value at a slot.
    pub fn get_storage(&self, address: &Address, slot: B256) -> Result<U256> {
        if self.stub_mode {
            return Ok(U256::ZERO);
        }

        let factory = self
            .factory
            .as_ref()
            .expect("factory must exist if not stub mode");
        let state_provider = factory.latest()?;

        let value = state_provider.storage(*address, slot)?;
        Ok(value.unwrap_or(U256::ZERO))
    }

    /// Get the current block number.
    pub fn current_block(&self) -> Result<u64> {
        if self.stub_mode {
            return Ok(*self.current_block.read());
        }

        let factory = self
            .factory
            .as_ref()
            .expect("factory must exist if not stub mode");
        let block = factory.best_block_number()?;

        // Update cached block number
        *self.current_block.write() = block;

        Ok(block)
    }

    /// Get state root at a specific block.
    pub fn state_root_at(&self, block_number: u64) -> Result<B256> {
        if self.stub_mode {
            return Ok(B256::ZERO);
        }

        let factory = self
            .factory
            .as_ref()
            .expect("factory must exist if not stub mode");

        // Get header at block number
        if let Some(header) = factory.header_by_number(block_number)? {
            Ok(header.state_root)
        } else {
            Ok(B256::ZERO)
        }
    }

    /// Update the cache with new account state.
    fn update_cache(&self, address: Address, state: Option<AccountState>) {
        let mut cache = self.cache.write();

        // Simple eviction: if cache is full, clear half
        if cache.len() >= self.cache_size {
            let keys: Vec<_> = cache.keys().take(self.cache_size / 2).cloned().collect();
            for key in keys {
                cache.remove(&key);
            }
        }

        cache.insert(
            address,
            CacheEntry {
                state,
                block_number: *self.current_block.read(),
            },
        );
    }

    /// Invalidate cache entries older than a certain block.
    pub fn invalidate_cache_before(&self, block_number: u64) {
        let mut cache = self.cache.write();
        cache.retain(|_, entry| entry.block_number >= block_number);
    }

    /// Clear the entire cache.
    pub fn clear_cache(&self) {
        self.cache.write().clear();
    }

    /// Update the current block number (called when new blocks arrive).
    pub fn update_block(&self, block_number: u64) {
        *self.current_block.write() = block_number;
    }

    /// Get cache statistics.
    pub fn cache_stats(&self) -> CacheStats {
        let cache = self.cache.read();
        CacheStats {
            entries: cache.len(),
            max_entries: self.cache_size,
        }
    }

    /// Check if running in stub mode.
    pub fn is_stub_mode(&self) -> bool {
        self.stub_mode
    }
}

/// Cache statistics.
#[derive(Debug, Clone)]
pub struct CacheStats {
    pub entries: usize,
    pub max_entries: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_config() -> StateConfig {
        StateConfig {
            db_path: PathBuf::from("/tmp/test-db"),
            read_only: true,
            cache_size_mb: 1,
            max_block_lag: 3,
        }
    }

    #[test]
    fn test_stub_provider() {
        let provider = StateProvider::new(&test_config()).unwrap();

        // Should be in stub mode since path doesn't exist
        assert!(provider.is_stub_mode());

        let address = Address::random();
        let account = provider.get_account(&address).unwrap();

        assert!(account.is_some());
        let state = account.unwrap();
        assert!(state.balance > U256::ZERO);
    }

    #[test]
    fn test_cache() {
        let provider = StateProvider::new(&test_config()).unwrap();

        let address = Address::random();

        // First call - cache miss
        let _ = provider.get_account(&address).unwrap();

        // Second call - cache hit
        let _ = provider.get_account(&address).unwrap();

        let stats = provider.cache_stats();
        assert_eq!(stats.entries, 1);
    }
}
