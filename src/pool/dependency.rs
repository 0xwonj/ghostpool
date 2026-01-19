//! Dependency Tracker - LogUp-based hidden dependency management.
//!
//! Implements the LogUp protocol for tracking hidden dependencies:
//! - Provider transactions contribute +1 for each resource they provide
//! - Consumer transactions contribute -1 for each resource they require
//! - Valid ordering requires the sum to be zero for included transactions

use crate::error::{GhostPoolError, Result};
use crate::types::{DependencyHash, GhostTransaction, GhostTxId};

use dashmap::{DashMap, DashSet};
use std::sync::atomic::{AtomicUsize, Ordering};

/// Tracks the state of a dependency in the LogUp protocol.
#[derive(Debug, Clone)]
struct DependencyState {
    /// Transactions that provide this resource (LogUp +1)
    providers: DashSet<GhostTxId>,

    /// Transactions that require this resource (LogUp -1)
    consumers: DashSet<GhostTxId>,
}

impl DependencyState {
    fn new() -> Self {
        Self {
            providers: DashSet::new(),
            consumers: DashSet::new(),
        }
    }

    /// Check if this dependency is satisfied (has at least one provider).
    fn is_satisfied(&self) -> bool {
        !self.providers.is_empty()
    }

    /// Get the LogUp balance for this dependency.
    /// Positive = more providers than consumers
    /// Zero = balanced (valid for inclusion)
    /// Negative = unmet dependencies
    fn logup_balance(&self) -> i64 {
        self.providers.len() as i64 - self.consumers.len() as i64
    }
}

/// Tracks dependencies between transactions for the LogUp protocol.
///
/// This enables "hidden dependencies" where child transactions can be
/// submitted before their parents, and promoted once parents arrive.
pub struct DependencyTracker {
    /// Dependency hash -> dependency state
    dependencies: DashMap<DependencyHash, DependencyState>,

    /// Transaction ID -> provided dependency hashes
    tx_provisions: DashMap<GhostTxId, Vec<DependencyHash>>,

    /// Transaction ID -> required dependency hashes
    tx_requirements: DashMap<GhostTxId, Vec<DependencyHash>>,

    /// Maximum allowed dependency depth
    max_depth: usize,

    /// Count of pending (unsatisfied) dependencies
    pending_count: AtomicUsize,
}

impl DependencyTracker {
    /// Create a new dependency tracker.
    pub fn new(max_depth: usize) -> Self {
        Self {
            dependencies: DashMap::new(),
            tx_provisions: DashMap::new(),
            tx_requirements: DashMap::new(),
            max_depth,
            pending_count: AtomicUsize::new(0),
        }
    }

    /// Register a transaction's dependencies.
    ///
    /// Returns the list of unresolved dependency hashes (if any).
    pub fn register_transaction(&self, tx: &GhostTransaction) -> Result<Vec<DependencyHash>> {
        let tx_id = tx.id;
        let mut unresolved = Vec::new();

        // Check depth limit
        let max_depth = tx
            .dependencies
            .iter()
            .map(|d| d.depth as usize)
            .max()
            .unwrap_or(0);

        if max_depth > self.max_depth {
            return Err(GhostPoolError::MaxDependencyDepth {
                depth: max_depth,
                max: self.max_depth,
            });
        }

        // Register provisions (what this transaction provides)
        let provisions: Vec<_> = tx.provisions.iter().map(|d| d.hash).collect();
        for dep_hash in &provisions {
            let state = self
                .dependencies
                .entry(*dep_hash)
                .or_insert_with(DependencyState::new);
            state.providers.insert(tx_id);
        }
        self.tx_provisions.insert(tx_id, provisions);

        // Register requirements (what this transaction needs)
        let requirements: Vec<_> = tx.dependencies.iter().map(|d| d.hash).collect();
        for dep_hash in &requirements {
            let state = self
                .dependencies
                .entry(*dep_hash)
                .or_insert_with(DependencyState::new);
            state.consumers.insert(tx_id);

            // Check if dependency is unsatisfied
            if !state.is_satisfied() {
                unresolved.push(*dep_hash);
                self.pending_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        self.tx_requirements.insert(tx_id, requirements);

        Ok(unresolved)
    }

    /// Unregister a transaction (when removed from pool).
    pub fn unregister_transaction(&self, tx_id: &GhostTxId) {
        // Remove provisions
        if let Some((_, provisions)) = self.tx_provisions.remove(tx_id) {
            for dep_hash in provisions {
                if let Some(state) = self.dependencies.get(&dep_hash) {
                    state.providers.remove(tx_id);
                }
            }
        }

        // Remove requirements
        if let Some((_, requirements)) = self.tx_requirements.remove(tx_id) {
            for dep_hash in requirements {
                if let Some(state) = self.dependencies.get(&dep_hash) {
                    state.consumers.remove(tx_id);
                }
            }
        }

        // Clean up empty dependency entries
        self.dependencies
            .retain(|_, state| !state.providers.is_empty() || !state.consumers.is_empty());
    }

    /// Get the provisions (resources provided) by a transaction.
    pub fn get_provisions(&self, tx_id: &GhostTxId) -> Vec<DependencyHash> {
        self.tx_provisions
            .get(tx_id)
            .map(|v| v.clone())
            .unwrap_or_default()
    }

    /// Get the requirements (resources needed) by a transaction.
    pub fn get_requirements(&self, tx_id: &GhostTxId) -> Vec<DependencyHash> {
        self.tx_requirements
            .get(tx_id)
            .map(|v| v.clone())
            .unwrap_or_default()
    }

    /// Check if a dependency is satisfied.
    pub fn is_satisfied(&self, dep_hash: &DependencyHash) -> bool {
        self.dependencies
            .get(dep_hash)
            .map(|s| s.is_satisfied())
            .unwrap_or(false)
    }

    /// Get the LogUp balance for a specific dependency.
    pub fn logup_balance(&self, dep_hash: &DependencyHash) -> i64 {
        self.dependencies
            .get(dep_hash)
            .map(|s| s.logup_balance())
            .unwrap_or(0)
    }

    /// Calculate the total LogUp accumulator for a set of transactions.
    ///
    /// This is used for aggregate proof verification.
    /// Returns (sum, is_valid) where is_valid means all dependencies are satisfied.
    pub fn calculate_logup_sum(&self, tx_ids: &[GhostTxId]) -> (i64, bool) {
        let involved_deps: DashSet<DependencyHash> = DashSet::new();

        // Collect all dependencies involved in these transactions
        for tx_id in tx_ids {
            if let Some(provisions) = self.tx_provisions.get(tx_id) {
                for dep in provisions.iter() {
                    involved_deps.insert(*dep);
                }
            }
            if let Some(requirements) = self.tx_requirements.get(tx_id) {
                for dep in requirements.iter() {
                    involved_deps.insert(*dep);
                }
            }
        }

        // Calculate sum for involved dependencies
        let mut total_balance: i64 = 0;
        let mut all_satisfied = true;

        for dep_hash in involved_deps.iter() {
            if let Some(state) = self.dependencies.get(&*dep_hash) {
                // Count only transactions in our set
                let providers_in_set = state
                    .providers
                    .iter()
                    .filter(|id| tx_ids.contains(id))
                    .count() as i64;
                let consumers_in_set = state
                    .consumers
                    .iter()
                    .filter(|id| tx_ids.contains(id))
                    .count() as i64;

                let balance = providers_in_set - consumers_in_set;
                total_balance += balance;

                // Check if consumers without providers in set have external providers
                if consumers_in_set > 0 && providers_in_set == 0 && state.providers.is_empty() {
                    all_satisfied = false;
                }
            }
        }

        (total_balance, all_satisfied && total_balance >= 0)
    }

    /// Get the count of pending (unsatisfied) dependencies.
    pub fn pending_count(&self) -> usize {
        self.pending_count.load(Ordering::Relaxed)
    }

    /// Detect if adding a transaction would create a cycle.
    ///
    /// Uses DFS to check for cycles in the dependency graph.
    pub fn would_create_cycle(
        &self,
        tx_id: &GhostTxId,
        new_requirements: &[DependencyHash],
    ) -> bool {
        let provisions = self.get_provisions(tx_id);
        if provisions.is_empty() {
            return false;
        }

        // Check if any of the new requirements transitively depend on our provisions
        for req_hash in new_requirements {
            if self.can_reach(req_hash, &provisions, &mut DashSet::new()) {
                return true;
            }
        }

        false
    }

    /// Check if a dependency can transitively reach any of the target provisions.
    fn can_reach(
        &self,
        from: &DependencyHash,
        targets: &[DependencyHash],
        visited: &mut DashSet<DependencyHash>,
    ) -> bool {
        if targets.contains(from) {
            return true;
        }

        if visited.contains(from) {
            return false;
        }
        visited.insert(*from);

        // Find transactions that provide this dependency
        if let Some(state) = self.dependencies.get(from) {
            for provider_id in state.providers.iter() {
                // Get what that provider requires
                if let Some(reqs) = self.tx_requirements.get(&*provider_id) {
                    for req in reqs.iter() {
                        if self.can_reach(req, targets, visited) {
                            return true;
                        }
                    }
                }
            }
        }

        false
    }

    /// Get statistics about the dependency graph.
    pub fn stats(&self) -> DependencyStats {
        let mut satisfied = 0;
        let mut unsatisfied = 0;
        let mut total_providers = 0;
        let mut total_consumers = 0;

        for entry in self.dependencies.iter() {
            if entry.is_satisfied() {
                satisfied += 1;
            } else {
                unsatisfied += 1;
            }
            total_providers += entry.providers.len();
            total_consumers += entry.consumers.len();
        }

        DependencyStats {
            total_dependencies: self.dependencies.len(),
            satisfied_dependencies: satisfied,
            unsatisfied_dependencies: unsatisfied,
            total_providers,
            total_consumers,
            tracked_transactions: self.tx_provisions.len(),
        }
    }
}

/// Statistics about the dependency graph.
#[derive(Debug, Clone, Default)]
pub struct DependencyStats {
    pub total_dependencies: usize,
    pub satisfied_dependencies: usize,
    pub unsatisfied_dependencies: usize,
    pub total_providers: usize,
    pub total_consumers: usize,
    pub tracked_transactions: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{DependencyLink, GhostTxMeta, LeafStarkProof};
    use alloy_primitives::{B256, Bytes, U256};

    fn create_test_tx_with_deps(
        provisions: Vec<DependencyHash>,
        requirements: Vec<DependencyLink>,
    ) -> GhostTransaction {
        use rand::Rng;

        let meta = GhostTxMeta {
            sender_commitment: B256::random(),
            max_gas_price: U256::from(100_000_000_000u64),
            gas_limit: 21000,
            occupancy_fee: U256::from(1_575_000_000_000_000u64),
            nonce_commitment: B256::random(),
        };

        // Generate random blob to ensure unique tx IDs
        let mut rng = rand::rng();
        let blob: Vec<u8> = (0..32).map(|_| rng.random()).collect();

        let mut tx = GhostTransaction::new(
            Bytes::from(blob),
            B256::random(),
            meta,
            LeafStarkProof::stub(),
        );

        tx.provisions = provisions
            .into_iter()
            .map(DependencyLink::provider)
            .collect();
        tx.dependencies = requirements;

        tx
    }

    #[test]
    fn test_register_provider() {
        let tracker = DependencyTracker::new(16);
        let dep_hash = B256::random();

        let tx = create_test_tx_with_deps(vec![dep_hash], vec![]);
        let unresolved = tracker.register_transaction(&tx).unwrap();

        assert!(unresolved.is_empty());
        assert!(tracker.is_satisfied(&dep_hash));
        assert_eq!(tracker.logup_balance(&dep_hash), 1);
    }

    #[test]
    fn test_register_consumer() {
        let tracker = DependencyTracker::new(16);
        let dep_hash = B256::random();

        let tx = create_test_tx_with_deps(vec![], vec![DependencyLink::consumer(dep_hash, 1)]);
        let unresolved = tracker.register_transaction(&tx).unwrap();

        assert_eq!(unresolved.len(), 1);
        assert_eq!(unresolved[0], dep_hash);
        assert!(!tracker.is_satisfied(&dep_hash));
        assert_eq!(tracker.logup_balance(&dep_hash), -1);
    }

    #[test]
    fn test_dependency_resolution() {
        let tracker = DependencyTracker::new(16);
        let dep_hash = B256::random();

        // First, add consumer (child tx)
        let child = create_test_tx_with_deps(vec![], vec![DependencyLink::consumer(dep_hash, 1)]);
        let unresolved = tracker.register_transaction(&child).unwrap();
        assert_eq!(unresolved.len(), 1);

        // Then, add provider (parent tx)
        let parent = create_test_tx_with_deps(vec![dep_hash], vec![]);
        let unresolved = tracker.register_transaction(&parent).unwrap();
        assert!(unresolved.is_empty());

        // Now dependency should be satisfied
        assert!(tracker.is_satisfied(&dep_hash));
        assert_eq!(tracker.logup_balance(&dep_hash), 0); // Balanced!
    }

    #[test]
    fn test_logup_sum() {
        let tracker = DependencyTracker::new(16);
        let dep_hash = B256::random();

        let parent = create_test_tx_with_deps(vec![dep_hash], vec![]);
        let child = create_test_tx_with_deps(vec![], vec![DependencyLink::consumer(dep_hash, 1)]);

        let parent_id = parent.id;
        let child_id = child.id;

        tracker.register_transaction(&parent).unwrap();
        tracker.register_transaction(&child).unwrap();

        // Sum for both transactions should be zero (balanced)
        let (sum, valid) = tracker.calculate_logup_sum(&[parent_id, child_id]);
        assert_eq!(sum, 0);
        assert!(valid);

        // Sum for just child should be negative (unmet dependency within the set)
        let (sum, valid) = tracker.calculate_logup_sum(&[child_id]);
        assert_eq!(sum, -1);
        // Valid is true because the provider exists in the tracker (even if not in set)
        // However, sum < 0 makes valid = false per the formula: all_satisfied && total_balance >= 0
        // The all_satisfied part is true (provider exists), but sum < 0 makes it false
        // Actually per line 232: state.providers.is_empty() is false (parent registered), so all_satisfied stays true
        // But the final check is all_satisfied && total_balance >= 0, so -1 makes it false
        assert!(!valid);
    }
}
