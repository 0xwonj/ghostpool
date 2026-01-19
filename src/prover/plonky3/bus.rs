//! LogUp bus implementation for Plonky3.
//!
//! The LogUp bus allows different chips to communicate data with each other
//! while maintaining zero-knowledge. Each send/receive pair must balance
//! for the proof to be valid.

use crate::prover::air::{BusAccumulator, BusId, FieldElement};

use alloy_primitives::B256;
use sha3::{Digest, Keccak256};
use std::collections::HashMap;

use super::field::GoldilocksField;

/// LogUp bus accumulator for Plonky3.
///
/// This tracks the fractional sum for each bus:
/// - Send: adds 1/(α - m) to the accumulator
/// - Receive: subtracts 1/(α - m) from the accumulator
///
/// For valid proofs, each bus accumulator must sum to zero.
#[derive(Debug, Clone)]
pub struct Plonky3BusAccumulator {
    /// Accumulator value for each bus.
    accumulators: HashMap<BusId, GoldilocksField>,

    /// Random challenge α (Fiat-Shamir derived).
    alpha: GoldilocksField,

    /// Number of sends per bus (for debugging).
    send_counts: HashMap<BusId, usize>,

    /// Number of receives per bus (for debugging).
    receive_counts: HashMap<BusId, usize>,
}

impl Default for Plonky3BusAccumulator {
    fn default() -> Self {
        Self::new(GoldilocksField::from(0x123456789abcdef0u64))
    }
}

impl Plonky3BusAccumulator {
    /// Create a new bus accumulator with the given challenge.
    pub fn new(alpha: GoldilocksField) -> Self {
        Self {
            accumulators: HashMap::new(),
            alpha,
            send_counts: HashMap::new(),
            receive_counts: HashMap::new(),
        }
    }

    /// Create from a Fiat-Shamir challenge derived from a transcript.
    pub fn from_transcript(transcript: &[u8]) -> Self {
        let mut hasher = Keccak256::new();
        hasher.update(b"PLONKY3_BUS_ALPHA");
        hasher.update(transcript);
        let hash = hasher.finalize();

        let alpha = GoldilocksField::from_bytes(&hash[..8]);
        Self::new(alpha)
    }

    /// Compute the linear combination of data with alpha.
    ///
    /// m = data[0] + α*data[1] + α²*data[2] + ...
    fn compute_message(&self, data: &[GoldilocksField]) -> GoldilocksField {
        let mut result = GoldilocksField::zero();
        let mut alpha_power = GoldilocksField::one();

        for d in data {
            result = result.add(&alpha_power.mul(d));
            alpha_power = alpha_power.mul(&self.alpha);
        }

        result
    }

    /// Get statistics for a bus.
    pub fn bus_stats(&self, bus: BusId) -> (usize, usize) {
        let sends = *self.send_counts.get(&bus).unwrap_or(&0);
        let receives = *self.receive_counts.get(&bus).unwrap_or(&0);
        (sends, receives)
    }

    /// Get all bus IDs that have been used.
    pub fn used_buses(&self) -> Vec<BusId> {
        self.accumulators.keys().copied().collect()
    }
}

impl BusAccumulator<GoldilocksField> for Plonky3BusAccumulator {
    fn send(&mut self, bus: BusId, data: &[GoldilocksField], _alpha: &GoldilocksField) {
        // Compute message from data
        let m = self.compute_message(data);

        // Compute 1 / (α - m)
        let denom = self.alpha.sub(&m);
        let contribution = denom.inv().unwrap_or(GoldilocksField::zero());

        // Add to accumulator
        let acc = self
            .accumulators
            .entry(bus)
            .or_insert(GoldilocksField::zero());
        *acc = acc.add(&contribution);

        // Track count
        *self.send_counts.entry(bus).or_insert(0) += 1;
    }

    fn receive(&mut self, bus: BusId, data: &[GoldilocksField], _alpha: &GoldilocksField) {
        // Compute message from data
        let m = self.compute_message(data);

        // Compute 1 / (α - m)
        let denom = self.alpha.sub(&m);
        let contribution = denom.inv().unwrap_or(GoldilocksField::zero());

        // Subtract from accumulator
        let acc = self
            .accumulators
            .entry(bus)
            .or_insert(GoldilocksField::zero());
        *acc = acc.sub(&contribution);

        // Track count
        *self.receive_counts.entry(bus).or_insert(0) += 1;
    }

    fn get(&self, bus: BusId) -> GoldilocksField {
        self.accumulators
            .get(&bus)
            .copied()
            .unwrap_or(GoldilocksField::zero())
    }

    fn is_balanced(&self) -> bool {
        for acc in self.accumulators.values() {
            if acc.value() != 0 {
                return false;
            }
        }
        true
    }

    fn finalize(&self) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(b"PLONKY3_BUS_FINAL");

        // Sort buses for deterministic hashing
        let mut buses: Vec<_> = self.accumulators.keys().collect();
        buses.sort_by_key(|b| b.0);

        for bus in buses {
            let acc = self.accumulators.get(bus).unwrap();
            hasher.update(bus.0.to_le_bytes());
            hasher.update(acc.value().to_le_bytes());
        }

        B256::from_slice(&hasher.finalize())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bus_accumulator_balanced() {
        let mut acc = Plonky3BusAccumulator::default();
        let alpha = acc.alpha;

        // Send and receive the same data should balance
        let data = vec![
            GoldilocksField::from(1u64),
            GoldilocksField::from(2u64),
            GoldilocksField::from(3u64),
        ];

        acc.send(BusId::MPT_STATE, &data, &alpha);
        acc.receive(BusId::MPT_STATE, &data, &alpha);

        assert!(acc.is_balanced());
    }

    #[test]
    fn test_bus_accumulator_unbalanced() {
        let mut acc = Plonky3BusAccumulator::default();
        let alpha = acc.alpha;

        let data = vec![GoldilocksField::from(42u64)];

        // Only send, no receive
        acc.send(BusId::DEP_PROVISION, &data, &alpha);

        assert!(!acc.is_balanced());
    }

    #[test]
    fn test_bus_stats() {
        let mut acc = Plonky3BusAccumulator::default();
        let alpha = acc.alpha;

        let data = vec![GoldilocksField::from(1u64)];

        acc.send(BusId::MPT_STATE, &data, &alpha);
        acc.send(BusId::MPT_STATE, &data, &alpha);
        acc.receive(BusId::MPT_STATE, &data, &alpha);

        let (sends, receives) = acc.bus_stats(BusId::MPT_STATE);
        assert_eq!(sends, 2);
        assert_eq!(receives, 1);
    }

    #[test]
    fn test_multiple_buses() {
        let mut acc = Plonky3BusAccumulator::default();
        let alpha = acc.alpha;

        let data1 = vec![GoldilocksField::from(1u64)];
        let data2 = vec![GoldilocksField::from(2u64)];

        // Balance MPT bus
        acc.send(BusId::MPT_STATE, &data1, &alpha);
        acc.receive(BusId::MPT_STATE, &data1, &alpha);

        // Balance DEP bus
        acc.send(BusId::DEP_PROVISION, &data2, &alpha);
        acc.receive(BusId::DEP_PROVISION, &data2, &alpha);

        assert!(acc.is_balanced());
    }
}
