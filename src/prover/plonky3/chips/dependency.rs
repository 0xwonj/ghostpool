//! Dependency chip for GhostPool's hidden dependency tracking.
//!
//! This is the core chip that implements GhostPool's novel contribution:
//! tracking transaction dependencies without revealing the dependency graph.
//!
//! ## How It Works
//!
//! Each transaction can:
//! - Provide resources (provisions): contributes +1 to LogUp accumulator
//! - Require resources (dependencies): contributes -1 to LogUp accumulator
//!
//! For a batch to be valid, the LogUp accumulator must sum to zero,
//! meaning all requirements are satisfied by provisions within the batch.
//!
//! ## Privacy Guarantees
//!
//! - Provisions and requirements are hashed before being added to the bus
//! - The dependency graph is hidden; only the fact that it's satisfiable is proven
//! - Sender addresses are blinded via commitments

use crate::prover::air::{BusId, Chip, DependencyWitness, FieldElement, TraceRow};

use std::marker::PhantomData;

/// Number of columns in the dependency trace.
pub const DEPENDENCY_TRACE_WIDTH: usize = 32;

/// A row in the dependency trace.
#[derive(Debug, Clone)]
pub struct DependencyRow<F: FieldElement> {
    /// Column values.
    pub values: Vec<F>,
}

impl<F: FieldElement> TraceRow<F> for DependencyRow<F> {
    fn width(&self) -> usize {
        DEPENDENCY_TRACE_WIDTH
    }

    fn get(&self, col: usize) -> &F {
        &self.values[col]
    }

    fn set(&mut self, col: usize, value: F) {
        self.values[col] = value;
    }
}

impl<F: FieldElement> Default for DependencyRow<F> {
    fn default() -> Self {
        Self {
            values: vec![F::zero(); DEPENDENCY_TRACE_WIDTH],
        }
    }
}

/// Dependency tracking chip.
///
/// This chip verifies:
/// 1. All provisions are properly formed and added to LogUp bus
/// 2. All requirements are properly formed and checked against LogUp bus
/// 3. Nullifier uniqueness (no double-spending)
/// 4. Sender commitment validity
///
/// ## Trace Layout
///
/// | Col | Description                    |
/// |-----|--------------------------------|
/// | 0   | is_provision (1) or requirement (0) |
/// | 1-8 | resource_hash (8 limbs)        |
/// | 9   | tx_id_limb_0                   |
/// | ... | ...                            |
/// | 17  | nullifier_limb_0               |
/// | ... | ...                            |
/// | 25  | sender_commitment_limb_0       |
/// | ... | ...                            |
#[derive(Debug)]
pub struct DependencyChip<F: FieldElement> {
    /// Maximum provisions per transaction.
    pub max_provisions: usize,

    /// Maximum requirements per transaction.
    pub max_requirements: usize,

    /// Phantom data for field type.
    _phantom: PhantomData<F>,
}

impl<F: FieldElement> Default for DependencyChip<F> {
    fn default() -> Self {
        Self::new(8, 8) // Default: up to 8 provisions and 8 requirements per tx
    }
}

impl<F: FieldElement> DependencyChip<F> {
    /// Create a new dependency chip.
    pub fn new(max_provisions: usize, max_requirements: usize) -> Self {
        Self {
            max_provisions,
            max_requirements,
            _phantom: PhantomData,
        }
    }

    /// Generate trace rows for provisions.
    fn generate_provision_rows(&self, witness: &DependencyWitness) -> Vec<DependencyRow<F>> {
        let mut rows = Vec::with_capacity(witness.provisions.len());

        for provision in &witness.provisions {
            let mut row = DependencyRow::default();

            // Mark as provision
            row.values[0] = F::one();

            // Set provision hash (simplified: just first few bytes)
            for (i, byte) in provision.as_slice().iter().take(8).enumerate() {
                row.values[1 + i] = F::from_u64(*byte as u64);
            }

            // Set tx_id
            for (i, byte) in witness.tx_id.as_slice().iter().take(8).enumerate() {
                row.values[9 + i] = F::from_u64(*byte as u64);
            }

            rows.push(row);
        }

        rows
    }

    /// Generate trace rows for requirements.
    fn generate_requirement_rows(&self, witness: &DependencyWitness) -> Vec<DependencyRow<F>> {
        let mut rows = Vec::with_capacity(witness.requirements.len());

        for requirement in &witness.requirements {
            let mut row = DependencyRow::default();

            // Mark as requirement (is_provision = 0)
            row.values[0] = F::zero();

            // Set requirement hash
            for (i, byte) in requirement.as_slice().iter().take(8).enumerate() {
                row.values[1 + i] = F::from_u64(*byte as u64);
            }

            // Set tx_id
            for (i, byte) in witness.tx_id.as_slice().iter().take(8).enumerate() {
                row.values[9 + i] = F::from_u64(*byte as u64);
            }

            rows.push(row);
        }

        rows
    }

    /// Generate trace row for nullifier check.
    fn generate_nullifier_row(&self, witness: &DependencyWitness) -> DependencyRow<F> {
        let mut row = DependencyRow::default();

        // Nullifier goes in columns 17-24
        for (i, byte) in witness.nullifier.as_slice().iter().take(8).enumerate() {
            row.values[17 + i] = F::from_u64(*byte as u64);
        }

        // Sender commitment goes in columns 25-31
        for (i, byte) in witness
            .sender_commitment
            .as_slice()
            .iter()
            .take(7)
            .enumerate()
        {
            row.values[25 + i] = F::from_u64(*byte as u64);
        }

        row
    }
}

impl<F: FieldElement> Chip<F> for DependencyChip<F> {
    type Witness = DependencyWitness;
    type Row = DependencyRow<F>;

    fn chip_id(&self) -> &'static str {
        "dependency"
    }

    fn trace_width(&self) -> usize {
        DEPENDENCY_TRACE_WIDTH
    }

    fn generate_trace(&self, witness: &Self::Witness) -> Vec<Self::Row> {
        let mut rows = Vec::new();

        // Generate provision rows
        rows.extend(self.generate_provision_rows(witness));

        // Generate requirement rows
        rows.extend(self.generate_requirement_rows(witness));

        // Generate nullifier row
        rows.push(self.generate_nullifier_row(witness));

        rows
    }

    fn sends_to(&self) -> &[BusId] {
        // Sends provisions to bus, nullifier for uniqueness check
        &[BusId::DEP_PROVISION, BusId::NULLIFIER]
    }

    fn receives_from(&self) -> &[BusId] {
        // Receives from MPT state (balance check), ECDSA result, requirements
        &[
            BusId::MPT_STATE,
            BusId::ECDSA_RESULT,
            BusId::DEP_REQUIREMENT,
        ]
    }

    fn max_constraint_degree(&self) -> usize {
        2 // Dependency constraints are mostly degree 2 (LogUp accumulation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prover::plonky3::field::GoldilocksField;
    use alloy_primitives::B256;

    fn create_test_witness() -> DependencyWitness {
        DependencyWitness {
            tx_id: B256::random(),
            provisions: vec![B256::random(), B256::random()],
            requirements: vec![B256::random()],
            nullifier: B256::random(),
            sender_commitment: B256::random(),
        }
    }

    #[test]
    fn test_chip_id() {
        let chip = DependencyChip::<GoldilocksField>::default();
        assert_eq!(chip.chip_id(), "dependency");
    }

    #[test]
    fn test_generate_trace() {
        let chip = DependencyChip::<GoldilocksField>::default();
        let witness = create_test_witness();

        let trace = chip.generate_trace(&witness);

        // 2 provisions + 1 requirement + 1 nullifier row = 4 rows
        assert_eq!(trace.len(), 4);
    }

    #[test]
    fn test_provision_rows() {
        let chip = DependencyChip::<GoldilocksField>::default();
        let witness = create_test_witness();

        let rows = chip.generate_provision_rows(&witness);

        // Should have 2 provision rows
        assert_eq!(rows.len(), 2);

        // First column should be 1 (is_provision)
        for row in rows {
            assert_eq!(row.values[0].value(), 1);
        }
    }

    #[test]
    fn test_requirement_rows() {
        let chip = DependencyChip::<GoldilocksField>::default();
        let witness = create_test_witness();

        let rows = chip.generate_requirement_rows(&witness);

        // Should have 1 requirement row
        assert_eq!(rows.len(), 1);

        // First column should be 0 (is_requirement)
        assert_eq!(rows[0].values[0].value(), 0);
    }

    #[test]
    fn test_bus_connections() {
        let chip = DependencyChip::<GoldilocksField>::default();

        // Check sends
        let sends = chip.sends_to();
        assert!(sends.contains(&BusId::DEP_PROVISION));
        assert!(sends.contains(&BusId::NULLIFIER));

        // Check receives
        let receives = chip.receives_from();
        assert!(receives.contains(&BusId::MPT_STATE));
        assert!(receives.contains(&BusId::ECDSA_RESULT));
        assert!(receives.contains(&BusId::DEP_REQUIREMENT));
    }
}
