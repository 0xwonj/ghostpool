//! Plonky3 backend implementation.
//!
//! This is the main entry point for using Plonky3 as the ZKP backend.

use super::bus::Plonky3BusAccumulator;
use super::config::Plonky3Config;
use super::field::GoldilocksField;

use crate::error::{GhostPoolError, Result};
use crate::prover::air::{ChipSet, ProvingKey, VerificationKey};
use crate::prover::backend::{
    AggregateProof, AggregatePublicInputs, Backend, LeafProof, LeafPublicInputs, LeafWitness,
    compute_tx_merkle_root,
};
use crate::types::GhostTransaction;

use alloy_primitives::{B256, Bytes};
use async_trait::async_trait;
use sha3::{Digest, Keccak256};
use tracing::{debug, info};

/// Plonky3 backend version.
pub const PLONKY3_VERSION: u8 = 1;

/// Plonky3 backend identifier.
pub const PLONKY3_BACKEND_ID: &str = "plonky3";

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Proving Key
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Plonky3 proving key.
#[derive(Debug, Clone, Default)]
pub struct Plonky3ProvingKey {
    /// Trace commitment parameters.
    pub trace_params: Vec<u8>,

    /// FRI parameters.
    pub fri_params: Vec<u8>,

    /// Preprocessed data for each chip.
    pub chip_data: Vec<u8>,
}

impl ProvingKey for Plonky3ProvingKey {
    fn size(&self) -> usize {
        self.trace_params.len() + self.fri_params.len() + self.chip_data.len()
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();

        // Length-prefixed encoding
        bytes.extend((self.trace_params.len() as u32).to_le_bytes());
        bytes.extend(&self.trace_params);

        bytes.extend((self.fri_params.len() as u32).to_le_bytes());
        bytes.extend(&self.fri_params);

        bytes.extend((self.chip_data.len() as u32).to_le_bytes());
        bytes.extend(&self.chip_data);

        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 12 {
            return None;
        }

        let mut offset = 0;

        let trace_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?) as usize;
        offset += 4;
        if offset + trace_len > bytes.len() {
            return None;
        }
        let trace_params = bytes[offset..offset + trace_len].to_vec();
        offset += trace_len;

        let fri_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?) as usize;
        offset += 4;
        if offset + fri_len > bytes.len() {
            return None;
        }
        let fri_params = bytes[offset..offset + fri_len].to_vec();
        offset += fri_len;

        let chip_len = u32::from_le_bytes(bytes[offset..offset + 4].try_into().ok()?) as usize;
        offset += 4;
        if offset + chip_len > bytes.len() {
            return None;
        }
        let chip_data = bytes[offset..offset + chip_len].to_vec();

        Some(Self {
            trace_params,
            fri_params,
            chip_data,
        })
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Verification Key
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Plonky3 verification key.
#[derive(Debug, Clone)]
pub struct Plonky3VerificationKey {
    /// Commitment to the trace structure.
    pub trace_commitment: B256,

    /// FRI verification parameters.
    pub fri_params: Vec<u8>,

    /// Commitment to chip constraints.
    pub constraint_commitment: B256,
}

impl Default for Plonky3VerificationKey {
    fn default() -> Self {
        Self {
            trace_commitment: B256::ZERO,
            fri_params: Vec::new(),
            constraint_commitment: B256::ZERO,
        }
    }
}

impl VerificationKey for Plonky3VerificationKey {
    fn size(&self) -> usize {
        32 + self.fri_params.len() + 32
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        bytes.extend(self.trace_commitment.as_slice());
        bytes.extend((self.fri_params.len() as u32).to_le_bytes());
        bytes.extend(&self.fri_params);
        bytes.extend(self.constraint_commitment.as_slice());
        bytes
    }

    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 68 {
            return None;
        }

        let trace_commitment = B256::from_slice(&bytes[0..32]);

        let fri_len = u32::from_le_bytes(bytes[32..36].try_into().ok()?) as usize;
        if bytes.len() < 68 + fri_len {
            return None;
        }
        let fri_params = bytes[36..36 + fri_len].to_vec();

        let constraint_commitment = B256::from_slice(&bytes[36 + fri_len..68 + fri_len]);

        Some(Self {
            trace_commitment,
            fri_params,
            constraint_commitment,
        })
    }

    fn hash(&self) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(self.trace_commitment.as_slice());
        hasher.update(&self.fri_params);
        hasher.update(self.constraint_commitment.as_slice());
        B256::from_slice(&hasher.finalize())
    }
}

// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
// Plonky3 Backend
// ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

/// Plonky3 proving backend.
///
/// This is a placeholder implementation. When the plonky3 dependency is added,
/// this will be implemented using the actual Plonky3 prover.
#[derive(Debug)]
pub struct Plonky3Backend {
    config: Plonky3Config,
}

impl Plonky3Backend {
    /// Create a new Plonky3 backend with the given configuration.
    pub fn new(config: Plonky3Config) -> Self {
        Self { config }
    }

    /// Compute LogUp accumulator for dependency verification.
    fn compute_logup_accumulator(&self, transactions: &[GhostTransaction]) -> B256 {
        let mut hasher = Keccak256::new();
        hasher.update(b"PLONKY3_LOGUP");

        for tx in transactions {
            for provision in &tx.provisions {
                hasher.update(b"P");
                hasher.update(provision.hash.as_slice());
            }
            for requirement in &tx.dependencies {
                hasher.update(b"R");
                hasher.update(requirement.hash.as_slice());
            }
        }

        B256::from_slice(&hasher.finalize())
    }
}

impl Default for Plonky3Backend {
    fn default() -> Self {
        Self::new(Plonky3Config::default())
    }
}

#[async_trait]
impl Backend for Plonky3Backend {
    type Field = GoldilocksField;
    type Config = Plonky3Config;
    type ProvingKey = Plonky3ProvingKey;
    type VerificationKey = Plonky3VerificationKey;
    type BusAccumulator = Plonky3BusAccumulator;

    fn backend_id(&self) -> &'static str {
        PLONKY3_BACKEND_ID
    }

    fn version(&self) -> u8 {
        PLONKY3_VERSION
    }

    fn config(&self) -> &Self::Config {
        &self.config
    }

    async fn setup<C: ChipSet<Self::Field>>(
        &self,
        chip_set: &C,
    ) -> Result<(Self::ProvingKey, Self::VerificationKey)> {
        // Placeholder: Generate mock keys based on chip set configuration
        let mut hasher = Keccak256::new();
        hasher.update(b"PLONKY3_SETUP");
        hasher.update((chip_set.total_trace_width() as u64).to_le_bytes());

        for chip_id in chip_set.chip_ids() {
            hasher.update(chip_id.as_bytes());
        }

        let seed = B256::from_slice(&hasher.finalize());

        let pk = Plonky3ProvingKey {
            trace_params: seed[..8].to_vec(),
            fri_params: seed[8..16].to_vec(),
            chip_data: seed[16..].to_vec(),
        };

        let vk = Plonky3VerificationKey {
            trace_commitment: seed,
            fri_params: seed[..8].to_vec(),
            constraint_commitment: B256::from_slice(&Keccak256::digest(seed.as_slice())),
        };

        Ok((pk, vk))
    }

    async fn prove_leaf(&self, witness: &LeafWitness) -> Result<LeafProof> {
        let tx = &witness.transaction;

        debug!(tx_id = %tx.id, "Generating Plonky3 leaf proof");

        // Placeholder implementation
        // Real implementation would:
        // 1. Generate traces from witness using chips
        // 2. Commit to traces
        // 3. Generate constraints
        // 4. Run FRI protocol
        // 5. Produce proof

        let mut hasher = Keccak256::new();
        hasher.update(b"PLONKY3_LEAF_PROOF");
        hasher.update(tx.id.as_slice());
        hasher.update(tx.nullifier.as_slice());
        hasher.update(&tx.encrypted_blob);

        let seed = B256::from_slice(&hasher.finalize());

        // Generate mock proof data (~100KB for Plonky3)
        let proof_size = 100_000;
        let mut proof_data = Vec::with_capacity(proof_size);
        for i in 0..proof_size {
            proof_data.push(seed[i % 32]);
        }

        // Compute public inputs commitment
        let mut hasher = Keccak256::new();
        hasher.update(tx.id.as_slice());
        hasher.update(tx.meta.sender_commitment.as_slice());
        hasher.update(tx.nullifier.as_slice());
        let public_inputs_commitment = B256::from_slice(&hasher.finalize());

        Ok(LeafProof::new(
            Bytes::from(proof_data),
            public_inputs_commitment,
            PLONKY3_BACKEND_ID,
            PLONKY3_VERSION,
        ))
    }

    async fn verify_leaf(
        &self,
        proof: &LeafProof,
        _public_inputs: &LeafPublicInputs,
    ) -> Result<bool> {
        // Placeholder: just check proof format
        if proof.backend != PLONKY3_BACKEND_ID {
            return Ok(false);
        }

        if proof.version != PLONKY3_VERSION {
            return Ok(false);
        }

        // Real implementation would verify:
        // 1. FRI queries
        // 2. Constraint evaluations
        // 3. Bus accumulator balance

        Ok(true)
    }

    async fn aggregate(
        &self,
        transactions: &[GhostTransaction],
        leaf_proofs: &[LeafProof],
    ) -> Result<AggregateProof> {
        let tx_count = transactions.len();

        if tx_count == 0 {
            return Err(GhostPoolError::InsufficientTransactionsForAggregation {
                count: 0,
                min: 1,
            });
        }

        if tx_count != leaf_proofs.len() {
            return Err(GhostPoolError::AggregationFailed(format!(
                "Transaction count {} != proof count {}",
                tx_count,
                leaf_proofs.len()
            )));
        }

        info!(tx_count, "Generating Plonky3 aggregate proof");

        // Compute transaction Merkle root
        let tx_ids: Vec<_> = transactions.iter().map(|tx| tx.id).collect();
        let tx_merkle_root = compute_tx_merkle_root(&tx_ids);

        // Compute LogUp accumulator
        let logup_accumulator = self.compute_logup_accumulator(transactions);

        // Placeholder: Create aggregate proof
        let mut hasher = Keccak256::new();
        hasher.update(b"PLONKY3_AGGREGATE");
        hasher.update((tx_count as u64).to_le_bytes());
        hasher.update(tx_merkle_root.as_slice());

        for proof in leaf_proofs {
            hasher.update(&proof.data);
        }

        let seed = B256::from_slice(&hasher.finalize());

        // Aggregate proof is slightly larger due to recursion
        let proof_size = 120_000;
        let mut proof_data = Vec::with_capacity(proof_size);
        for i in 0..proof_size {
            proof_data.push(seed[i % 32]);
        }

        Ok(AggregateProof::new(
            Bytes::from(proof_data),
            tx_merkle_root,
            tx_count as u32,
            logup_accumulator,
            PLONKY3_BACKEND_ID,
            PLONKY3_VERSION,
        ))
    }

    async fn verify_aggregate(
        &self,
        proof: &AggregateProof,
        _public_inputs: &AggregatePublicInputs,
    ) -> Result<bool> {
        // Placeholder: just check proof format
        if proof.backend != PLONKY3_BACKEND_ID {
            return Ok(false);
        }

        if proof.version != PLONKY3_VERSION {
            return Ok(false);
        }

        if proof.tx_count == 0 {
            return Ok(false);
        }

        Ok(true)
    }

    fn create_bus_accumulator(&self) -> Self::BusAccumulator {
        Plonky3BusAccumulator::default()
    }

    fn max_aggregation_size(&self) -> usize {
        // Plonky3 can aggregate many proofs efficiently
        1024
    }

    fn supports_recursion(&self) -> bool {
        // Plonky3 supports recursion but requires wrapper circuits
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prover::backend::extract_leaf_public_inputs;
    use crate::types::{GhostTxMeta, LeafStarkProof};
    use alloy_primitives::U256;

    fn create_test_tx() -> GhostTransaction {
        let meta = GhostTxMeta {
            sender_commitment: B256::random(),
            max_gas_price: U256::from(100_000_000_000u64),
            gas_limit: 21000,
            occupancy_fee: U256::from(1_575_000_000_000_000u64),
            nonce_commitment: B256::random(),
        };

        GhostTransaction::new(
            Bytes::from(vec![1, 2, 3, 4, 5]),
            B256::random(),
            meta,
            LeafStarkProof::stub(),
        )
    }

    fn create_test_witness() -> LeafWitness {
        LeafWitness {
            transaction: create_test_tx(),
            signature_data: Bytes::from(vec![0u8; 65]),
            account_balance: B256::from(U256::from(1_000_000_000_000_000_000u128)),
            account_nonce: 42,
            account_proof: vec![],
        }
    }

    #[test]
    fn test_backend_id() {
        let backend = Plonky3Backend::default();
        assert_eq!(backend.backend_id(), PLONKY3_BACKEND_ID);
        assert_eq!(backend.version(), PLONKY3_VERSION);
    }

    #[test]
    fn test_proving_key_serialization() {
        let pk = Plonky3ProvingKey {
            trace_params: vec![1, 2, 3],
            fri_params: vec![4, 5, 6],
            chip_data: vec![7, 8, 9],
        };

        let bytes = pk.to_bytes();
        let pk2 = Plonky3ProvingKey::from_bytes(&bytes).unwrap();

        assert_eq!(pk.trace_params, pk2.trace_params);
        assert_eq!(pk.fri_params, pk2.fri_params);
        assert_eq!(pk.chip_data, pk2.chip_data);
    }

    #[test]
    fn test_verification_key_hash() {
        let vk = Plonky3VerificationKey::default();
        let hash = vk.hash();
        assert_ne!(hash, B256::ZERO);
    }

    #[tokio::test]
    async fn test_prove_leaf() {
        let backend = Plonky3Backend::default();
        let witness = create_test_witness();

        let proof = backend.prove_leaf(&witness).await.unwrap();

        assert!(!proof.data.is_empty());
        assert_eq!(proof.backend, PLONKY3_BACKEND_ID);
        assert_eq!(proof.version, PLONKY3_VERSION);
    }

    #[tokio::test]
    async fn test_verify_leaf() {
        let backend = Plonky3Backend::default();
        let witness = create_test_witness();

        let proof = backend.prove_leaf(&witness).await.unwrap();
        let public_inputs = extract_leaf_public_inputs(&witness.transaction, B256::ZERO);

        let valid = backend.verify_leaf(&proof, &public_inputs).await.unwrap();
        assert!(valid);
    }

    #[tokio::test]
    async fn test_aggregate() {
        let backend = Plonky3Backend::default();

        let txs: Vec<_> = (0..5).map(|_| create_test_tx()).collect();
        let mut leaf_proofs = Vec::new();

        for tx in &txs {
            let witness = LeafWitness {
                transaction: tx.clone(),
                signature_data: Bytes::new(),
                account_balance: B256::ZERO,
                account_nonce: 0,
                account_proof: vec![],
            };
            leaf_proofs.push(backend.prove_leaf(&witness).await.unwrap());
        }

        let agg_proof = backend.aggregate(&txs, &leaf_proofs).await.unwrap();

        assert_eq!(agg_proof.tx_count, 5);
        assert!(!agg_proof.data.is_empty());
        assert_ne!(agg_proof.tx_merkle_root, B256::ZERO);
    }
}
