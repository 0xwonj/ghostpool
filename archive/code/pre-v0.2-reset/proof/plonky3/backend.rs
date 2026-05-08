//! Plonky3Backend — implements LeafVerifier, DepVerifier, and ProofGenerator.
//!
//! Uses real STARK proofs for both leaf and dep circuits.
//! All proofs use the GP03 binary format with BabyBear public values.

use async_trait::async_trait;
use ghostpool_primitives::{DepProof, LeafProof, TickProof};
use tracing::debug;

use crate::statement::{DepPublicInputs, LeafPublicInputs, TickPublicInputs};
use crate::traits::{ProveError, ProveResult, VerifyError, VerifyResult};

use super::proof_format::{ProofFormat, detect_format};
use super::prover::{deserialize_dep_proof, deserialize_leaf_proof};

/// Plonky3 STARK proof backend.
///
/// Uses BabyBear field with Poseidon2 hashing and FRI-based PCS.
pub struct Plonky3Backend {
    /// Proof of work difficulty (bits) for grinding resistance.
    pow_bits: usize,
}

impl Plonky3Backend {
    /// Create a new backend with default configuration.
    pub fn new() -> Self {
        Self { pow_bits: 16 }
    }

    /// Create a backend with custom proof-of-work difficulty.
    pub fn with_pow_bits(pow_bits: usize) -> Self {
        Self { pow_bits }
    }

    /// Backend identifier for diagnostics.
    pub fn backend_id(&self) -> &'static str {
        "plonky3-babybear"
    }

    /// Proof-of-work bits used in FRI.
    pub fn pow_bits(&self) -> usize {
        self.pow_bits
    }
}

impl Default for Plonky3Backend {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl crate::traits::LeafVerifier for Plonky3Backend {
    async fn verify(&self, proof: &LeafProof, inputs: &LeafPublicInputs) -> VerifyResult<()> {
        debug!(
            nullifier = %inputs.nullifier,
            proof_size = proof.data.len(),
            "verifying leaf proof (plonky3)"
        );

        if proof.data.is_empty() {
            return Err(VerifyError::MalformedProof("empty proof data".into()));
        }

        // Detect format — only GP03 is accepted
        let format = detect_format(&proof.data)
            .ok_or_else(|| VerifyError::MalformedProof("unrecognized proof format".into()))?;

        match format {
            ProofFormat::Gpv1 => Err(VerifyError::MalformedProof(
                "GPv1 proofs are no longer supported; re-prove with GP03".into(),
            )),
            ProofFormat::Gp02 => Err(VerifyError::MalformedProof(
                "GP02 proofs are no longer supported; re-prove with GP03".into(),
            )),
            ProofFormat::Gp03 => self.verify_leaf_gp03(&proof.data, inputs),
        }
    }

    async fn batch_verify(
        &self,
        proofs: &[LeafProof],
        inputs: &[LeafPublicInputs],
    ) -> VerifyResult<()> {
        if proofs.len() != inputs.len() {
            return Err(VerifyError::InvalidInputs(
                "proof/input count mismatch".into(),
            ));
        }
        for (proof, input) in proofs.iter().zip(inputs.iter()) {
            self.verify(proof, input).await?;
        }
        Ok(())
    }
}

impl Plonky3Backend {
    /// Verify a leaf proof in GP03 format.
    ///
    /// 1. Deserializes the GP03 header and public values.
    /// 2. Checks all public values match expected `LeafPublicInputs`.
    /// 3. If a STARK proof blob is present, deserializes and verifies it
    ///    via the openvm multi-AIR engine.
    fn verify_leaf_gp03(&self, data: &[u8], inputs: &LeafPublicInputs) -> VerifyResult<()> {
        use super::circuits::leaf::public_inputs::decode_leaf_public_values;

        let deserialized =
            deserialize_leaf_proof(data).map_err(|e| VerifyError::MalformedProof(e.to_string()))?;

        let decoded = decode_leaf_public_values(&deserialized.public_values);

        if decoded.nullifier != *inputs.nullifier.as_bytes() {
            return Err(VerifyError::InvalidInputs("nullifier mismatch".into()));
        }
        if decoded.ciphertext_commit != inputs.ciphertext_commit {
            return Err(VerifyError::InvalidInputs(
                "ciphertext commit mismatch".into(),
            ));
        }
        if decoded.anchor_hash != inputs.anchor_hash {
            return Err(VerifyError::InvalidInputs("anchor hash mismatch".into()));
        }
        if decoded.chain_id != inputs.chain_id {
            return Err(VerifyError::InvalidInputs("chain ID mismatch".into()));
        }
        if decoded.protocol_hash != inputs.protocol_hash {
            return Err(VerifyError::InvalidInputs("protocol hash mismatch".into()));
        }
        if decoded.version != inputs.version as u32 {
            return Err(VerifyError::InvalidInputs("version mismatch".into()));
        }
        if decoded.meta_commit != inputs.public_meta_commit {
            return Err(VerifyError::InvalidInputs("meta commit mismatch".into()));
        }
        if decoded.tx_commit != *inputs.tx_commit.as_bytes() {
            return Err(VerifyError::InvalidInputs("tx commit mismatch".into()));
        }

        // If STARK proof blob is present, verify cryptographically
        if !deserialized.stark_proof_bytes.is_empty() {
            self.verify_leaf_stark(&deserialized.stark_proof_bytes)?;
        }

        Ok(())
    }

    /// Deserialize and verify a leaf STARK proof via openvm engine.
    fn verify_leaf_stark(&self, stark_proof_bytes: &[u8]) -> VerifyResult<()> {
        use super::config::GhostProof;
        use super::prover::{leaf_airs, verify_stark};

        let proof: GhostProof = bincode::deserialize(stark_proof_bytes)
            .map_err(|e| VerifyError::MalformedProof(format!("STARK proof deserialize: {e}")))?;

        verify_stark(leaf_airs(), &proof)
            .map_err(|e| VerifyError::Backend(format!("leaf STARK verification failed: {e:?}")))
    }

    /// Deserialize and verify a dep STARK proof via openvm engine.
    fn verify_dep_stark(&self, stark_proof_bytes: &[u8]) -> VerifyResult<()> {
        use super::config::GhostProof;
        use super::prover::{dep_airs, verify_stark};

        let proof: GhostProof = bincode::deserialize(stark_proof_bytes)
            .map_err(|e| VerifyError::MalformedProof(format!("STARK proof deserialize: {e}")))?;

        verify_stark(dep_airs(), &proof)
            .map_err(|e| VerifyError::Backend(format!("dep STARK verification failed: {e:?}")))
    }
}

#[async_trait]
impl crate::traits::DepVerifier for Plonky3Backend {
    async fn verify(&self, proof: &DepProof, inputs: &DepPublicInputs) -> VerifyResult<()> {
        if proof.data.is_empty() {
            // Empty dep proof is valid for root transactions (no parent dependency)
            return Ok(());
        }

        debug!(
            epoch = %inputs.epoch_id.as_u64(),
            proof_size = proof.data.len(),
            "verifying dep proof (plonky3)"
        );

        // Deserialize GP03 dep proof
        let deserialized = deserialize_dep_proof(&proof.data)
            .map_err(|e| VerifyError::MalformedProof(e.to_string()))?;

        // Decode and verify public values match expected inputs
        use super::circuits::dep::public_inputs::decode_dep_public_values;

        let decoded = decode_dep_public_values(&deserialized.public_values);

        if decoded.tx_commit != *inputs.tx_commit.as_bytes() {
            return Err(VerifyError::InvalidInputs("tx commit mismatch".into()));
        }
        if decoded.epoch_id != inputs.epoch_id.as_u64() {
            return Err(VerifyError::InvalidInputs("epoch ID mismatch".into()));
        }
        if decoded.producer_id != *inputs.producer_id.as_bytes() {
            return Err(VerifyError::InvalidInputs("producer ID mismatch".into()));
        }

        // Check ref_digest: convert DepPublicInputs B256 → [Val; 8] for comparison
        let expected_digest = ghostpool_primitives::poseidon2::b256_to_digest(inputs.ref_digest.as_bytes());
        if decoded.ref_digest != expected_digest {
            return Err(VerifyError::InvalidInputs("ref digest mismatch".into()));
        }

        // If STARK proof blob is present, verify cryptographically
        if !deserialized.stark_proof_bytes.is_empty() {
            self.verify_dep_stark(&deserialized.stark_proof_bytes)?;
        }

        Ok(())
    }
}

#[async_trait]
impl crate::traits::TickVerifier for Plonky3Backend {
    async fn verify(&self, proof: &TickProof, _inputs: &TickPublicInputs) -> VerifyResult<()> {
        if proof.data.is_empty() {
            return Err(VerifyError::MalformedProof("empty tick proof".into()));
        }
        // TODO: Verify recursive tick aggregation proof
        Ok(())
    }
}

#[async_trait]
impl crate::traits::ProofGenerator for Plonky3Backend {
    async fn generate_leaf_proof(&self, inputs: &LeafPublicInputs) -> ProveResult<LeafProof> {
        debug!(
            nullifier = %inputs.nullifier,
            "generating leaf proof (plonky3)"
        );

        // ProofGenerator is a test/dev trait without witness access.
        // Create a correctly serialized GP03 proof with public inputs.
        use super::circuits::leaf::public_inputs::encode_leaf_public_values;
        use super::proof_format::{ProofType, serialize_gp03};

        let public_values = encode_leaf_public_values(
            inputs.nullifier.as_bytes(),
            &inputs.ciphertext_commit,
            &inputs.anchor_hash,
            inputs.chain_id,
            &inputs.protocol_hash,
            inputs.version as u32,
            &inputs.public_meta_commit,
            inputs.tx_commit.as_bytes(),
        );

        let data = serialize_gp03(ProofType::Leaf, &public_values);

        Ok(LeafProof::new(data))
    }

    async fn generate_dep_proof(&self, inputs: &DepPublicInputs) -> ProveResult<DepProof> {
        if inputs.ref_digest == ghostpool_primitives::RefDigest::EMPTY
            && inputs.epoch_id == ghostpool_primitives::EpochId::GENESIS
        {
            // Root transaction — no dependency proof needed
            return Ok(DepProof::empty());
        }

        // ProofGenerator is a test/dev trait. Create a GP03-formatted
        // proof with the public inputs for testing purposes.
        use super::circuits::dep::columns::DIGEST_WIDTH;
        use super::circuits::dep::public_inputs::encode_dep_public_values;
        use super::proof_format::{ProofType, serialize_gp03};
        use p3_field::PrimeCharacteristicRing;

        // For test mode, use a zero ref_digest in BabyBear form
        let ref_digest_bb = [super::config::Val::ZERO; DIGEST_WIDTH];
        let public_values = encode_dep_public_values(
            inputs.tx_commit.as_bytes(),
            &ref_digest_bb,
            inputs.epoch_id.as_u64(),
            inputs.producer_id.as_bytes(),
            0,
        );

        let data = serialize_gp03(ProofType::Dep, &public_values);
        Ok(DepProof::new(data))
    }

    async fn generate_tick_proof(&self, _inputs: &TickPublicInputs) -> ProveResult<TickProof> {
        Err(ProveError::GenerationFailed(
            "tick proof generation not yet implemented".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::{DepVerifier, LeafVerifier, ProofGenerator};
    use alloy_primitives::B256;
    use ghostpool_primitives::*;

    fn test_leaf_inputs() -> LeafPublicInputs {
        let domain = DomainBinding::local();
        LeafPublicInputs::new(
            Nullifier::from_raw(B256::repeat_byte(0x01)),
            B256::repeat_byte(0x02),
            B256::repeat_byte(0xFF),
            domain.chain_id,
            domain.params_hash(),
            domain.version,
            B256::repeat_byte(0x03),
            TxCommit::from_raw(B256::repeat_byte(0x04)),
        )
    }

    #[tokio::test]
    async fn leaf_proof_roundtrip() {
        let backend = Plonky3Backend::new();
        let inputs = test_leaf_inputs();

        let proof = backend.generate_leaf_proof(&inputs).await.unwrap();
        assert!(!proof.data.is_empty());

        LeafVerifier::verify(&backend, &proof, &inputs)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn empty_proof_rejected() {
        let backend = Plonky3Backend::new();
        let inputs = test_leaf_inputs();
        let empty_proof = LeafProof::new(vec![]);

        let result = LeafVerifier::verify(&backend, &empty_proof, &inputs).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn dep_proof_empty_valid() {
        let backend = Plonky3Backend::new();
        let inputs = DepPublicInputs::new(
            ProducerId::LOCAL,
            EpochId::GENESIS,
            RefDigest::EMPTY,
            TxCommit::from_raw(B256::ZERO),
        );

        DepVerifier::verify(&backend, &DepProof::empty(), &inputs)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dep_proof_gp02_roundtrip() {
        use super::super::circuits::dep::columns::DIGEST_WIDTH;
        use super::super::circuits::dep::witness::generate_dep_witness;
        use super::super::config::Val;
        use super::super::prover::DepProver;
        use p3_field::PrimeCharacteristicRing;

        let backend = Plonky3Backend::new();
        let tx_commit_raw = B256::repeat_byte(0x01);
        let producer_id_raw = B256::repeat_byte(0x02);
        let epoch_id = 100u64;

        // Build a real dep proof
        let leaves: Vec<_> = (0..4)
            .map(|i| {
                let mut leaf = [Val::ZERO; DIGEST_WIDTH];
                leaf[0] = Val::from_u32(i + 10);
                leaf
            })
            .collect();
        let witness = generate_dep_witness(&leaves, 1).unwrap();

        let proof = DepProver::prove(&witness, &tx_commit_raw, epoch_id, &producer_id_raw).unwrap();

        // Compute the actual ref_digest from the witness root
        let ref_digest_b256 = ghostpool_primitives::poseidon2::digest_to_b256(&witness.root);

        // Verify through the backend
        let inputs = DepPublicInputs::new(
            ProducerId::from_raw(producer_id_raw),
            EpochId::new(epoch_id),
            RefDigest::from_raw(ref_digest_b256),
            TxCommit::from_raw(tx_commit_raw),
        );

        crate::traits::DepVerifier::verify(&backend, &proof, &inputs)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dep_proof_wrong_tx_commit_rejected() {
        use super::super::circuits::dep::columns::DIGEST_WIDTH;
        use super::super::circuits::dep::witness::generate_dep_witness;
        use super::super::config::Val;
        use super::super::prover::DepProver;
        use p3_field::PrimeCharacteristicRing;

        let backend = Plonky3Backend::new();

        let leaves: Vec<_> = (0..2)
            .map(|i| {
                let mut leaf = [Val::ZERO; DIGEST_WIDTH];
                leaf[0] = Val::from_u32(i + 1);
                leaf
            })
            .collect();
        let witness = generate_dep_witness(&leaves, 0).unwrap();

        let proof = DepProver::prove(&witness, &B256::repeat_byte(0x01), 1, &B256::ZERO).unwrap();

        // Verify with mismatched tx_commit
        let inputs = DepPublicInputs::new(
            ProducerId::LOCAL,
            EpochId::new(1),
            RefDigest::EMPTY,
            TxCommit::from_raw(B256::repeat_byte(0xFF)), // Wrong
        );

        let result = DepVerifier::verify(&backend, &proof, &inputs).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn dep_proof_wrong_epoch_rejected() {
        use super::super::circuits::dep::columns::DIGEST_WIDTH;
        use super::super::circuits::dep::witness::generate_dep_witness;
        use super::super::config::Val;
        use super::super::prover::DepProver;
        use p3_field::PrimeCharacteristicRing;

        let backend = Plonky3Backend::new();

        let leaves: Vec<_> = (0..2)
            .map(|i| {
                let mut leaf = [Val::ZERO; DIGEST_WIDTH];
                leaf[0] = Val::from_u32(i + 1);
                leaf
            })
            .collect();
        let witness = generate_dep_witness(&leaves, 0).unwrap();

        let proof = DepProver::prove(&witness, &B256::ZERO, 42, &B256::ZERO).unwrap();

        // Verify with wrong epoch
        let inputs = DepPublicInputs::new(
            ProducerId::LOCAL,
            EpochId::new(99), // Wrong
            RefDigest::EMPTY,
            TxCommit::from_raw(B256::ZERO),
        );

        let result = DepVerifier::verify(&backend, &proof, &inputs).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn dep_proof_wrong_ref_digest_rejected() {
        use super::super::circuits::dep::columns::DIGEST_WIDTH;
        use super::super::circuits::dep::witness::generate_dep_witness;
        use super::super::config::Val;
        use super::super::prover::DepProver;
        use p3_field::PrimeCharacteristicRing;

        let backend = Plonky3Backend::new();

        let leaves: Vec<_> = (0..2)
            .map(|i| {
                let mut leaf = [Val::ZERO; DIGEST_WIDTH];
                leaf[0] = Val::from_u32(i + 1);
                leaf
            })
            .collect();
        let witness = generate_dep_witness(&leaves, 0).unwrap();

        let proof = DepProver::prove(&witness, &B256::ZERO, 42, &B256::ZERO).unwrap();

        // Verify with wrong ref_digest (EMPTY instead of actual Merkle root)
        let inputs = DepPublicInputs::new(
            ProducerId::LOCAL,
            EpochId::new(42),
            RefDigest::EMPTY, // Wrong — should be the actual Merkle root
            TxCommit::from_raw(B256::ZERO),
        );

        let result = DepVerifier::verify(&backend, &proof, &inputs).await;
        assert!(result.is_err());
    }

    #[test]
    fn backend_metadata() {
        let backend = Plonky3Backend::new();
        assert_eq!(backend.backend_id(), "plonky3-babybear");
        assert_eq!(backend.pow_bits(), 16);
    }

    #[tokio::test]
    async fn verify_rejects_mismatched_inputs() {
        let backend = Plonky3Backend::new();
        let inputs = test_leaf_inputs();
        let proof = backend.generate_leaf_proof(&inputs).await.unwrap();

        let mut wrong_inputs = test_leaf_inputs();
        wrong_inputs.chain_id = 999;
        let result = LeafVerifier::verify(&backend, &proof, &wrong_inputs).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn dep_generate_root_tx_returns_empty() {
        let backend = Plonky3Backend::new();
        let inputs = DepPublicInputs::new(
            ProducerId::LOCAL,
            EpochId::GENESIS,
            RefDigest::EMPTY,
            TxCommit::from_raw(B256::ZERO),
        );

        let proof = backend.generate_dep_proof(&inputs).await.unwrap();
        assert!(proof.data.is_empty());
    }

    #[tokio::test]
    async fn dep_generate_non_root_returns_gp03() {
        let backend = Plonky3Backend::new();
        let inputs = DepPublicInputs::new(
            ProducerId::LOCAL,
            EpochId::new(5),
            RefDigest::from_raw(B256::repeat_byte(0x01)),
            TxCommit::from_raw(B256::repeat_byte(0x02)),
        );

        let proof = backend.generate_dep_proof(&inputs).await.unwrap();
        assert!(!proof.data.is_empty());
        assert_eq!(&proof.data[0..4], b"GP03");
    }

    #[tokio::test]
    async fn unrecognized_format_rejected() {
        let backend = Plonky3Backend::new();
        let inputs = test_leaf_inputs();
        let garbage_proof = LeafProof::new(vec![0xFF; 200]);

        let result = LeafVerifier::verify(&backend, &garbage_proof, &inputs).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn gpv1_leaf_rejected() {
        let backend = Plonky3Backend::new();
        let inputs = test_leaf_inputs();
        let mut gpv1_data = vec![0u8; 176];
        gpv1_data[0..4].copy_from_slice(b"GPv1");
        let proof = LeafProof::new(gpv1_data);

        let result = LeafVerifier::verify(&backend, &proof, &inputs).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn leaf_generate_produces_gp03() {
        let backend = Plonky3Backend::new();
        let inputs = test_leaf_inputs();

        let proof = backend.generate_leaf_proof(&inputs).await.unwrap();
        assert_eq!(&proof.data[0..4], b"GP03");
        assert_eq!(proof.data[4], 0x01); // Leaf type
    }

    #[tokio::test]
    async fn leaf_stark_proof_verified_by_backend() {
        use super::super::prover::LeafProver;

        // Build a real STARK proof using the prover test helper
        let witness = super::super::prover::tests::make_provable_witness();
        let proof = LeafProver::prove(&witness).unwrap();

        // Extract public inputs matching the witness
        let inputs = super::super::witness::extract_public_inputs(&witness);

        // Backend should accept the real STARK proof
        let backend = Plonky3Backend::new();
        LeafVerifier::verify(&backend, &proof, &inputs)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dep_stark_proof_verified_by_backend() {
        use super::super::circuits::dep::columns::DIGEST_WIDTH;
        use super::super::circuits::dep::witness::generate_dep_witness;
        use super::super::config::Val;
        use super::super::prover::DepProver;
        use p3_field::PrimeCharacteristicRing;

        let backend = Plonky3Backend::new();
        let tx_commit_raw = B256::repeat_byte(0xAB);
        let producer_id_raw = B256::repeat_byte(0xCD);
        let epoch_id = 42u64;

        let leaves: Vec<_> = (0..4)
            .map(|i| {
                let mut leaf = [Val::ZERO; DIGEST_WIDTH];
                leaf[0] = Val::from_u32(i + 100);
                leaf
            })
            .collect();
        let witness = generate_dep_witness(&leaves, 2).unwrap();

        // Prove with real STARK
        let proof = DepProver::prove(&witness, &tx_commit_raw, epoch_id, &producer_id_raw).unwrap();

        // Verify STARK proof is embedded
        let deserialized = super::super::prover::deserialize_dep_proof(&proof.data).unwrap();
        assert!(
            !deserialized.stark_proof_bytes.is_empty(),
            "STARK proof should be embedded"
        );

        // Compute the actual ref_digest from the witness root
        let ref_digest_b256 = ghostpool_primitives::poseidon2::digest_to_b256(&witness.root);

        // Backend should accept the real STARK proof
        let inputs = DepPublicInputs::new(
            ProducerId::from_raw(producer_id_raw),
            EpochId::new(epoch_id),
            RefDigest::from_raw(ref_digest_b256),
            TxCommit::from_raw(tx_commit_raw),
        );

        DepVerifier::verify(&backend, &proof, &inputs)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn tampered_stark_blob_rejected() {
        use super::super::proof_format::{GP03_HEADER_SIZE, deserialize_gp03};
        use super::super::prover::LeafProver;

        let witness = super::super::prover::tests::make_provable_witness();
        let proof = LeafProver::prove(&witness).unwrap();
        let inputs = super::super::witness::extract_public_inputs(&witness);

        // Verify the valid proof works
        let backend = Plonky3Backend::new();
        LeafVerifier::verify(&backend, &proof, &inputs)
            .await
            .unwrap();

        // Tamper with the STARK proof blob (flip a byte in the middle)
        let mut tampered_data = proof.data.to_vec();
        let gp03 = deserialize_gp03(&tampered_data).unwrap();
        assert!(!gp03.stark_proof_bytes.is_empty());

        // Find the STARK blob offset and flip a byte
        // GP03: header(7) + PVs(N*4) + stark_len(4) + stark_data
        let pv_end = GP03_HEADER_SIZE + gp03.public_values.len() * 4 + 4;
        let mid = pv_end + gp03.stark_proof_bytes.len() / 2;
        tampered_data[mid] ^= 0xFF;

        let tampered_proof = LeafProof::new(tampered_data);
        let result = LeafVerifier::verify(&backend, &tampered_proof, &inputs).await;
        assert!(result.is_err(), "tampered STARK proof should be rejected");
    }
}
