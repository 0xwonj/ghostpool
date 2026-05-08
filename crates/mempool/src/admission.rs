//! Admission pipeline.
//!
//! Checks are ordered from cheap deterministic rejection to expensive proof
//! verification.

use std::sync::Arc;

use ghostpool_chain::ChainProvider;
use ghostpool_primitives::{
    DomainBinding, PROTOCOL_VERSION, TxEnvelope, compute_ciphertext_commit, compute_meta_commit,
    compute_tx_commit,
};
use ghostpool_proof::{LeafPublicInputs, LeafVerifier};

use crate::config::PoolConfig;
use crate::error::{Error, Result};
use crate::traits::NullifierChecker;

/// Runs admission checks in cheapest-first order.
pub struct AdmissionPipeline {
    domain: DomainBinding,
    config: PoolConfig,
    chain: Arc<dyn ChainProvider>,
    leaf_verifier: Arc<dyn LeafVerifier>,
}

impl AdmissionPipeline {
    /// Create a new admission pipeline.
    pub fn new(
        domain: DomainBinding,
        config: PoolConfig,
        chain: Arc<dyn ChainProvider>,
        leaf_verifier: Arc<dyn LeafVerifier>,
    ) -> Self {
        Self {
            domain,
            config,
            chain,
            leaf_verifier,
        }
    }

    /// Run all admission checks in order.
    pub async fn process(
        &self,
        envelope: &TxEnvelope,
        checker: &impl NullifierChecker,
    ) -> Result<()> {
        self.check_size(envelope)?;
        self.check_domain(envelope)?;
        self.check_ciphertext_commitment(envelope)?;
        self.check_tx_commitment(envelope)?;
        Self::check_nullifier(envelope, checker)?;
        self.check_freshness(envelope)?;
        self.verify_leaf(envelope).await?;

        Ok(())
    }

    fn check_size(&self, envelope: &TxEnvelope) -> Result<()> {
        let size = envelope.size();
        if size > self.config.max_envelope_size {
            return Err(Error::EnvelopeTooLarge {
                size,
                max: self.config.max_envelope_size,
            });
        }
        Ok(())
    }

    fn check_domain(&self, envelope: &TxEnvelope) -> Result<()> {
        if envelope.version() != self.domain.version {
            return Err(Error::VersionMismatch {
                expected: PROTOCOL_VERSION,
                got: envelope.version(),
            });
        }

        let envelope_chain = envelope.chain_id();
        if envelope_chain != 0 && envelope_chain != self.domain.chain_id {
            return Err(Error::InvalidDomainBinding {
                expected_chain: self.domain.chain_id,
                got_chain: envelope_chain,
            });
        }

        Ok(())
    }

    fn check_ciphertext_commitment(&self, envelope: &TxEnvelope) -> Result<()> {
        let expected = compute_ciphertext_commit(&self.domain, envelope.ciphertext());
        let got = envelope.ciphertext_commitment();
        if expected != got {
            return Err(Error::InvalidCiphertextCommitment { expected, got });
        }
        Ok(())
    }

    fn check_tx_commitment(&self, envelope: &TxEnvelope) -> Result<()> {
        let meta_commitment = compute_meta_commit(&self.domain, envelope.public_meta());
        let expected = compute_tx_commit(
            &self.domain,
            &envelope.ciphertext_commitment(),
            &envelope.nullifier(),
            &meta_commitment,
            &envelope.anchor_block_hash(),
        );
        let got = envelope.tx_commit();
        if expected != got {
            return Err(Error::InvalidTxCommitment { expected, got });
        }
        Ok(())
    }

    fn check_nullifier(envelope: &TxEnvelope, checker: &impl NullifierChecker) -> Result<()> {
        let nullifier = envelope.nullifier();

        if checker.is_confirmed(&nullifier) {
            return Err(Error::NullifierUsed(nullifier));
        }

        Ok(())
    }

    fn check_freshness(&self, envelope: &TxEnvelope) -> Result<()> {
        let anchor = envelope.anchor_block_hash();
        let ok = self
            .chain
            .is_canonical_within_window(anchor, self.config.block_window)?;

        if !ok {
            return Err(Error::StaleLeafAnchor {
                anchor,
                current_height: self.chain.current_height(),
                window: self.config.block_window,
            });
        }

        Ok(())
    }

    async fn verify_leaf(&self, envelope: &TxEnvelope) -> Result<()> {
        let inputs = LeafPublicInputs::new(
            envelope.nullifier(),
            envelope.ciphertext_commitment(),
            envelope.anchor_block_hash(),
            self.domain.chain_id,
            self.domain.params_hash(),
            self.domain.version,
            compute_meta_commit(&self.domain, envelope.public_meta()),
            envelope.tx_commit(),
        );

        self.leaf_verifier
            .verify(envelope.leaf_proof(), &inputs)
            .await
            .map_err(Error::ProofVerification)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};
    use ghostpool_chain::{BlockInfo, MockChainProvider};
    use ghostpool_primitives::*;
    use ghostpool_proof::StubBackend;

    struct TestChecker {
        confirmed: std::collections::HashSet<Nullifier>,
    }

    impl TestChecker {
        fn new() -> Self {
            Self {
                confirmed: std::collections::HashSet::new(),
            }
        }

        fn add_confirmed(&mut self, n: Nullifier) {
            self.confirmed.insert(n);
        }
    }

    impl NullifierChecker for TestChecker {
        fn contains(&self, _nullifier: &Nullifier) -> bool {
            false
        }

        fn is_confirmed(&self, nullifier: &Nullifier) -> bool {
            self.confirmed.contains(nullifier)
        }
    }

    fn test_domain() -> DomainBinding {
        DomainBinding::local()
    }

    fn test_config() -> PoolConfig {
        PoolConfig::default()
    }

    fn mock_chain(anchor: B256) -> Arc<dyn ChainProvider> {
        let chain = MockChainProvider::new(100);
        chain.add_block(BlockInfo::new(100, anchor, B256::ZERO, B256::ZERO, 1_000));
        chain
    }

    fn make_valid_envelope(domain: &DomainBinding, anchor: B256) -> TxEnvelope {
        let ciphertext = vec![1, 2, 3, 4];
        let nullifier = Nullifier::from_raw(B256::repeat_byte(0x01));
        let meta = PublicMeta::new(21_000, U256::from(100), U256::from(2), PROTOCOL_VERSION);

        let ciphertext_commitment = compute_ciphertext_commit(domain, &ciphertext);
        let meta_commitment = compute_meta_commit(domain, &meta);
        let tx_commit = compute_tx_commit(
            domain,
            &ciphertext_commitment,
            &nullifier,
            &meta_commitment,
            &anchor,
        );

        let inputs = LeafPublicInputs::new(
            nullifier,
            ciphertext_commitment,
            anchor,
            domain.chain_id,
            domain.params_hash(),
            domain.version,
            meta_commitment,
            tx_commit,
        );

        let leaf_proof = StubBackend::make_leaf_proof(&inputs);

        TxEnvelopeBuilder::new()
            .ciphertext(ciphertext)
            .ciphertext_commitment(ciphertext_commitment)
            .nullifier(nullifier)
            .leaf_proof(leaf_proof)
            .public_meta(meta)
            .tx_commit(tx_commit)
            .anchor_block_hash(anchor)
            .chain_id(domain.chain_id)
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn valid_envelope_passes() {
        let domain = test_domain();
        let anchor = B256::repeat_byte(0xFF);
        let pipeline = AdmissionPipeline::new(
            domain.clone(),
            test_config(),
            mock_chain(anchor),
            Arc::new(StubBackend::new()),
        );
        let checker = TestChecker::new();
        let envelope = make_valid_envelope(&domain, anchor);

        pipeline.process(&envelope, &checker).await.unwrap();
    }

    #[tokio::test]
    async fn oversized_envelope_rejected() {
        let domain = test_domain();
        let anchor = B256::repeat_byte(0xFF);
        let config = PoolConfig {
            max_envelope_size: 10,
            ..Default::default()
        };
        let pipeline = AdmissionPipeline::new(
            domain.clone(),
            config,
            mock_chain(anchor),
            Arc::new(StubBackend::new()),
        );
        let checker = TestChecker::new();
        let envelope = make_valid_envelope(&domain, anchor);

        let err = pipeline.process(&envelope, &checker).await.unwrap_err();
        assert!(matches!(err, Error::EnvelopeTooLarge { .. }));
    }

    #[tokio::test]
    async fn wrong_version_rejected() {
        let domain = test_domain();
        let anchor = B256::repeat_byte(0xFF);
        let pipeline = AdmissionPipeline::new(
            domain.clone(),
            test_config(),
            mock_chain(anchor),
            Arc::new(StubBackend::new()),
        );
        let checker = TestChecker::new();

        let mut envelope = make_valid_envelope(&domain, anchor);
        envelope.set_version(99);

        let err = pipeline.process(&envelope, &checker).await.unwrap_err();
        assert!(matches!(err, Error::VersionMismatch { .. }));
    }

    #[tokio::test]
    async fn wrong_chain_id_rejected() {
        let domain = test_domain();
        let anchor = B256::repeat_byte(0xFF);
        let pipeline = AdmissionPipeline::new(
            domain.clone(),
            test_config(),
            mock_chain(anchor),
            Arc::new(StubBackend::new()),
        );
        let checker = TestChecker::new();
        let mut envelope = make_valid_envelope(&domain, anchor);

        let other_domain = DomainBinding::new(999);
        let meta_commitment = compute_meta_commit(&other_domain, envelope.public_meta());
        let tx_commit = compute_tx_commit(
            &other_domain,
            &envelope.ciphertext_commitment(),
            &envelope.nullifier(),
            &meta_commitment,
            &envelope.anchor_block_hash(),
        );
        envelope = TxEnvelope::new(
            envelope.ciphertext().clone(),
            envelope.ciphertext_commitment(),
            envelope.nullifier(),
            envelope.leaf_proof().clone(),
            envelope.public_meta().clone(),
            tx_commit,
            envelope.anchor_block_hash(),
            999,
        );

        let err = pipeline.process(&envelope, &checker).await.unwrap_err();
        assert!(matches!(err, Error::InvalidDomainBinding { .. }));
    }

    #[tokio::test]
    async fn confirmed_nullifier_rejected() {
        let domain = test_domain();
        let anchor = B256::repeat_byte(0xFF);
        let pipeline = AdmissionPipeline::new(
            domain.clone(),
            test_config(),
            mock_chain(anchor),
            Arc::new(StubBackend::new()),
        );
        let envelope = make_valid_envelope(&domain, anchor);

        let mut checker = TestChecker::new();
        checker.add_confirmed(envelope.nullifier());

        let err = pipeline.process(&envelope, &checker).await.unwrap_err();
        assert!(matches!(err, Error::NullifierUsed(_)));
    }

    #[tokio::test]
    async fn unknown_anchor_rejected() {
        let domain = test_domain();
        let known_anchor = B256::repeat_byte(0xAA);
        let stale_anchor = B256::repeat_byte(0xBB);
        let pipeline = AdmissionPipeline::new(
            domain.clone(),
            test_config(),
            mock_chain(known_anchor),
            Arc::new(StubBackend::new()),
        );
        let checker = TestChecker::new();
        let envelope = make_valid_envelope(&domain, stale_anchor);

        let err = pipeline.process(&envelope, &checker).await.unwrap_err();
        assert!(matches!(err, Error::StaleLeafAnchor { .. }));
    }

    #[tokio::test]
    async fn invalid_ciphertext_commitment_rejected() {
        let domain = test_domain();
        let anchor = B256::repeat_byte(0xFF);
        let pipeline = AdmissionPipeline::new(
            domain.clone(),
            test_config(),
            mock_chain(anchor),
            Arc::new(StubBackend::new()),
        );
        let checker = TestChecker::new();

        let mut envelope = make_valid_envelope(&domain, anchor);
        envelope.set_ciphertext_commitment(B256::repeat_byte(0x11));

        let err = pipeline.process(&envelope, &checker).await.unwrap_err();
        assert!(matches!(err, Error::InvalidCiphertextCommitment { .. }));
    }

    #[tokio::test]
    async fn invalid_leaf_proof_rejected() {
        let domain = test_domain();
        let anchor = B256::repeat_byte(0xFF);
        let pipeline = AdmissionPipeline::new(
            domain.clone(),
            test_config(),
            mock_chain(anchor),
            Arc::new(StubBackend::new()),
        );
        let checker = TestChecker::new();

        let mut envelope = make_valid_envelope(&domain, anchor);
        envelope.set_leaf_proof(LeafProof::new(vec![0xDE; 32]));

        let err = pipeline.process(&envelope, &checker).await.unwrap_err();
        assert!(matches!(err, Error::ProofVerification(_)));
    }
}
