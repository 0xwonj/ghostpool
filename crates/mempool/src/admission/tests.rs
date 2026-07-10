use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use alloy_primitives::{B256, U256};
use ghostpool_chain::{BlockId, BlockInfo, ChainAnchorProvider, MockChainProvider};
use ghostpool_commitments::{
    CiphertextCommitmentInput, CommitmentSuite, Keccak256WireV1, TxCommitInput,
    default_protocol_hash,
};
use ghostpool_primitives::*;
use ghostpool_proof_types::{ProofBackendManifest, ProofMode};
use ghostpool_verifier::{LeafVerifier, ProofReport, VerifyError, VerifyResult};
use ghostpool_verifier_backends::{InsecureFixtureVerifier, fixtures};

use crate::config::PoolConfig;
use crate::error::Error;
use crate::traits::NullifierChecker;

use super::*;

struct TestChecker {
    confirmed: HashSet<NullifierIndex>,
    pending: HashMap<NullifierIndex, PublicMeta>,
    full: bool,
}

impl TestChecker {
    fn new() -> Self {
        Self {
            confirmed: HashSet::new(),
            pending: HashMap::new(),
            full: false,
        }
    }

    fn add_confirmed(&mut self, n: NullifierIndex) {
        self.confirmed.insert(n);
    }

    fn add_pending(&mut self, n: NullifierIndex, meta: PublicMeta) {
        self.pending.insert(n, meta);
    }

    fn set_full(&mut self, full: bool) {
        self.full = full;
    }
}

impl NullifierChecker for TestChecker {
    fn contains(&self, nullifier: &NullifierIndex) -> bool {
        self.pending.contains_key(nullifier)
    }

    fn is_confirmed(&self, nullifier: &NullifierIndex) -> bool {
        self.confirmed.contains(nullifier)
    }

    fn pending_public_meta(&self, nullifier: &NullifierIndex) -> Option<PublicMeta> {
        self.pending.get(nullifier).cloned()
    }

    fn is_full(&self) -> bool {
        self.full
    }
}

struct MismatchedHashChain {
    requested_hash: B256,
    returned_block: BlockInfo,
}

impl ChainAnchorProvider for MismatchedHashChain {
    fn current_height(&self) -> u64 {
        100
    }

    fn block_info(&self, id: BlockId) -> ghostpool_chain::Result<Option<BlockInfo>> {
        match id {
            BlockId::Hash(hash) if hash == self.requested_hash => {
                Ok(Some(self.returned_block.clone()))
            }
            _ => Ok(None),
        }
    }

    fn finalized_height(&self) -> ghostpool_chain::Result<Option<u64>> {
        Ok(None)
    }
}

#[derive(Default)]
struct CountingVerifier {
    calls: AtomicUsize,
}

impl CountingVerifier {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

struct BadReportVerifier;

#[async_trait::async_trait]
impl LeafVerifier for BadReportVerifier {
    fn manifest(&self) -> &ProofBackendManifest {
        static MANIFEST: std::sync::OnceLock<ProofBackendManifest> = std::sync::OnceLock::new();
        MANIFEST.get_or_init(ProofBackendManifest::insecure_fixture)
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        let mut report =
            ProofReport::new(self.manifest(), proof, inputs, std::time::Duration::ZERO)?;
        report.public_input_hash = B256::repeat_byte(0xEE);
        Ok(report)
    }
}

#[async_trait::async_trait]
impl LeafVerifier for CountingVerifier {
    fn manifest(&self) -> &ProofBackendManifest {
        static MANIFEST: std::sync::OnceLock<ProofBackendManifest> = std::sync::OnceLock::new();
        MANIFEST.get_or_init(ProofBackendManifest::insecure_fixture)
    }

    async fn verify(
        &self,
        proof: &LeafProof,
        inputs: &LeafPublicInputs,
    ) -> VerifyResult<ProofReport> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(ProofReport::new(
            self.manifest(),
            proof,
            inputs,
            std::time::Duration::ZERO,
        )?)
    }
}

fn test_domain() -> DomainBinding {
    DomainBinding::local()
}

fn test_config() -> PoolConfig {
    PoolConfig::default().with_insecure_test_backends()
}

fn production_sp1_manifest(domain: &DomainBinding) -> ProofBackendManifest {
    // Synthetic artifact hashes exercise admission policy shape only. They are
    // not evidence of a generated SP1 proof.
    let manifest = ghostpool_verifier_backends::sp1_production_admission_manifest_for_domain(
        ProofMode::Sp1Plonk,
        B256::repeat_byte(0x11),
        B256::repeat_byte(0x22),
        domain.fork_ruleset_id.clone(),
        domain.admission_domain_id,
        EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1(),
    )
    .unwrap();
    ghostpool_verifier_backends::Sp1Verifier::from_manifest(manifest.clone()).unwrap();
    manifest
}

fn mock_chain(anchor: B256) -> Arc<dyn ChainAnchorProvider> {
    let chain = MockChainProvider::new(100);
    chain.add_block(BlockInfo::new(
        100,
        anchor,
        B256::ZERO,
        B256::ZERO,
        1_000,
        U256::from(10),
    ));
    chain
}

fn make_valid_envelope(domain: &DomainBinding, anchor: B256) -> TxEnvelope {
    make_valid_envelope_with_chain_anchor(
        domain,
        ChainAnchor::new(anchor, 100, B256::ZERO, U256::from(10)),
    )
}

fn make_valid_envelope_with_chain_anchor(
    domain: &DomainBinding,
    chain_anchor: ChainAnchor,
) -> TxEnvelope {
    make_valid_envelope_with_meta(
        domain,
        chain_anchor,
        PublicMeta::new(21_000, U256::from(100), U256::from(2)),
    )
}

fn make_valid_envelope_with_meta(
    domain: &DomainBinding,
    chain_anchor: ChainAnchor,
    meta: PublicMeta,
) -> TxEnvelope {
    let protocol_hash = InsecureFixtureVerifier::new().protocol_hash().unwrap();
    make_valid_envelope_with_meta_and_protocol_hash(domain, chain_anchor, meta, protocol_hash)
}

fn make_valid_envelope_with_meta_and_protocol_hash(
    domain: &DomainBinding,
    chain_anchor: ChainAnchor,
    meta: PublicMeta,
    protocol_hash: ProtocolHash,
) -> TxEnvelope {
    let ciphertext = vec![1, 2, 3, 4];
    let payload = vec![0x02, 0xAA, 0xBB];
    let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x01));
    let encryption_header =
        EncryptionHeader::new(1, B256::repeat_byte(0xA1), vec![0x01], vec![0x02, 0x03]);
    let suite = Keccak256WireV1;
    let payload_commitment = suite.payload_commitment(domain.chain_id, domain.version, &payload);
    let meta_commitment = suite.public_meta_commitment(&meta);
    let ciphertext_commitment = suite.ciphertext_commitment(CiphertextCommitmentInput {
        chain_id: domain.chain_id,
        protocol_version: domain.version,
        encryption_header: &encryption_header,
        anchor: &chain_anchor,
        public_meta_commitment: meta_commitment,
        nullifier,
        payload_commitment,
        ciphertext: &ciphertext,
    });
    let tx_commit = suite.tx_commit(TxCommitInput {
        chain_id: domain.chain_id,
        protocol_version: domain.version,
        protocol_hash,
        payload_commitment,
        ciphertext_commitment,
        nullifier,
        public_meta_commitment: meta_commitment,
        anchor: &chain_anchor,
    });

    let inputs = LeafPublicInputs::new(
        nullifier,
        payload_commitment,
        ciphertext_commitment,
        meta_commitment,
        tx_commit,
        chain_anchor,
        domain.chain_id,
        protocol_hash,
        domain.version,
    );

    let leaf_proof = if protocol_hash == InsecureFixtureVerifier::new().protocol_hash().unwrap() {
        fixtures::make_insecure_leaf_proof(&inputs)
    } else {
        LeafProof::new(vec![0x51, 0x50, 0x31])
    };

    TxEnvelopeBuilder::new()
        .ciphertext(ciphertext)
        .encryption_header(encryption_header)
        .payload_commitment(payload_commitment)
        .ciphertext_commitment(ciphertext_commitment)
        .nullifier(nullifier)
        .leaf_proof(leaf_proof)
        .public_meta(meta)
        .tx_commit(tx_commit)
        .anchor(chain_anchor)
        .chain_id(domain.chain_id)
        .protocol_version(domain.version)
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
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope(&domain, anchor);

    pipeline.process(&envelope, &checker).await.unwrap();
}

#[tokio::test]
async fn production_sp1_admission_uses_real_verifier_and_rejects_invalid_proof() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let manifest = production_sp1_manifest(&domain);
    let protocol_hash = manifest.protocol_hash().unwrap();
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        PoolConfig::default(),
        mock_chain(anchor),
        Arc::new(ghostpool_verifier_backends::Sp1Verifier::from_manifest(manifest).unwrap()),
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope_with_meta_and_protocol_hash(
        &domain,
        ChainAnchor::new(anchor, 100, B256::ZERO, U256::from(10)),
        PublicMeta::new(21_000, U256::from(100), U256::from(2)),
        protocol_hash,
    );

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(
        err,
        Error::ProofVerification(VerifyError::MalformedProof(_))
    ));
}

#[test]
fn invalid_pool_config_rejected_at_construction() {
    let domain = test_domain();
    let config = PoolConfig {
        block_window: 0,
        ..test_config()
    };
    let result = AdmissionPipeline::new(
        domain,
        config,
        mock_chain(B256::repeat_byte(0xFF)),
        Arc::new(InsecureFixtureVerifier::new()),
    );

    assert!(matches!(result, Err(Error::InvalidConfig(_))));
}

#[test]
fn manifest_domain_mismatch_rejected_at_construction() {
    let mut domain = test_domain();
    domain.admission_domain_id = AdmissionDomainId::from_raw(B256::repeat_byte(0x99));
    let result = AdmissionPipeline::new(
        domain,
        test_config(),
        mock_chain(B256::repeat_byte(0xFF)),
        Arc::new(InsecureFixtureVerifier::new()),
    );

    assert!(matches!(result, Err(Error::InvalidConfig(_))));
}

#[tokio::test]
async fn oversized_envelope_rejected() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let config = PoolConfig {
        max_envelope_size: 10,
        ..Default::default()
    }
    .with_insecure_test_backends();
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        config,
        mock_chain(anchor),
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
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
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let checker = TestChecker::new();

    let mut envelope = make_valid_envelope(&domain, anchor);
    envelope.set_protocol_version(99);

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
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let checker = TestChecker::new();
    let mut envelope = make_valid_envelope(&domain, anchor);
    envelope.set_chain_id(999);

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
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let envelope = make_valid_envelope(&domain, anchor);

    let mut checker = TestChecker::new();
    checker.add_confirmed(envelope.nullifier());

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(err, Error::NullifierUsed(_)));
}

#[tokio::test]
async fn insufficient_replacement_bump_rejected_before_proof_verification() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let verifier = Arc::new(CountingVerifier::default());
    let leaf_verifier: Arc<dyn LeafVerifier> = verifier.clone();
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        leaf_verifier,
    )
    .unwrap();
    let mut checker = TestChecker::new();
    let mut envelope = make_valid_envelope(&domain, anchor);
    envelope.set_leaf_proof(LeafProof::new(vec![0xDE; 32]));
    checker.add_pending(
        envelope.nullifier(),
        PublicMeta::new(21_000, U256::from(100), U256::from(10)),
    );

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();

    assert!(matches!(err, Error::ReplacementRejected { .. }));
    assert_eq!(verifier.calls(), 0);
}

#[tokio::test]
async fn full_pool_rejects_new_nullifier_before_proof_verification() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let verifier = Arc::new(CountingVerifier::default());
    let leaf_verifier: Arc<dyn LeafVerifier> = verifier.clone();
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        leaf_verifier,
    )
    .unwrap();
    let mut checker = TestChecker::new();
    checker.set_full(true);
    let envelope = make_valid_envelope(&domain, anchor);

    // A new nullifier into a full pool is rejected before any proof work.
    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(err, Error::PoolFull { .. }));
    assert_eq!(verifier.calls(), 0);
}

#[tokio::test]
async fn full_pool_still_admits_replacement_of_pending_nullifier() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let mut checker = TestChecker::new();
    checker.set_full(true);
    let envelope = make_valid_envelope_with_meta(
        &domain,
        ChainAnchor::new(anchor, 100, B256::ZERO, U256::from(10)),
        PublicMeta::new(21_000, U256::from(200), U256::from(20)),
    );
    // Existing pending entry with a lower fee: the new one is a valid bump, so a
    // full pool must not reject it (replacements do not grow occupancy).
    checker.add_pending(
        envelope.nullifier(),
        PublicMeta::new(21_000, U256::from(100), U256::from(10)),
    );

    pipeline.process(&envelope, &checker).await.unwrap();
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
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope(&domain, stale_anchor);

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(err, Error::StaleLeafAnchor { .. }));
}

#[tokio::test]
async fn noncanonical_hash_alias_rejected() {
    let domain = test_domain();
    let requested_anchor = B256::repeat_byte(0xAA);
    let canonical_hash = B256::repeat_byte(0xBB);
    let chain: Arc<dyn ChainAnchorProvider> = Arc::new(MismatchedHashChain {
        requested_hash: requested_anchor,
        returned_block: BlockInfo::new(
            100,
            canonical_hash,
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ),
    });
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        chain,
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope(&domain, requested_anchor);

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(err, Error::StaleLeafAnchor { .. }));
}

#[tokio::test]
async fn anchor_block_number_mismatch_rejected() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope_with_chain_anchor(
        &domain,
        ChainAnchor::new(anchor, 99, B256::ZERO, U256::from(10)),
    );

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(err, Error::InvalidAnchorBlockNumber { .. }));
}

#[tokio::test]
async fn anchor_state_root_mismatch_rejected() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope_with_chain_anchor(
        &domain,
        ChainAnchor::new(anchor, 100, B256::repeat_byte(0x11), U256::from(10)),
    );

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(err, Error::InvalidAnchorStateRoot { .. }));
}

#[tokio::test]
async fn anchor_base_fee_mismatch_rejected() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope_with_chain_anchor(
        &domain,
        ChainAnchor::new(anchor, 100, B256::ZERO, U256::from(11)),
    );

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(err, Error::InvalidAnchorBaseFee { .. }));
}

#[tokio::test]
async fn priority_fee_above_fee_cap_rejected_before_proof_verification() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let verifier = Arc::new(CountingVerifier::default());
    let leaf_verifier: Arc<dyn LeafVerifier> = verifier.clone();
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        leaf_verifier,
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope_with_meta(
        &domain,
        ChainAnchor::new(anchor, 100, B256::ZERO, U256::from(10)),
        PublicMeta::new(21_000, U256::from(1), U256::from(2)),
    );

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();

    assert!(matches!(err, Error::InvalidPublicFeeCaps { .. }));
    assert_eq!(verifier.calls(), 0);
}

#[tokio::test]
async fn fee_cap_below_anchor_base_fee_rejected_before_proof_verification() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let verifier = Arc::new(CountingVerifier::default());
    let leaf_verifier: Arc<dyn LeafVerifier> = verifier.clone();
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        leaf_verifier,
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope_with_meta(
        &domain,
        ChainAnchor::new(anchor, 100, B256::ZERO, U256::from(10)),
        PublicMeta::new(21_000, U256::from(9), U256::from(1)),
    );

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();

    assert!(matches!(err, Error::FeeCapBelowAnchorBaseFee { .. }));
    assert_eq!(verifier.calls(), 0);
}

#[tokio::test]
async fn public_gas_below_minimum_rejected_before_proof_verification() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let verifier = Arc::new(CountingVerifier::default());
    let leaf_verifier: Arc<dyn LeafVerifier> = verifier.clone();
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        leaf_verifier,
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope_with_meta(
        &domain,
        ChainAnchor::new(anchor, 100, B256::ZERO, U256::from(10)),
        PublicMeta::new(20_999, U256::from(100), U256::from(2)),
    );

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();

    assert!(matches!(err, Error::GasLimitBelowMinimum { .. }));
    assert_eq!(verifier.calls(), 0);
}

#[tokio::test]
async fn public_max_cost_overflow_rejected_before_proof_verification() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let verifier = Arc::new(CountingVerifier::default());
    let leaf_verifier: Arc<dyn LeafVerifier> = verifier.clone();
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        leaf_verifier,
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope_with_meta(
        &domain,
        ChainAnchor::new(anchor, 100, B256::ZERO, U256::from(10)),
        PublicMeta::new(u64::MAX, U256::MAX, U256::from(2)),
    );

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();

    assert!(matches!(err, Error::PublicMaxCostOverflow { .. }));
    assert_eq!(verifier.calls(), 0);
}

#[tokio::test]
async fn invalid_ciphertext_commitment_rejected() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let checker = TestChecker::new();

    let mut envelope = make_valid_envelope(&domain, anchor);
    envelope.set_ciphertext_commitment(CiphertextCommitment::from_raw(B256::repeat_byte(0x11)));

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(err, Error::InvalidCiphertextCommitment { .. }));
}

#[tokio::test]
async fn fixture_protocol_hash_tx_commit_rejected_before_proof_verification() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let verifier = Arc::new(CountingVerifier::default());
    let leaf_verifier: Arc<dyn LeafVerifier> = verifier.clone();
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        leaf_verifier,
    )
    .unwrap();
    let checker = TestChecker::new();

    let mut envelope = make_valid_envelope(&domain, anchor);
    let suite = Keccak256WireV1;
    let meta_commitment = suite.public_meta_commitment(envelope.public_meta());
    let anchor = envelope.anchor();
    let fixture_tx_commit = suite.tx_commit(TxCommitInput {
        chain_id: envelope.chain_id(),
        protocol_version: envelope.protocol_version(),
        protocol_hash: default_protocol_hash(),
        payload_commitment: envelope.payload_commitment(),
        ciphertext_commitment: envelope.ciphertext_commitment(),
        nullifier: envelope.nullifier(),
        public_meta_commitment: meta_commitment,
        anchor: &anchor,
    });
    envelope.set_tx_commit(fixture_tx_commit);

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();

    assert!(matches!(err, Error::InvalidTxCommitment { .. }));
    assert_eq!(verifier.calls(), 0);
}

#[tokio::test]
async fn invalid_leaf_proof_rejected() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        Arc::new(InsecureFixtureVerifier::new()),
    )
    .unwrap();
    let checker = TestChecker::new();

    let mut envelope = make_valid_envelope(&domain, anchor);
    envelope.set_leaf_proof(LeafProof::new(vec![0xDE; 32]));

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(err, Error::ProofVerification(_)));
}

#[tokio::test]
async fn inconsistent_proof_report_rejected() {
    let domain = test_domain();
    let anchor = B256::repeat_byte(0xFF);
    let pipeline = AdmissionPipeline::new(
        domain.clone(),
        test_config(),
        mock_chain(anchor),
        Arc::new(BadReportVerifier),
    )
    .unwrap();
    let checker = TestChecker::new();
    let envelope = make_valid_envelope(&domain, anchor);

    let err = pipeline.process(&envelope, &checker).await.unwrap_err();
    assert!(matches!(
        err,
        Error::ProofVerification(VerifyError::InternalVerifierError(_))
    ));
}
