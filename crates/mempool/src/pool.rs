//! Main pool struct combining admission + verified storage.
//!
//! # Lock Ordering
//!
//! When acquiring multiple locks: `confirmed` before `verified` (never reverse).
//!
//! # Atomic Ordering
//!
//! `current_height` uses `Release` (store) / `Acquire` (load) because
//! it publishes freshness information consumed by admission checks.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use ghostpool_chain::{BlockInfo, ChainAnchorProvider, ChainEvent, ReorgEvent};
use ghostpool_commitments::CommitmentSuite;
use ghostpool_opening::{
    DecryptionTranscript, LifecycleStamp, OpeningAdapter, OpeningState, open_and_authenticate,
};
use ghostpool_primitives::{
    ArtifactError, ConfirmedNullifierArtifact, DomainBinding, NullifierIndex, PublicMeta, TxCommit,
    TxEnvelope,
};
use ghostpool_verifier::LeafVerifier;
use parking_lot::RwLock;

use crate::admission::AdmissionPipeline;
use crate::config::PoolConfig;
use crate::confirmed::ConfirmedNullifierStore;
use crate::entry::{EncryptedInclusionCandidate, OpenedPayloadDiagnostic};
use crate::error::Result;
use crate::traits::{
    NullifierChecker, PoolStats, SubmitResult, TransactionOrigin, TransactionPool,
};
use crate::verified::{InsertOutcome, VerifiedPool};

/// Pool-side effects of applying one canonical chain event.
///
/// Surfaced so node logging and measurement harnesses can observe evictions
/// instead of inferring them from pool-size diffs.
#[derive(Debug, Clone, Default)]
pub struct ChainEventOutcome {
    /// Nullifiers of verified-pool entries evicted because their anchors left
    /// the freshness window.
    pub evicted: Vec<NullifierIndex>,
    /// Entries whose opening state moved to `ExpiredUnopened`.
    pub expired_unopened: usize,
}

/// Main pool instance combining admission and verified storage.
pub struct GhostPool {
    verified: VerifiedPool,
    confirmed: RwLock<ConfirmedNullifierStore>,
    admission: AdmissionPipeline,
    config: PoolConfig,
    current_height: AtomicU64,
    candidate_sequence: AtomicU64,
}

impl GhostPool {
    /// Create a new pool.
    pub fn new(
        config: PoolConfig,
        domain: DomainBinding,
        chain: Arc<dyn ChainAnchorProvider>,
        leaf_verifier: Arc<dyn LeafVerifier>,
    ) -> Result<Self> {
        let current_height = chain.current_height();
        let admission = AdmissionPipeline::new(
            domain,
            config.clone(),
            Arc::clone(&chain),
            Arc::clone(&leaf_verifier),
        )?;

        Ok(Self {
            verified: VerifiedPool::new(config.clone()),
            confirmed: RwLock::new(ConfirmedNullifierStore::default()),
            admission,
            config,
            current_height: AtomicU64::new(current_height),
            candidate_sequence: AtomicU64::new(0),
        })
    }

    /// Submit a transaction through the admission pipeline.
    pub async fn submit(
        &self,
        _origin: TransactionOrigin,
        envelope: TxEnvelope,
    ) -> Result<SubmitResult> {
        // Run admission checks (no DashMap guards held here)
        self.admission.process(&envelope, self).await?;
        self.finalize_admitted(envelope)
    }

    /// Finalize a proof-verified envelope with post-proof pool rechecks.
    fn finalize_admitted(&self, envelope: TxEnvelope) -> Result<SubmitResult> {
        let current_height = self.admission.recheck_freshness(&envelope)?;
        self.current_height.store(current_height, Ordering::Release);

        let nullifier = envelope.nullifier();
        let confirmed = self.confirmed.write();
        if confirmed.contains(&nullifier) {
            return Err(crate::Error::PostProofNullifierUsed(nullifier));
        }

        let admitted_at = LifecycleStamp::at_block(current_height);
        let candidate_sequence = self.candidate_sequence.fetch_add(1, Ordering::AcqRel);
        match self.verified.insert_or_replace_with_sequence(
            envelope,
            admitted_at,
            candidate_sequence,
        )? {
            InsertOutcome::Inserted => Ok(SubmitResult::Verified),
            InsertOutcome::Replaced { old_nullifier } => {
                Ok(SubmitResult::Replaced { old_nullifier })
            }
        }
    }

    /// Get a raw admitted envelope by nullifier for RPC/debugging.
    pub fn raw_envelope(&self, id: &NullifierIndex) -> Option<Arc<TxEnvelope>> {
        self.verified.raw_envelope(id)
    }

    /// Remove a raw admitted envelope by nullifier.
    pub fn remove_raw_envelope(&self, id: &NullifierIndex) -> Option<Arc<TxEnvelope>> {
        self.verified.remove_raw_envelope(id)
    }

    /// Remove entries whose anchors are outside the current chain window.
    pub fn remove_stale_candidates(&self) -> Result<usize> {
        let current_height = self.admission.chain().current_height();
        self.current_height.store(current_height, Ordering::Release);
        let min_height = current_height.saturating_sub(self.config.block_window);
        let mut removed = 0usize;
        for entry in self.verified.entries() {
            if entry.envelope().anchor_block_number() >= min_height {
                continue;
            }
            if self
                .verified
                .remove_entry_if_current(&entry.nullifier(), entry.tx_commit())
                .is_some()
            {
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// Apply a ciphertext opening transcript to the current pool entry.
    ///
    /// The opening adapter runs outside pool storage guards. The resulting state
    /// is written only if `(nullifier, tx_commit)` still identifies the current
    /// entry, so stale openings from replaced entries cannot mutate replacements.
    pub async fn apply_opening<A: OpeningAdapter + ?Sized>(
        &self,
        adapter: &A,
        nullifier: NullifierIndex,
        tx_commit: TxCommit,
        transcript: &DecryptionTranscript,
    ) -> Result<OpeningState> {
        let context = self.verified.opening_context(
            self.admission.commitment_suite(),
            &nullifier,
            tx_commit,
        )?;
        let opened_at = LifecycleStamp::at_block(self.current_height.load(Ordering::Acquire));
        let state = open_and_authenticate(
            adapter,
            self.admission.commitment_suite(),
            &context,
            transcript,
            opened_at,
        )
        .await;
        self.verified
            .apply_opening_state(&nullifier, tx_commit, state)
    }

    /// Return encrypted candidates eligible for local builder selection.
    pub fn encrypted_inclusion_candidates(&self) -> Result<Vec<EncryptedInclusionCandidate>> {
        let current_height = self.admission.chain().current_height();
        self.current_height.store(current_height, Ordering::Release);
        let now = LifecycleStamp::at_block(current_height);
        let confirmed = self.confirmed.read();
        let mut candidates = Vec::new();
        for entry in self.verified.entries() {
            if matches!(
                entry.opening_state(),
                ghostpool_opening::OpeningState::ExpiredUnopened { .. }
            ) {
                continue;
            }
            if confirmed.contains(&entry.nullifier()) {
                continue;
            }
            match self.recheck_anchor_for_candidate(entry.envelope(), current_height) {
                Ok(()) => {}
                Err(crate::Error::CandidateRevalidationRejected(_)) => continue,
                Err(err) => return Err(err),
            }
            match self.recheck_current_base_fee(entry.envelope(), current_height) {
                Ok(()) => {}
                Err(crate::Error::CandidateRevalidationRejected(_)) => continue,
                Err(err) => return Err(err),
            }

            match self.verified.encrypted_candidate_if_current(
                &entry.nullifier(),
                entry.tx_commit(),
                now,
            )? {
                Some(candidate) => candidates.push(candidate),
                None => continue,
            }
        }
        candidates.sort_by(|a, b| {
            a.candidate_sequence
                .cmp(&b.candidate_sequence)
                .then_with(|| a.nullifier.as_ref().cmp(b.nullifier.as_ref()))
        });
        Ok(candidates)
    }

    /// Return opened payload diagnostics after explicit opening-path revalidation.
    pub fn opened_payload_diagnostics(&self) -> Result<Vec<OpenedPayloadDiagnostic>> {
        let current_height = self.admission.chain().current_height();
        self.current_height.store(current_height, Ordering::Release);
        let now = LifecycleStamp::at_block(current_height);
        let mut ready = Vec::new();
        for entry in self.verified.entries() {
            let ghostpool_opening::OpeningState::OpenedValid { payload, .. } =
                entry.opening_state()
            else {
                continue;
            };

            if payload.payload_commitment != entry.envelope().payload_commitment() {
                continue;
            }
            let recomputed_payload = self.admission.commitment_suite().payload_commitment(
                entry.envelope().chain_id(),
                entry.envelope().protocol_version(),
                &payload.payload,
            );
            if recomputed_payload != entry.envelope().payload_commitment() {
                continue;
            }

            match self.recheck_anchor_for_candidate(entry.envelope(), current_height) {
                Ok(()) => {}
                Err(crate::Error::CandidateRevalidationRejected(_)) => continue,
                Err(err) => return Err(err),
            }
            match self.recheck_current_base_fee(entry.envelope(), current_height) {
                Ok(()) => {}
                Err(crate::Error::CandidateRevalidationRejected(_)) => continue,
                Err(err) => return Err(err),
            }

            let confirmed = self.confirmed.write();
            if confirmed.contains(&entry.nullifier()) {
                drop(confirmed);
                continue;
            }
            match self.verified.opened_payload_diagnostic_if_current(
                &entry.nullifier(),
                entry.tx_commit(),
                now,
            ) {
                Ok(Some(payload)) => ready.push(payload),
                Ok(None)
                | Err(crate::Error::StaleOpening { .. })
                | Err(crate::Error::TransactionNotFound(_)) => {}
                Err(err) => return Err(err),
            }
            drop(confirmed);
        }
        Ok(ready)
    }

    fn recheck_anchor_for_candidate(
        &self,
        envelope: &TxEnvelope,
        current_height: u64,
    ) -> Result<()> {
        let anchor = envelope.anchor_block_hash();
        let Some(block) = self
            .admission
            .chain()
            .block_info(ghostpool_chain::BlockId::Hash(anchor))?
        else {
            return Err(crate::Error::CandidateRevalidationRejected(format!(
                "anchor {anchor} is no longer canonical"
            )));
        };
        let min_height = current_height.saturating_sub(self.config.block_window);
        if block.number < min_height || block.number > current_height {
            return Err(crate::Error::CandidateRevalidationRejected(format!(
                "anchor {} at block {} is outside candidate window [{}, {}]",
                anchor, block.number, min_height, current_height
            )));
        }
        if block.hash != anchor
            || block.number != envelope.anchor_block_number()
            || block.state_root != envelope.anchor_state_root()
            || block.base_fee_per_gas != envelope.anchor_base_fee_per_gas()
        {
            return Err(crate::Error::CandidateRevalidationRejected(format!(
                "anchor {anchor} no longer matches admitted anchor fields"
            )));
        }
        Ok(())
    }

    fn recheck_current_base_fee(&self, envelope: &TxEnvelope, current_height: u64) -> Result<()> {
        let Some(block) = self
            .admission
            .chain()
            .block_info(ghostpool_chain::BlockId::Number(current_height))?
        else {
            return Err(crate::Error::CandidateRevalidationRejected(format!(
                "current block {current_height} is unavailable"
            )));
        };
        if envelope.public_meta().max_fee_per_gas < block.base_fee_per_gas {
            return Err(crate::Error::CandidateRevalidationRejected(format!(
                "max fee {} is below current base fee {}",
                envelope.public_meta().max_fee_per_gas,
                block.base_fee_per_gas
            )));
        }
        Ok(())
    }

    /// Check if a nullifier exists in the pool.
    pub fn pool_contains(&self, id: &NullifierIndex) -> bool {
        self.verified.contains(id)
    }

    /// Pool statistics.
    pub fn stats(&self) -> PoolStats {
        PoolStats {
            verified_count: self.verified.len(),
            verified_size_bytes: self.verified.size_bytes(),
            current_height: self.current_height.load(Ordering::Acquire),
        }
    }

    /// Apply an ordered canonical chain event to pool lifecycle state.
    ///
    /// Returns the pool-side effects so callers (node logging, measurement
    /// harnesses) can observe evictions instead of inferring them.
    pub fn apply_chain_event(&self, event: &ChainEvent) -> Result<ChainEventOutcome> {
        match event {
            ChainEvent::NewBlock(event) => {
                self.record_canonical_block(&event.block, &event.confirmed_nullifier_artifacts)
            }
            ChainEvent::Reorg(event) => self.record_canonical_reorg(event),
        }
    }

    fn record_canonical_block(
        &self,
        block: &BlockInfo,
        confirmed_artifacts: &[ConfirmedNullifierArtifact],
    ) -> Result<ChainEventOutcome> {
        // Validate each artifact independently and skip (rather than abort on)
        // any that are malformed or out-of-domain. Aborting the whole block
        // would leave every other legitimately confirmed nullifier unrecorded
        // and therefore re-admittable while its anchor is still fresh, silently
        // breaking the spec §13.2 replay guarantee for the rest of the block.
        let mut valid_artifacts = Vec::with_capacity(confirmed_artifacts.len());
        for artifact in confirmed_artifacts {
            match self.validate_confirmed_artifact(artifact) {
                Ok(()) => valid_artifacts.push(artifact.clone()),
                Err(err) => tracing::warn!(
                    error = %err,
                    nullifier = ?artifact.nullifier_index,
                    block = block.number,
                    "skipping invalid confirmed-nullifier artifact"
                ),
            }
        }

        let horizon = self.confirmed_retention_horizon_blocks();
        let mut confirmed = self.confirmed.write();
        let mut next_confirmed = confirmed.clone();
        // Fast path: record the whole batch atomically (also prunes for this
        // block height even when the batch is empty). Only if a cross-block
        // nullifier conflict aborts the atomic batch do we rebuild and record
        // per-artifact, so one conflicting nullifier cannot drop the rest.
        let recorded: Vec<&ConfirmedNullifierArtifact> =
            match next_confirmed.record_block(block, &valid_artifacts, horizon) {
                Ok(()) => valid_artifacts.iter().collect(),
                Err(_) => {
                    next_confirmed = confirmed.clone();
                    let mut ok = Vec::new();
                    for artifact in &valid_artifacts {
                        match next_confirmed.record_block(
                            block,
                            std::slice::from_ref(artifact),
                            horizon,
                        ) {
                            Ok(()) => ok.push(artifact),
                            Err(err) => tracing::warn!(
                                error = %err,
                                nullifier = ?artifact.nullifier_index,
                                block = block.number,
                                "skipping conflicting confirmed-nullifier artifact"
                            ),
                        }
                    }
                    ok
                }
            };
        *confirmed = next_confirmed;
        for artifact in recorded {
            self.verified.remove_entry(&artifact.nullifier_index);
        }
        let height = self
            .current_height
            .load(Ordering::Acquire)
            .max(block.number);
        self.current_height.store(height, Ordering::Release);
        Ok(self.evict_stale_entries(height))
    }

    /// Expire and remove entries whose anchors fell out of the freshness
    /// window at `current_height`.
    ///
    /// Without this, once-valid envelopes with stale anchors would occupy the
    /// verified pool forever: handoff filtering keeps them out of builder
    /// candidates, but `PoolFull` would never clear. Eviction bounds pool
    /// occupancy by (funded account slots) x (freshness window).
    fn evict_stale_entries(&self, current_height: u64) -> ChainEventOutcome {
        let min_height = current_height.saturating_sub(self.config.block_window);
        let stamp = LifecycleStamp::at_block(current_height);
        let expired_unopened = self.verified.expire_unopened_before(min_height, stamp);
        let mut evicted = Vec::new();
        for entry in self.verified.entries() {
            if entry.envelope().anchor_block_number() >= min_height {
                continue;
            }
            if self
                .verified
                .remove_entry_if_current(&entry.nullifier(), entry.tx_commit())
                .is_some()
            {
                evicted.push(entry.nullifier());
            }
        }
        if expired_unopened > 0 || !evicted.is_empty() {
            tracing::debug!(
                expired_unopened,
                evicted = evicted.len(),
                current_height,
                min_height,
                "evicted stale-anchored pool entries"
            );
        }
        ChainEventOutcome {
            evicted,
            expired_unopened,
        }
    }

    fn record_canonical_reorg(&self, event: &ReorgEvent) -> Result<ChainEventOutcome> {
        let mut confirmed = self.confirmed.write();
        let mut next_confirmed = confirmed.clone();
        let removed_blocks: Vec<BlockInfo> = event
            .removed
            .iter()
            .map(|block| block.block.clone())
            .collect();
        next_confirmed.rollback_blocks(&removed_blocks);
        for block in &event.added {
            self.validate_confirmed_artifacts(&block.confirmed_nullifier_artifacts)?;
            next_confirmed.record_block(
                &block.block,
                &block.confirmed_nullifier_artifacts,
                self.confirmed_retention_horizon_blocks(),
            )?;
        }

        *confirmed = next_confirmed;
        for block in &event.added {
            for artifact in &block.confirmed_nullifier_artifacts {
                self.verified.remove_entry(&artifact.nullifier_index);
            }
        }

        let new_height = event
            .added
            .last()
            .map(|block| block.block.number)
            .unwrap_or(event.split_block);
        self.current_height.store(new_height, Ordering::Release);
        Ok(self.evict_stale_entries(new_height))
    }

    fn confirmed_retention_horizon_blocks(&self) -> u64 {
        self.config
            .reorg_horizon_blocks
            .max(self.config.block_window)
    }

    fn validate_confirmed_artifacts(&self, artifacts: &[ConfirmedNullifierArtifact]) -> Result<()> {
        for artifact in artifacts {
            self.validate_confirmed_artifact(artifact)?;
        }
        Ok(())
    }

    /// Validate a single confirmed-nullifier artifact against the admission
    /// domain. Used per-artifact so one malformed artifact cannot void the
    /// replay protection of the other nullifiers confirmed in the same block.
    fn validate_confirmed_artifact(&self, artifact: &ConfirmedNullifierArtifact) -> Result<()> {
        let domain = self.admission.domain();
        let commitment_suite_id = self.admission.commitment_suite().id();
        let nullifier_h2c_suite_id = self.admission.nullifier_h2c_suite_id();

        artifact.validate_shape().map_err(|err| match err {
            ArtifactError::InvalidCompressedSec1 { field } => {
                crate::Error::InvalidConfirmedNullifierArtifact { reason: field }
            }
            ArtifactError::InvalidConfirmedNullifierShape { reason } => {
                crate::Error::InvalidConfirmedNullifierArtifact { reason }
            }
            _ => crate::Error::InvalidConfirmedNullifierArtifact {
                reason: "unknown artifact validation error",
            },
        })?;

        if artifact.chain_id != domain.chain_id {
            return Err(crate::Error::ConfirmedNullifierChainMismatch {
                expected: domain.chain_id,
                got: artifact.chain_id,
            });
        }
        if artifact.protocol_version != domain.version {
            return Err(crate::Error::ConfirmedNullifierVersionMismatch {
                expected: domain.version,
                got: artifact.protocol_version,
            });
        }
        if artifact.admission_domain_id != domain.admission_domain_id {
            return Err(crate::Error::ConfirmedNullifierAdmissionDomainMismatch {
                expected: domain.admission_domain_id.into_inner(),
                got: artifact.admission_domain_id.into_inner(),
            });
        }
        if artifact.commitment_suite_id.as_bytes() != commitment_suite_id.as_bytes() {
            return Err(crate::Error::ConfirmedNullifierCommitmentSuiteMismatch {
                expected: commitment_suite_id.to_bytes(),
                got: artifact.commitment_suite_id.to_bytes(),
            });
        }
        if artifact.nullifier_h2c_suite_id.as_bytes() != nullifier_h2c_suite_id.as_bytes() {
            return Err(crate::Error::ConfirmedNullifierH2cSuiteMismatch {
                expected: nullifier_h2c_suite_id.to_bytes(),
                got: artifact.nullifier_h2c_suite_id.to_bytes(),
            });
        }
        Ok(())
    }

    #[cfg(test)]
    fn retained_confirmed_len(&self) -> usize {
        self.confirmed.read().len()
    }
}

/// `GhostPool` acts as its own `NullifierChecker` for the admission pipeline.
impl NullifierChecker for GhostPool {
    fn contains(&self, nullifier: &NullifierIndex) -> bool {
        self.verified.contains(nullifier)
    }

    fn is_confirmed(&self, nullifier: &NullifierIndex) -> bool {
        self.confirmed.read().contains(nullifier)
    }

    fn pending_public_meta(&self, nullifier: &NullifierIndex) -> Option<PublicMeta> {
        self.verified.pending_public_meta(nullifier)
    }

    fn is_full(&self) -> bool {
        self.verified.is_full()
    }
}

#[async_trait]
impl TransactionPool for GhostPool {
    async fn add_transaction(
        &self,
        origin: TransactionOrigin,
        tx: TxEnvelope,
    ) -> Result<SubmitResult> {
        self.submit(origin, tx).await
    }

    fn raw_envelope(&self, id: &NullifierIndex) -> Option<Arc<TxEnvelope>> {
        self.raw_envelope(id)
    }

    fn remove_raw_envelope(&self, id: &NullifierIndex) -> Option<Arc<TxEnvelope>> {
        self.remove_raw_envelope(id)
    }

    fn contains(&self, id: &NullifierIndex) -> bool {
        self.pool_contains(id)
    }

    fn pool_size(&self) -> usize {
        self.verified.len()
    }

    fn stats(&self) -> PoolStats {
        self.stats()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{B256, U256};
    use ghostpool_chain::{
        BlockInfo, ChainAnchorProvider, ChainEvent, MockChainProvider, NewBlockEvent, ReorgEvent,
    };
    use ghostpool_commitments::{CiphertextCommitmentInput, Keccak256WireV1, TxCommitInput};
    use ghostpool_opening::{DecryptionTranscript, EchoOpeningAdapter, OpeningState};
    use ghostpool_primitives::*;
    use ghostpool_verifier_backends::{InsecureFixtureVerifier, fixtures};

    fn test_domain() -> DomainBinding {
        DomainBinding::local()
    }

    fn test_config() -> PoolConfig {
        PoolConfig {
            max_verified_size: 100,
            ..Default::default()
        }
        .with_insecure_test_backends()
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

    fn make_valid_envelope(domain: &DomainBinding, nonce_byte: u8, price: u64) -> TxEnvelope {
        let ciphertext = vec![1, 2, 3, 4];
        let payload = vec![0x02, nonce_byte, price as u8];
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(nonce_byte));
        let anchor = ChainAnchor::new(B256::repeat_byte(0xFF), 100, B256::ZERO, U256::from(10));
        let meta = PublicMeta::new(21_000, U256::from(price), U256::from(price / 10));
        let encryption_header =
            EncryptionHeader::new(1, B256::repeat_byte(0xA1), vec![0x01], vec![0x02, 0x03]);
        let suite = Keccak256WireV1;
        let payload_commitment =
            suite.payload_commitment(domain.chain_id, domain.version, &payload);
        let meta_commit = suite.public_meta_commitment(&meta);
        let ciphertext_commit = suite.ciphertext_commitment(CiphertextCommitmentInput {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            encryption_header: &encryption_header,
            anchor: &anchor,
            public_meta_commitment: meta_commit,
            nullifier,
            payload_commitment,
            ciphertext: &ciphertext,
        });
        let protocol_hash = InsecureFixtureVerifier::new().protocol_hash().unwrap();
        let tx_commit = suite.tx_commit(TxCommitInput {
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            protocol_hash,
            payload_commitment,
            ciphertext_commitment: ciphertext_commit,
            nullifier,
            public_meta_commitment: meta_commit,
            anchor: &anchor,
        });

        let inputs = LeafPublicInputs::new(
            nullifier,
            payload_commitment,
            ciphertext_commit,
            meta_commit,
            tx_commit,
            anchor,
            domain.chain_id,
            protocol_hash,
            domain.version,
        );

        let leaf_proof = fixtures::make_insecure_leaf_proof(&inputs);

        TxEnvelopeBuilder::new()
            .ciphertext(ciphertext)
            .encryption_header(encryption_header)
            .payload_commitment(payload_commitment)
            .ciphertext_commitment(ciphertext_commit)
            .nullifier(nullifier)
            .leaf_proof(leaf_proof)
            .public_meta(meta)
            .tx_commit(tx_commit)
            .anchor(anchor)
            .chain_id(domain.chain_id)
            .protocol_version(domain.version)
            .build()
            .unwrap()
    }

    fn confirmed_artifact(
        domain: &DomainBinding,
        nullifier: NullifierIndex,
    ) -> ConfirmedNullifierArtifact {
        ConfirmedNullifierArtifact::encrypted_envelope(
            domain,
            CommitmentSuiteId::default(),
            NullifierH2cSuiteId::default(),
            nullifier,
            None,
            None,
        )
    }

    fn apply_block_event(
        pool: &GhostPool,
        block: BlockInfo,
        confirmed_artifacts: &[ConfirmedNullifierArtifact],
    ) -> Result<()> {
        pool.apply_chain_event(&ChainEvent::NewBlock(NewBlockEvent::new(
            block,
            confirmed_artifacts.to_vec(),
        )))
        .map(|_| ())
    }

    fn apply_chain_reorg(pool: &GhostPool, event: ReorgEvent) -> Result<()> {
        pool.apply_chain_event(&ChainEvent::Reorg(event))
            .map(|_| ())
    }

    fn plaintext_confirmed_artifact(
        domain: &DomainBinding,
        nullifier: NullifierIndex,
    ) -> ConfirmedNullifierArtifact {
        ConfirmedNullifierArtifact {
            protocol_version: domain.version,
            chain_id: domain.chain_id,
            admission_domain_id: domain.admission_domain_id,
            commitment_suite_id: CommitmentSuiteId::default(),
            nullifier_h2c_suite_id: NullifierH2cSuiteId::default(),
            nullifier_index: nullifier,
            source_kind: ConfirmedNullifierSourceKind::PlaintextDleq,
            source_tx_hash: Some(B256::repeat_byte(0xD1)),
            tx_commit: None,
            gamma_sec1: Some(bytes::Bytes::from(vec![0x02; 33])),
            plaintext_certificate_hash: Some(B256::repeat_byte(0xC1)),
        }
    }

    #[tokio::test]
    async fn submit_verified() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let result = pool
            .submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        assert_eq!(result, SubmitResult::Verified);
        assert_eq!(pool.stats().verified_count, 1);
    }

    #[tokio::test]
    async fn unopened_admitted_entries_are_encrypted_candidates() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let expected = envelope.clone();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();

        let candidates = pool.encrypted_inclusion_candidates().unwrap();
        assert_eq!(candidates.len(), 1);
        let candidate = &candidates[0];
        assert_eq!(candidate.nullifier, expected.nullifier());
        assert_eq!(candidate.tx_commit, expected.tx_commit());
        assert_eq!(candidate.payload_commitment, expected.payload_commitment());
        assert_eq!(
            candidate.ciphertext_commitment,
            expected.ciphertext_commitment()
        );
        assert_eq!(candidate.public_meta, expected.public_meta().clone());
        assert_eq!(candidate.anchor, expected.anchor());
        assert_eq!(candidate.admitted_at.block_number, 100);
        assert_eq!(candidate.candidate_sequence, 0);
        assert!(pool.opened_payload_diagnostics().unwrap().is_empty());
    }

    #[tokio::test]
    async fn encrypted_candidates_exclude_stale_anchors() {
        let domain = test_domain();
        let chain = MockChainProvider::new(100);
        chain.add_block(BlockInfo::new(
            100,
            B256::repeat_byte(0xFF),
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ));
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            chain.clone(),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        pool.submit(
            TransactionOrigin::Local,
            make_valid_envelope(&domain, 0x01, 100),
        )
        .await
        .unwrap();
        chain.advance_height(200);

        assert!(pool.encrypted_inclusion_candidates().unwrap().is_empty());
    }

    #[tokio::test]
    async fn encrypted_candidates_exclude_underpriced_entries() {
        let domain = test_domain();
        let chain = MockChainProvider::new(101);
        chain.add_block(BlockInfo::new(
            100,
            B256::repeat_byte(0xFF),
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ));
        chain.add_block(BlockInfo::new(
            101,
            B256::repeat_byte(0xAA),
            B256::ZERO,
            B256::ZERO,
            1_001,
            U256::from(1_000),
        ));
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            chain,
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        pool.submit(
            TransactionOrigin::Local,
            make_valid_envelope(&domain, 0x01, 100),
        )
        .await
        .unwrap();

        assert!(pool.encrypted_inclusion_candidates().unwrap().is_empty());
    }

    #[tokio::test]
    async fn encrypted_candidates_exclude_confirmed_nullifiers() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        apply_block_event(
            &pool,
            BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            &[confirmed_artifact(&domain, nullifier)],
        )
        .unwrap();

        assert!(pool.encrypted_inclusion_candidates().unwrap().is_empty());
        assert!(pool.is_confirmed(&nullifier));
    }

    #[tokio::test]
    async fn encrypted_candidates_expose_replacement_winner_only() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let first = make_valid_envelope(&domain, 0x01, 100);
        let first_commit = first.tx_commit();
        pool.submit(TransactionOrigin::Local, first).await.unwrap();
        let second = make_valid_envelope(&domain, 0x01, 120);
        let second_commit = second.tx_commit();
        pool.submit(TransactionOrigin::Local, second).await.unwrap();

        let candidates = pool.encrypted_inclusion_candidates().unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].tx_commit, second_commit);
        assert_ne!(candidates[0].tx_commit, first_commit);
        assert_eq!(candidates[0].candidate_sequence, 1);
    }

    #[tokio::test]
    async fn encrypted_candidates_exclude_expired_entries() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        pool.submit(
            TransactionOrigin::Local,
            make_valid_envelope(&domain, 0x01, 100),
        )
        .await
        .unwrap();
        assert_eq!(
            pool.verified
                .expire_unopened_before(101, LifecycleStamp::at_block(101)),
            1
        );

        assert!(pool.encrypted_inclusion_candidates().unwrap().is_empty());
    }

    #[tokio::test]
    async fn remove_stale_candidates_removes_entries_outside_chain_window() {
        let domain = test_domain();
        let config = PoolConfig {
            block_window: 1,
            ..test_config()
        };
        let chain = MockChainProvider::new(100);
        chain.add_block(BlockInfo::new(
            100,
            B256::repeat_byte(0xFF),
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ));
        let pool = GhostPool::new(
            config,
            domain.clone(),
            chain.clone(),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        chain.add_block(BlockInfo::new(
            102,
            B256::repeat_byte(0xEE),
            B256::ZERO,
            B256::ZERO,
            1_024,
            U256::from(10),
        ));
        chain.advance_height(102);

        assert_eq!(pool.remove_stale_candidates().unwrap(), 1);
        assert_eq!(pool.stats().verified_count, 0);
        assert!(pool.raw_envelope(&nullifier).is_none());
        assert!(pool.encrypted_inclusion_candidates().unwrap().is_empty());
    }

    #[tokio::test]
    async fn new_block_events_evict_stale_anchor_entries() {
        let domain = test_domain();
        let config = PoolConfig {
            block_window: 1,
            ..test_config()
        };
        let chain = MockChainProvider::new(100);
        chain.add_block(BlockInfo::new(
            100,
            B256::repeat_byte(0xFF),
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ));
        let pool = GhostPool::new(
            config,
            domain.clone(),
            chain.clone(),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        assert_eq!(pool.stats().verified_count, 1);

        // Block 101: anchor at 100 is still inside window 1; entry survives.
        let block_101 = BlockInfo::new(
            101,
            B256::repeat_byte(0xEE),
            B256::ZERO,
            B256::ZERO,
            1_012,
            U256::from(10),
        );
        chain.add_block(block_101.clone());
        chain.advance_height(101);
        pool.apply_chain_event(&ChainEvent::NewBlock(NewBlockEvent::empty(block_101)))
            .unwrap();
        assert_eq!(pool.stats().verified_count, 1);

        // Block 102: anchor at 100 falls out of the window; eviction runs
        // without any explicit maintenance call and reports the evicted
        // nullifier in the outcome.
        let block_102 = BlockInfo::new(
            102,
            B256::repeat_byte(0xDD),
            B256::ZERO,
            B256::ZERO,
            1_024,
            U256::from(10),
        );
        chain.add_block(block_102.clone());
        chain.advance_height(102);
        let outcome = pool
            .apply_chain_event(&ChainEvent::NewBlock(NewBlockEvent::empty(block_102)))
            .unwrap();

        assert_eq!(outcome.evicted, vec![nullifier]);
        assert_eq!(pool.stats().verified_count, 0);
        assert!(pool.raw_envelope(&nullifier).is_none());
    }

    #[tokio::test]
    async fn encrypted_candidates_ignore_opened_invalid_state() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        let tx_commit = envelope.tx_commit();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        let state = pool
            .apply_opening(
                &EchoOpeningAdapter,
                nullifier,
                tx_commit,
                &DecryptionTranscript::new(1, vec![0x02, 0x01, 101]),
            )
            .await
            .unwrap();
        assert!(matches!(
            state,
            OpeningState::OpenedInvalidPayloadCommitment { .. }
        ));

        let candidates = pool.encrypted_inclusion_candidates().unwrap();
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].nullifier, nullifier);
    }

    #[tokio::test]
    async fn submit_duplicate_attempts_replacement() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope1 = make_valid_envelope(&domain, 0x01, 100);
        pool.submit(TransactionOrigin::Local, envelope1)
            .await
            .unwrap();

        // Same nullifier, higher price -> replacement
        let envelope2 = make_valid_envelope(&domain, 0x01, 120);
        let result = pool
            .submit(TransactionOrigin::Local, envelope2)
            .await
            .unwrap();
        assert!(matches!(result, SubmitResult::Replaced { .. }));
        assert_eq!(pool.stats().verified_count, 1);
    }

    #[tokio::test]
    async fn submit_duplicate_insufficient_bump() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope1 = make_valid_envelope(&domain, 0x01, 100);
        pool.submit(TransactionOrigin::Local, envelope1)
            .await
            .unwrap();

        // Same nullifier, insufficient price bump
        let envelope2 = make_valid_envelope(&domain, 0x01, 105);
        let err = pool
            .submit(TransactionOrigin::Local, envelope2)
            .await
            .unwrap_err();
        assert!(matches!(err, crate::Error::ReplacementRejected { .. }));
    }

    #[tokio::test]
    async fn chain_event_confirms_nullifier() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x01));
        let envelope = make_valid_envelope(&domain, 0x01, 100);
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        assert_eq!(pool.stats().verified_count, 1);

        apply_block_event(
            &pool,
            BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            &[confirmed_artifact(&domain, nullifier)],
        )
        .unwrap();
        assert_eq!(pool.stats().verified_count, 0);
        assert!(pool.is_confirmed(&nullifier));

        // Re-submission should fail
        let envelope2 = make_valid_envelope(&domain, 0x01, 200);
        let err = pool
            .submit(TransactionOrigin::Local, envelope2)
            .await
            .unwrap_err();
        assert!(matches!(err, crate::Error::NullifierUsed(_)));
    }

    #[tokio::test]
    async fn plaintext_artifact_confirms_same_nullifier_namespace() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();

        apply_block_event(
            &pool,
            BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            &[plaintext_confirmed_artifact(&domain, nullifier)],
        )
        .unwrap();

        assert!(!pool.pool_contains(&nullifier));
        assert!(pool.is_confirmed(&nullifier));
    }

    #[tokio::test]
    async fn cross_domain_confirmed_artifact_rejected() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x01));
        let mut artifact = confirmed_artifact(&domain, nullifier);
        artifact.chain_id = 1;

        // A cross-domain artifact is skipped rather than aborting the block, so
        // the event applies and the out-of-domain nullifier is simply not
        // confirmed (its replay protection was never claimed for this domain).
        pool.apply_chain_event(&ChainEvent::NewBlock(NewBlockEvent::new(
            BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            vec![artifact],
        )))
        .unwrap();

        assert!(!pool.is_confirmed(&nullifier));
    }

    #[tokio::test]
    async fn unsupported_confirmed_artifact_source_rejected() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x01));
        let mut artifact = confirmed_artifact(&domain, nullifier);
        artifact.source_kind = ConfirmedNullifierSourceKind::ExternalDomainArtifact;

        // An unsupported-source artifact is skipped rather than aborting the
        // block; the event applies and the nullifier is not confirmed.
        pool.apply_chain_event(&ChainEvent::NewBlock(NewBlockEvent::new(
            BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            vec![artifact],
        )))
        .unwrap();

        assert!(!pool.is_confirmed(&nullifier));
    }

    #[tokio::test]
    async fn one_invalid_artifact_does_not_void_the_rest_of_the_block() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();
        let good = NullifierIndex::from_raw(B256::repeat_byte(0x01));
        let bad = NullifierIndex::from_raw(B256::repeat_byte(0x02));
        let good_artifact = confirmed_artifact(&domain, good);
        let mut bad_artifact = confirmed_artifact(&domain, bad);
        bad_artifact.chain_id = 1; // out-of-domain, must be skipped

        pool.apply_chain_event(&ChainEvent::NewBlock(NewBlockEvent::new(
            BlockInfo::new(
                101,
                B256::repeat_byte(0x11),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            vec![bad_artifact, good_artifact],
        )))
        .unwrap();

        // The valid nullifier is confirmed (its replay protection survives) even
        // though a sibling artifact in the same block was invalid; the invalid
        // one is skipped, and the block advances.
        assert!(pool.is_confirmed(&good));
        assert!(!pool.is_confirmed(&bad));
        assert_eq!(pool.stats().current_height, 101);
    }

    #[tokio::test]
    async fn final_insert_rejects_nullifier_confirmed_after_proof() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        pool.admission.process(&envelope, &pool).await.unwrap();

        apply_block_event(
            &pool,
            BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            &[confirmed_artifact(&domain, nullifier)],
        )
        .unwrap();
        let err = pool.finalize_admitted(envelope).unwrap_err();
        assert!(matches!(err, crate::Error::PostProofNullifierUsed(n) if n == nullifier));
        assert!(!pool.pool_contains(&nullifier));
    }

    #[tokio::test]
    async fn final_insert_rechecks_anchor_freshness_after_proof() {
        let domain = test_domain();
        let chain = MockChainProvider::new(100);
        chain.add_block(BlockInfo::new(
            100,
            B256::repeat_byte(0xFF),
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ));
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            chain.clone(),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        pool.admission.process(&envelope, &pool).await.unwrap();

        chain.advance_height(200);

        let err = pool.finalize_admitted(envelope).unwrap_err();
        assert!(matches!(err, crate::Error::StaleLeafAnchor { .. }));
        assert!(!pool.pool_contains(&nullifier));
    }

    #[tokio::test]
    async fn apply_valid_opening_updates_current_entry() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        let tx_commit = envelope.tx_commit();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();

        let state = pool
            .apply_opening(
                &EchoOpeningAdapter,
                nullifier,
                tx_commit,
                &DecryptionTranscript::new(1, vec![0x02, 0x01, 100]),
            )
            .await
            .unwrap();

        assert!(matches!(state, OpeningState::OpenedValid { .. }));
    }

    #[tokio::test]
    async fn opened_payload_diagnostics_return_only_opened_valid_payloads() {
        let domain = test_domain();
        let chain = MockChainProvider::new(100);
        chain.add_block(BlockInfo::new(
            100,
            B256::repeat_byte(0xFF),
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ));
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            chain,
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        let tx_commit = envelope.tx_commit();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        assert!(pool.opened_payload_diagnostics().unwrap().is_empty());

        pool.apply_opening(
            &EchoOpeningAdapter,
            nullifier,
            tx_commit,
            &DecryptionTranscript::new(1, vec![0x02, 0x01, 100]),
        )
        .await
        .unwrap();

        let ready = pool.opened_payload_diagnostics().unwrap();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].nullifier, nullifier);
        assert_eq!(ready[0].tx_commit, tx_commit);
    }

    #[tokio::test]
    async fn opened_payload_diagnostics_refuse_current_base_fee_underpriced_entry() {
        let domain = test_domain();
        let chain = MockChainProvider::new(101);
        chain.add_block(BlockInfo::new(
            100,
            B256::repeat_byte(0xFF),
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ));
        chain.add_block(BlockInfo::new(
            101,
            B256::repeat_byte(0xAA),
            B256::ZERO,
            B256::ZERO,
            1_001,
            U256::from(1_000),
        ));
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            chain,
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        let tx_commit = envelope.tx_commit();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        pool.apply_opening(
            &EchoOpeningAdapter,
            nullifier,
            tx_commit,
            &DecryptionTranscript::new(1, vec![0x02, 0x01, 100]),
        )
        .await
        .unwrap();

        let ready = pool.opened_payload_diagnostics().unwrap();
        assert!(ready.is_empty());
    }

    #[tokio::test]
    async fn opened_payload_diagnostics_refuse_confirmed_nullifier() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        let tx_commit = envelope.tx_commit();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        pool.apply_opening(
            &EchoOpeningAdapter,
            nullifier,
            tx_commit,
            &DecryptionTranscript::new(1, vec![0x02, 0x01, 100]),
        )
        .await
        .unwrap();
        apply_block_event(
            &pool,
            BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            &[confirmed_artifact(&domain, nullifier)],
        )
        .unwrap();

        let ready = pool.opened_payload_diagnostics().unwrap();
        assert!(ready.is_empty());
    }

    #[tokio::test]
    async fn opened_payload_diagnostics_keep_valid_entries_when_one_entry_is_underpriced() {
        let domain = test_domain();
        let chain = MockChainProvider::new(101);
        chain.add_block(BlockInfo::new(
            100,
            B256::repeat_byte(0xFF),
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ));
        chain.add_block(BlockInfo::new(
            101,
            B256::repeat_byte(0xAA),
            B256::ZERO,
            B256::ZERO,
            1_001,
            U256::from(150),
        ));
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            chain,
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let underpriced = make_valid_envelope(&domain, 0x01, 100);
        let underpriced_nullifier = underpriced.nullifier();
        let underpriced_commit = underpriced.tx_commit();
        let valid = make_valid_envelope(&domain, 0x02, 200);
        let valid_nullifier = valid.nullifier();
        let valid_commit = valid.tx_commit();
        pool.submit(TransactionOrigin::Local, underpriced)
            .await
            .unwrap();
        pool.submit(TransactionOrigin::Local, valid).await.unwrap();

        pool.apply_opening(
            &EchoOpeningAdapter,
            underpriced_nullifier,
            underpriced_commit,
            &DecryptionTranscript::new(1, vec![0x02, 0x01, 100]),
        )
        .await
        .unwrap();
        pool.apply_opening(
            &EchoOpeningAdapter,
            valid_nullifier,
            valid_commit,
            &DecryptionTranscript::new(1, vec![0x02, 0x02, 200]),
        )
        .await
        .unwrap();

        let ready = pool.opened_payload_diagnostics().unwrap();
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].nullifier, valid_nullifier);
    }

    #[tokio::test]
    async fn opened_payload_diagnostics_use_chain_height_not_stale_pool_height() {
        let domain = test_domain();
        let chain = MockChainProvider::new(101);
        chain.add_block(BlockInfo::new(
            100,
            B256::repeat_byte(0xFF),
            B256::ZERO,
            B256::ZERO,
            1_000,
            U256::from(10),
        ));
        chain.add_block(BlockInfo::new(
            101,
            B256::repeat_byte(0xAA),
            B256::ZERO,
            B256::ZERO,
            1_001,
            U256::from(1_000),
        ));
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            chain,
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        let tx_commit = envelope.tx_commit();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();
        pool.apply_opening(
            &EchoOpeningAdapter,
            nullifier,
            tx_commit,
            &DecryptionTranscript::new(1, vec![0x02, 0x01, 100]),
        )
        .await
        .unwrap();

        let ready = pool.opened_payload_diagnostics().unwrap();
        assert!(ready.is_empty());
        assert_eq!(pool.stats().current_height, 101);
    }

    #[tokio::test]
    async fn reorg_rolls_back_removed_block_and_applies_added_confirmations() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();
        let old_nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x01));
        let new_nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x02));
        let old_block = NewBlockEvent {
            block: BlockInfo::new(
                101,
                B256::repeat_byte(0x01),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            confirmed_nullifier_artifacts: vec![confirmed_artifact(&domain, old_nullifier)],
        };
        let new_block = NewBlockEvent {
            block: BlockInfo::new(
                101,
                B256::repeat_byte(0x02),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            confirmed_nullifier_artifacts: vec![confirmed_artifact(&domain, new_nullifier)],
        };

        apply_block_event(
            &pool,
            old_block.block.clone(),
            &old_block.confirmed_nullifier_artifacts,
        )
        .unwrap();
        assert!(pool.is_confirmed(&old_nullifier));

        apply_chain_reorg(
            &pool,
            ReorgEvent {
                split_block: 100,
                removed: vec![old_block],
                added: vec![new_block],
            },
        )
        .unwrap();

        assert!(!pool.is_confirmed(&old_nullifier));
        assert!(pool.is_confirmed(&new_nullifier));
        assert_eq!(pool.stats().current_height, 101);
    }

    #[tokio::test]
    async fn failed_reorg_does_not_partially_mutate_confirmed_store() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();
        let removed_nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x01));
        let conflicting_nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x02));
        let removed_block = NewBlockEvent {
            block: BlockInfo::new(
                100,
                B256::repeat_byte(0x10),
                B256::ZERO,
                B256::ZERO,
                1_000,
                U256::from(10),
            ),
            confirmed_nullifier_artifacts: vec![confirmed_artifact(&domain, removed_nullifier)],
        };
        let existing_conflict_block = BlockInfo::new(
            101,
            B256::repeat_byte(0x11),
            B256::ZERO,
            B256::ZERO,
            1_001,
            U256::from(10),
        );
        apply_block_event(
            &pool,
            removed_block.block.clone(),
            &removed_block.confirmed_nullifier_artifacts,
        )
        .unwrap();
        apply_block_event(
            &pool,
            existing_conflict_block,
            &[confirmed_artifact(&domain, conflicting_nullifier)],
        )
        .unwrap();

        let err = pool
            .apply_chain_event(&ChainEvent::Reorg(ReorgEvent {
                split_block: 99,
                removed: vec![removed_block],
                added: vec![NewBlockEvent {
                    block: BlockInfo::new(
                        102,
                        B256::repeat_byte(0x12),
                        B256::ZERO,
                        B256::ZERO,
                        1_002,
                        U256::from(10),
                    ),
                    confirmed_nullifier_artifacts: vec![confirmed_artifact(
                        &domain,
                        conflicting_nullifier,
                    )],
                }],
            }))
            .unwrap_err();

        assert!(matches!(
            err,
            crate::Error::ConflictingConfirmedNullifier { nullifier, .. }
                if nullifier == conflicting_nullifier
        ));
        assert!(pool.is_confirmed(&removed_nullifier));
        assert!(pool.is_confirmed(&conflicting_nullifier));
    }

    #[tokio::test]
    async fn conflicting_confirmation_is_skipped_and_block_advances() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();
        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x01));
        apply_block_event(
            &pool,
            BlockInfo::new(
                101,
                B256::repeat_byte(0x11),
                B256::ZERO,
                B256::ZERO,
                1_001,
                U256::from(10),
            ),
            &[confirmed_artifact(&domain, nullifier)],
        )
        .unwrap();

        // Block 102 re-confirms the same nullifier in a different block: the
        // conflicting artifact is skipped (the block-101 confirmation is kept)
        // and the block still applies and advances the height, rather than
        // aborting the whole event.
        pool.apply_chain_event(&ChainEvent::NewBlock(NewBlockEvent::new(
            BlockInfo::new(
                102,
                B256::repeat_byte(0x12),
                B256::ZERO,
                B256::ZERO,
                1_002,
                U256::from(10),
            ),
            vec![confirmed_artifact(&domain, nullifier)],
        )))
        .unwrap();

        assert_eq!(pool.stats().current_height, 102);
        assert!(pool.is_confirmed(&nullifier));
    }

    #[tokio::test]
    async fn confirmed_store_retains_at_least_block_window() {
        let domain = test_domain();
        let cfg = PoolConfig {
            block_window: 4,
            reorg_horizon_blocks: 1,
            ..test_config()
        };
        let pool = GhostPool::new(
            cfg,
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();
        let old = NullifierIndex::from_raw(B256::repeat_byte(0x01));
        let retained = NullifierIndex::from_raw(B256::repeat_byte(0x02));

        apply_block_event(
            &pool,
            BlockInfo::new(
                100,
                B256::repeat_byte(0x10),
                B256::ZERO,
                B256::ZERO,
                1_000,
                U256::from(10),
            ),
            &[confirmed_artifact(&domain, old)],
        )
        .unwrap();
        apply_block_event(
            &pool,
            BlockInfo::new(
                104,
                B256::repeat_byte(0x14),
                B256::ZERO,
                B256::ZERO,
                1_004,
                U256::from(10),
            ),
            &[confirmed_artifact(&domain, retained)],
        )
        .unwrap();
        assert!(pool.is_confirmed(&old));

        apply_block_event(
            &pool,
            BlockInfo::new(
                105,
                B256::repeat_byte(0x15),
                B256::ZERO,
                B256::ZERO,
                1_005,
                U256::from(10),
            ),
            &[],
        )
        .unwrap();
        assert!(!pool.is_confirmed(&old));
        assert!(pool.is_confirmed(&retained));
        assert_eq!(pool.retained_confirmed_len(), 1);
    }

    #[tokio::test]
    async fn apply_payload_mismatch_records_opening_failure() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let envelope = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = envelope.nullifier();
        let tx_commit = envelope.tx_commit();
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();

        let state = pool
            .apply_opening(
                &EchoOpeningAdapter,
                nullifier,
                tx_commit,
                &DecryptionTranscript::new(1, vec![0x02, 0x01, 101]),
            )
            .await
            .unwrap();

        assert!(matches!(
            state,
            OpeningState::OpenedInvalidPayloadCommitment { .. }
        ));
    }

    #[tokio::test]
    async fn stale_opening_after_replacement_is_rejected() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let first = make_valid_envelope(&domain, 0x01, 100);
        let nullifier = first.nullifier();
        let old_commit = first.tx_commit();
        pool.submit(TransactionOrigin::Local, first).await.unwrap();
        pool.submit(
            TransactionOrigin::Local,
            make_valid_envelope(&domain, 0x01, 120),
        )
        .await
        .unwrap();

        let err = pool
            .apply_opening(
                &EchoOpeningAdapter,
                nullifier,
                old_commit,
                &DecryptionTranscript::new(1, vec![0x02, 0x01, 100]),
            )
            .await
            .unwrap_err();

        assert!(matches!(err, crate::Error::StaleOpening { .. }));
    }

    #[tokio::test]
    async fn get_and_remove() {
        let domain = test_domain();
        let pool = GhostPool::new(
            test_config(),
            domain.clone(),
            mock_chain(B256::repeat_byte(0xFF)),
            Arc::new(InsecureFixtureVerifier::new()),
        )
        .unwrap();

        let nullifier = NullifierIndex::from_raw(B256::repeat_byte(0x01));
        let envelope = make_valid_envelope(&domain, 0x01, 100);
        pool.submit(TransactionOrigin::Local, envelope)
            .await
            .unwrap();

        assert!(pool.raw_envelope(&nullifier).is_some());
        assert!(pool.pool_contains(&nullifier));

        let removed = pool.remove_raw_envelope(&nullifier);
        assert!(removed.is_some());
        assert!(!pool.pool_contains(&nullifier));
    }
}
