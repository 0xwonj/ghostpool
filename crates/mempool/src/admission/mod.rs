//! Admission pipeline.
//!
//! Checks are ordered from cheap deterministic rejection to expensive proof
//! verification.

#[cfg(test)]
mod tests;

use std::sync::Arc;

use ghostpool_chain::{BlockId, ChainAnchorProvider};
use ghostpool_commitments::{
    CiphertextCommitmentInput, CommitmentSuite, ResolvedCommitmentSuite, TxCommitInput,
    build_leaf_public_inputs, resolve_commitment_suite,
};
use ghostpool_primitives::{DomainBinding, LeafPublicInputs, NullifierH2cSuiteId, TxEnvelope};
use ghostpool_proof_types::ProofBackendManifest;
use ghostpool_verifier::{LeafVerifier, PrivacyProfile, ProofReport, VerifyError};

use crate::config::PoolConfig;
use crate::error::{Error, Result};
use crate::traits::NullifierChecker;
use crate::verified::check_replacement_bump;

const MIN_PUBLIC_INTRINSIC_GAS: u64 = 21_000;

/// Runs admission checks in cheapest-first order.
pub struct AdmissionPipeline {
    domain: DomainBinding,
    config: PoolConfig,
    chain: Arc<dyn ChainAnchorProvider>,
    leaf_verifier: Arc<dyn LeafVerifier>,
    commitment_suite: ResolvedCommitmentSuite,
}

impl AdmissionPipeline {
    /// Create a new admission pipeline.
    pub fn new(
        domain: DomainBinding,
        config: PoolConfig,
        chain: Arc<dyn ChainAnchorProvider>,
        leaf_verifier: Arc<dyn LeafVerifier>,
    ) -> Result<Self> {
        config.validate()?;
        Self::validate_domain_manifest(&domain, leaf_verifier.manifest())?;
        config.validate_proof_backend(leaf_verifier.manifest())?;
        let commitment_suite =
            resolve_commitment_suite(&leaf_verifier.manifest().commitment_suite_id)?;
        if config.allow_insecure_test_backends && domain.chain_id != 31337 {
            return Err(Error::InvalidConfig(
                "insecure test proof backends are only allowed for local chain_id 31337".into(),
            ));
        }

        Ok(Self {
            domain,
            config,
            chain,
            leaf_verifier,
            commitment_suite,
        })
    }

    /// Run all admission checks in order.
    ///
    /// Constant-size field checks run before commitment recomputation, which
    /// keccak-hashes up to `max_envelope_size` bytes (spec §11 step order).
    pub async fn process(
        &self,
        envelope: &TxEnvelope,
        checker: &impl NullifierChecker,
    ) -> Result<()> {
        self.check_size(envelope)?;
        self.check_domain(envelope)?;
        self.check_public_fee_sanity(envelope)?;
        self.check_ciphertext_commitment(envelope)?;
        self.check_tx_commitment(envelope)?;
        self.check_nullifier(envelope, checker)?;
        self.check_freshness(envelope)?;
        self.check_public_anchor_fee_policy(envelope)?;
        self.verify_leaf(envelope).await?;

        Ok(())
    }

    /// Public chain provider used for lifecycle revalidation.
    pub(crate) fn chain(&self) -> &dyn ChainAnchorProvider {
        self.chain.as_ref()
    }

    /// Active admission-domain binding.
    pub(crate) fn domain(&self) -> &DomainBinding {
        &self.domain
    }

    /// Recheck anchor freshness and anchor fields after proof verification.
    pub(crate) fn recheck_freshness(&self, envelope: &TxEnvelope) -> Result<u64> {
        self.check_freshness(envelope)
    }

    /// Active public commitment suite for this admission domain.
    pub(crate) fn commitment_suite(&self) -> &ResolvedCommitmentSuite {
        &self.commitment_suite
    }

    /// Active nullifier H2C suite identifier from the proof manifest.
    pub(crate) fn nullifier_h2c_suite_id(&self) -> &NullifierH2cSuiteId {
        &self.leaf_verifier.manifest().nullifier_h2c_suite_id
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
        if envelope.protocol_version() != self.domain.version {
            return Err(Error::VersionMismatch {
                expected: self.domain.version,
                got: envelope.protocol_version(),
            });
        }

        let envelope_chain = envelope.chain_id();
        if envelope_chain != self.domain.chain_id {
            return Err(Error::InvalidDomainBinding {
                expected_chain: self.domain.chain_id,
                got_chain: envelope_chain,
            });
        }

        Ok(())
    }

    fn check_ciphertext_commitment(&self, envelope: &TxEnvelope) -> Result<()> {
        let public_meta_commitment = self
            .commitment_suite
            .public_meta_commitment(envelope.public_meta());
        let anchor = envelope.anchor();
        let expected = self
            .commitment_suite
            .ciphertext_commitment(CiphertextCommitmentInput {
                chain_id: envelope.chain_id(),
                protocol_version: envelope.protocol_version(),
                encryption_header: envelope.encryption_header(),
                anchor: &anchor,
                public_meta_commitment,
                nullifier: envelope.nullifier(),
                payload_commitment: envelope.payload_commitment(),
                ciphertext: envelope.ciphertext(),
            });
        let got = envelope.ciphertext_commitment();
        if expected != got {
            return Err(Error::InvalidCiphertextCommitment { expected, got });
        }
        Ok(())
    }

    fn check_tx_commitment(&self, envelope: &TxEnvelope) -> Result<()> {
        let public_meta_commitment = self
            .commitment_suite
            .public_meta_commitment(envelope.public_meta());
        let anchor = envelope.anchor();
        let expected = self.commitment_suite.tx_commit(TxCommitInput {
            chain_id: envelope.chain_id(),
            protocol_version: envelope.protocol_version(),
            protocol_hash: self
                .leaf_verifier
                .protocol_hash()
                .map_err(Error::ProofVerification)?,
            payload_commitment: envelope.payload_commitment(),
            ciphertext_commitment: envelope.ciphertext_commitment(),
            nullifier: envelope.nullifier(),
            public_meta_commitment,
            anchor: &anchor,
        });
        let got = envelope.tx_commit();
        if expected != got {
            return Err(Error::InvalidTxCommitment { expected, got });
        }
        Ok(())
    }

    fn check_nullifier(
        &self,
        envelope: &TxEnvelope,
        checker: &impl NullifierChecker,
    ) -> Result<()> {
        let nullifier = envelope.nullifier();

        if checker.is_confirmed(&nullifier) {
            return Err(Error::NullifierUsed(nullifier));
        }

        if let Some(existing_meta) = checker.pending_public_meta(&nullifier) {
            check_replacement_bump(
                envelope.public_meta(),
                &existing_meta,
                self.config.min_price_bump,
            )?;
        } else if checker.is_full() {
            // Reject a new-nullifier envelope before proof verification when the
            // pool is saturated, so a full pool does not spend a leaf-proof
            // verification per rejected envelope. Replacements (handled above)
            // still proceed. The post-proof insert remains the authoritative
            // capacity gate against a concurrent fill between here and insert.
            return Err(Error::PoolFull {
                current: self.config.max_verified_size,
                max: self.config.max_verified_size,
            });
        }

        Ok(())
    }

    fn check_public_fee_sanity(&self, envelope: &TxEnvelope) -> Result<()> {
        let meta = envelope.public_meta();
        if meta.gas_limit < MIN_PUBLIC_INTRINSIC_GAS {
            return Err(Error::GasLimitBelowMinimum {
                gas_limit: meta.gas_limit,
                minimum: MIN_PUBLIC_INTRINSIC_GAS,
            });
        }
        if meta.max_fee_per_gas < meta.max_priority_fee_per_gas {
            return Err(Error::InvalidPublicFeeCaps {
                max_fee_per_gas: meta.max_fee_per_gas,
                max_priority_fee_per_gas: meta.max_priority_fee_per_gas,
            });
        }
        if meta.checked_max_cost().is_none() {
            return Err(Error::PublicMaxCostOverflow {
                gas_limit: meta.gas_limit,
                max_fee_per_gas: meta.max_fee_per_gas,
            });
        }
        Ok(())
    }

    fn check_public_anchor_fee_policy(&self, envelope: &TxEnvelope) -> Result<()> {
        let meta = envelope.public_meta();
        let base_fee_per_gas = envelope.anchor_base_fee_per_gas();
        if meta.max_fee_per_gas < base_fee_per_gas {
            return Err(Error::FeeCapBelowAnchorBaseFee {
                max_fee_per_gas: meta.max_fee_per_gas,
                base_fee_per_gas,
            });
        }
        Ok(())
    }

    fn check_freshness(&self, envelope: &TxEnvelope) -> Result<u64> {
        let anchor = envelope.anchor_block_hash();
        let current_height = self.chain.current_height();
        let Some(block) = self.chain.block_info(BlockId::Hash(anchor))? else {
            return Err(Error::StaleLeafAnchor {
                anchor,
                current_height,
                window: self.config.block_window,
            });
        };

        // The accepted anchor range is the inclusive window
        // [current_height - block_window, current_height], i.e. block_window + 1
        // distinct heights. Pool occupancy is therefore bounded by
        // (funded account slots) x (block_window + 1).
        let min_height = current_height.saturating_sub(self.config.block_window);
        if block.hash != anchor || block.number < min_height || block.number > current_height {
            return Err(Error::StaleLeafAnchor {
                anchor,
                current_height,
                window: self.config.block_window,
            });
        }

        if envelope.anchor_block_number() != block.number {
            return Err(Error::InvalidAnchorBlockNumber {
                expected: block.number,
                got: envelope.anchor_block_number(),
            });
        }

        if envelope.anchor_state_root() != block.state_root {
            return Err(Error::InvalidAnchorStateRoot {
                expected: block.state_root,
                got: envelope.anchor_state_root(),
            });
        }

        if envelope.anchor_base_fee_per_gas() != block.base_fee_per_gas {
            return Err(Error::InvalidAnchorBaseFee {
                expected: block.base_fee_per_gas,
                got: envelope.anchor_base_fee_per_gas(),
            });
        }

        Ok(current_height)
    }

    async fn verify_leaf(&self, envelope: &TxEnvelope) -> Result<()> {
        let inputs: LeafPublicInputs = build_leaf_public_inputs(
            &self.commitment_suite,
            envelope,
            self.leaf_verifier
                .protocol_hash()
                .map_err(Error::ProofVerification)?,
        );

        let report = self
            .leaf_verifier
            .verify(envelope.leaf_proof(), &inputs)
            .await
            .map_err(Error::ProofVerification)?;
        self.validate_proof_report(&report, envelope, &inputs)?;

        tracing::debug!(
            backend_kind = ?report.backend_kind,
            proof_mode = ?report.proof_mode,
            manifest_hash = ?report.manifest_hash,
            protocol_hash = %report.protocol_hash,
            proof_size_bytes = report.proof_size_bytes,
            zero_knowledge = report.privacy_profile.zero_knowledge,
            admission_eligible = report.privacy_profile.admission_eligible,
            "leaf proof verified"
        );

        Ok(())
    }

    fn validate_domain_manifest(
        domain: &DomainBinding,
        manifest: &ProofBackendManifest,
    ) -> Result<()> {
        if manifest.protocol_version != domain.version {
            return Err(Error::InvalidConfig(format!(
                "proof manifest protocol version mismatch: expected {}, got {}",
                domain.version, manifest.protocol_version
            )));
        }
        if manifest.admission_domain_id != domain.admission_domain_id {
            return Err(Error::InvalidConfig(format!(
                "proof manifest admission domain mismatch: expected {}, got {}",
                domain.admission_domain_id, manifest.admission_domain_id
            )));
        }
        if manifest.fork_ruleset_id.as_ref() != domain.fork_ruleset_id.as_ref() {
            return Err(Error::InvalidConfig(format!(
                "proof manifest fork ruleset mismatch: expected {:?}, got {:?}",
                domain.fork_ruleset_id, manifest.fork_ruleset_id
            )));
        }
        Ok(())
    }

    fn validate_proof_report(
        &self,
        report: &ProofReport,
        envelope: &TxEnvelope,
        inputs: &LeafPublicInputs,
    ) -> Result<()> {
        let manifest = self.leaf_verifier.manifest();
        let expected_privacy = PrivacyProfile::from_manifest(manifest);
        if report.backend_kind != manifest.backend_kind
            || report.proof_mode != manifest.proof_mode
            || report.manifest_hash != manifest.manifest_hash()
            || report.protocol_hash != manifest.protocol_hash()?
            || report.public_input_hash != manifest.leaf_public_inputs_hash(inputs)?
            || report.proof_size_bytes != envelope.leaf_proof().data.len()
            || report.privacy_profile != expected_privacy
        {
            return Err(Error::ProofVerification(
                VerifyError::InternalVerifierError(
                    "proof report does not match configured verifier or public inputs".into(),
                ),
            ));
        }
        Ok(())
    }
}
