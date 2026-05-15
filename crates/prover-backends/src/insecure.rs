//! Native-checking insecure prover backend.
//!
//! This backend checks the native statement and emits deterministic insecure
//! proof bytes. It is useful for local harness and integration runs, but it is
//! not a zero-knowledge proof system and is never production-admissible.

use std::time::Instant;

use async_trait::async_trait;
use ghostpool_primitives::{DomainBinding, EncryptionBindingSuiteId};
use ghostpool_proof_types::{ProofBackendManifest, ProofMode};
use ghostpool_prover::{
    LeafProver, LeafProvingOutput, LeafProvingRequest, ProverError, ProverPrivacyProfile,
    ProverReport, ProverResult,
};
use ghostpool_statement::{
    LeafWitness, NativeChecker, NativeStatementChecker, StatementConfig, StatementLimits,
};
use ghostpool_verifier_backends::InsecureFixtureVerifier;

use crate::{ProverBackendError, ProverBackendResult};

/// Native-checking insecure prover for fast local and harness runs.
#[derive(Debug, Clone)]
pub struct InsecureNativeProver {
    manifest: ProofBackendManifest,
}

impl InsecureNativeProver {
    /// Build an insecure prover that uses the production ECIES binding for a domain.
    pub fn for_domain(domain: &DomainBinding) -> ProverBackendResult<Self> {
        let mut manifest = ProofBackendManifest::insecure_fixture();
        manifest.proof_mode = ProofMode::Fixture;
        manifest.admission_domain_id = domain.admission_domain_id;
        manifest.fork_ruleset_id = domain.fork_ruleset_id.clone();
        manifest.encryption_binding_suite_id =
            EncryptionBindingSuiteId::secp256k1_ecies_chacha20poly1305_sha256_v1();
        manifest.notes =
            Some("insecure native proof; native statement checked, not zero-knowledge".into());
        Self::with_manifest(manifest)
    }

    /// Build an insecure native prover for an explicit fixture manifest.
    pub fn with_manifest(manifest: ProofBackendManifest) -> ProverBackendResult<Self> {
        manifest
            .validate_common_invariants()
            .map_err(ProverBackendError::ManifestMismatch)?;
        if !manifest.is_insecure_fixture() {
            return Err(ProverBackendError::ManifestMismatch(
                "insecure native prover requires an insecure fixture manifest".into(),
            ));
        }
        Ok(Self { manifest })
    }

    /// Build the matching insecure verifier.
    pub fn verifier(&self) -> ProverBackendResult<InsecureFixtureVerifier> {
        InsecureFixtureVerifier::with_manifest(self.manifest.clone())
            .map_err(|err| ProverBackendError::ManifestMismatch(err.to_string()))
    }
}

#[async_trait]
impl LeafProver<LeafWitness> for InsecureNativeProver {
    fn manifest(&self) -> &ProofBackendManifest {
        &self.manifest
    }

    async fn prove(
        &self,
        request: LeafProvingRequest<LeafWitness>,
    ) -> ProverResult<LeafProvingOutput> {
        let started = Instant::now();
        let checker = NativeChecker::new(StatementConfig {
            admission_domain_id: self.manifest.admission_domain_id,
            chain_id: request.inputs.chain_id,
            protocol_version: request.inputs.protocol_version,
            protocol_binding: self.manifest.protocol_binding(),
            allow_insecure_fixture_encryption_binding: false,
            limits: StatementLimits::default(),
        });
        checker
            .check(&request.witness, &request.inputs)
            .map_err(|err| ProverError::WitnessRejected(err.to_string()))?;

        let proof = ghostpool_verifier_backends::fixtures::make_insecure_leaf_proof_with_manifest(
            &self.manifest,
            &request.inputs,
        )
        .map_err(|err| ProverError::Backend(err.to_string()))?;
        let report = ProverReport::new(
            &self.manifest,
            &proof,
            &request.inputs,
            started.elapsed(),
            ProverPrivacyProfile {
                local_prover: true,
                remote_witness_disclosure: false,
                witness_disclosure: "local insecure native prover; no remote witness disclosure"
                    .into(),
            },
        )?
        .with_warning("insecure native proof is deterministic and not zero-knowledge");
        Ok(LeafProvingOutput { proof, report })
    }
}

#[cfg(test)]
mod tests {
    use ghostpool_primitives::DomainBinding;
    use ghostpool_prover::LeafProvingRequest;
    use ghostpool_statement::test_utils::production_fixture_with_protocol_binding;
    use ghostpool_verifier::LeafVerifier;

    use super::*;

    #[tokio::test]
    async fn insecure_native_proof_verifies_with_matching_manifest() {
        let prover = InsecureNativeProver::for_domain(&DomainBinding::local()).unwrap();
        let fixture =
            production_fixture_with_protocol_binding(prover.manifest().protocol_binding());

        let output = prover
            .prove(LeafProvingRequest {
                inputs: fixture.inputs.clone(),
                witness: fixture.witness,
            })
            .await
            .unwrap();
        let verifier = prover.verifier().unwrap();
        let report = verifier
            .verify(&output.proof, &fixture.inputs)
            .await
            .unwrap();

        assert_eq!(report.manifest_hash, prover.manifest().manifest_hash());
    }
}
