//! Scenario harness for GhostPool integration and experiment runs.
//!
//! The harness models one shared chain/validator environment with many
//! independent user clients. Backends provide chain events, public anchors, and
//! exact-block private witnesses; users provide signed transactions and their
//! own local signing witness boundary.

pub mod artifact;
pub mod backend;
pub mod error;
pub mod prover;
pub mod runtime;
pub mod scenario;
pub mod tx_source;
pub mod user;

pub use artifact::{
    BuilderPayloadRecord, ChainEventRecord, ClaimBoundary, FilteringRecord, HarnessArtifactBundle,
    HarnessManifest, HarnessRunDescriptor, HarnessSummary, HostMetadata, LifecycleRecorder,
    LifecycleRecords, OpeningLifecycleRecord, StepMeasurement, TxLifecycleRecord,
    WitnessLifecycleRecord, write_artifact_bundle,
};
pub use backend::{
    AnchorPolicy, BackendCapabilities, ChainBackendKind, HarnessBackend, LocalBackend, LocalEnv,
    LocalUserSpec, SharedSignerWitnessProvider, SharedWitnessProvider,
};
pub use error::{HarnessError, HarnessResult};
pub use prover::HarnessLeafProver;
pub use runtime::{HarnessRunConfig, HarnessRuntime};
pub use scenario::{EncryptedTxScenario, Scenario, ScenarioReport, Workload, WorkloadKind};
pub use tx_source::{
    GeneratedEip1559TxSource, SignedTxSource, StaticSignedTxSource, TxSourceContext, TxSourceOutput,
};
pub use user::{HarnessUser, HarnessUserManifest};

#[cfg(feature = "json-rpc")]
pub use backend::JsonRpcHarnessBackend;

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ghostpool_prover::LeafProver;
    use ghostpool_prover_backends::insecure::InsecureNativeProver;

    use super::*;

    #[test]
    fn local_env_builds_many_users() {
        let env = LocalEnv::with_generated_users(ghostpool_primitives::DomainBinding::local(), 3)
            .unwrap();

        assert_eq!(env.users.len(), 3);
        assert_eq!(env.backend.snapshot().accounts.len(), 3);
    }

    #[test]
    fn recorded_backend_fails_fast_without_replay_events() {
        let backend = backend::RecordedBackend::empty(ghostpool_primitives::DomainBinding::local());
        assert!(matches!(
            backend.chain_event_source(),
            Err(HarnessError::Unsupported(_))
        ));
    }

    #[tokio::test]
    async fn encrypted_tx_scenario_uses_client_prepare_and_pool_submit() {
        let domain = ghostpool_primitives::DomainBinding::local();
        let env = LocalEnv::with_generated_users(domain.clone(), 2).unwrap();
        let users_manifest = env
            .users
            .iter()
            .map(|user| user.manifest("generated-eip1559", "fixed-starting-nonce"))
            .collect::<Vec<_>>();
        let backend: Arc<dyn HarnessBackend> = env.backend.clone();
        let prover =
            HarnessLeafProver::InsecureNative(InsecureNativeProver::for_domain(&domain).unwrap());
        let proof_manifest = prover.manifest().clone();
        let recorder = LifecycleRecorder::new();
        let run = HarnessRunDescriptor {
            scenario: "encrypted-tx".into(),
            workload: "batch-n:2".into(),
            chain_backend: backend.label().into(),
            chain_backend_kind: backend.kind(),
            backend_capabilities: backend.capabilities(),
            event_source: "local-synthetic".into(),
            tx_source: "generated".into(),
            prover: prover.label().into(),
            opening_source: "local-ecies-recipient-secret".into(),
            confirmation_source: backend.confirmation_label().into(),
            chain_id: domain.chain_id,
            protocol_version: domain.version,
            admission_domain_id: domain.admission_domain_id,
            proof_manifest_hash: proof_manifest.manifest_hash(),
            proof_backend_kind: proof_manifest.backend_kind.clone(),
            proof_mode: proof_manifest.proof_mode.clone(),
            commitment_suite_id: proof_manifest.commitment_suite_id.clone(),
            nullifier_h2c_suite_id: proof_manifest.nullifier_h2c_suite_id.clone(),
            encryption_binding_suite_id: proof_manifest.encryption_binding_suite_id.clone(),
            users: users_manifest,
        };
        let mut runtime = HarnessRuntime::new(
            HarnessRunConfig::default(),
            backend,
            prover,
            env.users,
            recorder.clone(),
        )
        .unwrap();
        let mut scenario = EncryptedTxScenario;

        let report = scenario
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::BatchN,
                    tx_count: 2,
                },
            )
            .await
            .unwrap();

        assert_eq!(report.status, "completed");
        assert!(report.steps.iter().any(|step| step.step_id == "prepare-0"));
        assert!(report.steps.iter().any(|step| step.step_id == "submit-1"));
        let records = recorder.snapshot();
        assert!(!records.events.is_empty());
        assert!(!records.txs.is_empty());
        assert!(!records.openings.is_empty());
        assert!(
            records
                .outputs
                .iter()
                .any(|record| record.phase == "before-confirmation")
        );
        assert!(
            records
                .filtering
                .last()
                .is_some_and(|record| record.builder_ready_before > 0)
        );
        assert_eq!(
            records
                .filtering
                .last()
                .map(|record| record.builder_ready_after),
            Some(0)
        );

        let summary = HarnessSummary {
            runs: 1,
            successful_runs: 1,
            reports: vec![report],
        };
        let manifest = HarnessManifest::from_descriptor(vec!["harness-test".into()], run, &records);
        let dir = tempfile::tempdir().unwrap();
        write_artifact_bundle(dir.path(), &manifest, &summary, &records).unwrap();
        for relative in [
            "events.jsonl",
            "txs.jsonl",
            "witnesses.jsonl",
            "openings.jsonl",
            "filtering.jsonl",
            "outputs/builder_payloads.jsonl",
        ] {
            let path = dir.path().join(relative);
            assert!(
                std::fs::metadata(&path).unwrap().len() > 0,
                "{relative} should contain lifecycle records"
            );
        }
    }
}
