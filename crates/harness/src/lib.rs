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
    AccountStateRecord, BlockLifecycleRecord, ChainEventRecord, ClaimBoundary, ErrorRecord,
    FilteringRecord, HarnessArtifactBundle, HarnessManifest, HarnessRunDescriptor,
    HarnessStreamConfigRecord, HarnessSummary, HostMetadata, InclusionCandidateRecord,
    InclusionRecord, LifecycleRecorder, LifecycleRecords, OpenedPayloadDiagnosticRecord,
    OpeningLifecycleRecord, PoolMetricsRecord, ProjectionLinkRecord, SchedulerDecisionRecord,
    StepMeasurement, TxLifecycleRecord, WitnessLifecycleRecord, write_artifact_bundle,
};
pub use backend::{
    AnchorPolicy, BackendCapabilities, ChainBackendKind, HarnessBackend, LocalBackend, LocalEnv,
    LocalUserSpec, SharedSignerWitnessProvider, SharedWitnessProvider,
};
pub use error::{HarnessError, HarnessResult};
pub use prover::HarnessLeafProver;
pub use runtime::{HarnessRunConfig, HarnessRuntime};
pub use scenario::{
    LocalBaseFeePolicy, LocalBuilderPolicy, LocalStreamClockMode, LocalStreamConfig,
    LocalStreamScenario, Scenario, ScenarioReport, Workload, WorkloadKind,
};
pub use tx_source::{
    GeneratedEip1559TxSource, SignedTxSource, StaticSignedTxSource, TxSourceContext, TxSourceOutput,
};
pub use user::{HarnessUser, HarnessUserManifest, HarnessUserTxRequest};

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
    async fn local_stream_scenario_uses_client_prepare_and_pool_submit() {
        let domain = ghostpool_primitives::DomainBinding::local();
        let env = LocalEnv::with_generated_users(domain.clone(), 2).unwrap();
        let users_manifest = env
            .users
            .iter()
            .map(|user| user.manifest("generated-eip1559", "anchor-account-state"))
            .collect::<Vec<_>>();
        let backend: Arc<dyn HarnessBackend> = env.backend.clone();
        let prover =
            HarnessLeafProver::InsecureNative(InsecureNativeProver::for_domain(&domain).unwrap());
        let proof_manifest = prover.manifest().clone();
        let recorder = LifecycleRecorder::new();
        let run = HarnessRunDescriptor {
            scenario: "local-stream".into(),
            workload: "stream-duration:2".into(),
            stream_config: Some(HarnessStreamConfigRecord {
                blocks: 1,
                txs_per_block: 2,
                builder_capacity: 2,
                max_in_flight_per_user: 1,
                inclusion_policy: "fifo".into(),
                clock: "virtual".into(),
                block_time_secs: 12,
                block_time_ms: 12_000,
                state_projection: "nonce-only".into(),
                opening_policy: "none".into(),
                anchor_confirmations: 0,
                base_fee_policy: "constant".into(),
                seed: 0,
            }),
            chain_backend: backend.label().into(),
            chain_backend_kind: backend.kind(),
            backend_capabilities: backend.capabilities(),
            event_source: "local-synthetic".into(),
            tx_source: "generated".into(),
            prover: prover.label().into(),
            opening_source: "none".into(),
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
        let mut scenario = LocalStreamScenario::new(LocalStreamConfig {
            blocks: 1,
            txs_per_block: 2,
            builder_capacity: 2,
            ..LocalStreamConfig::default()
        });

        let report = scenario
            .run(
                &mut runtime,
                Workload {
                    kind: WorkloadKind::StreamDuration,
                    tx_count: 2,
                },
            )
            .await
            .unwrap();

        assert_eq!(report.status, "completed");
        assert!(
            report
                .steps
                .iter()
                .any(|step| step.step_id == "prepare-0-0")
        );
        assert!(report.steps.iter().any(|step| step.step_id == "submit-0-1"));
        let records = recorder.snapshot();
        assert!(!records.events.is_empty());
        assert!(!records.txs.is_empty());
        assert!(records.openings.is_empty());
        assert!(records.opened_payload_diagnostics.is_empty());
        assert!(
            records
                .filtering
                .last()
                .is_some_and(|record| record.candidate_count_before > 0)
        );
        assert_eq!(
            records
                .filtering
                .last()
                .map(|record| record.candidate_count_after),
            Some(0)
        );
        assert!(runtime.users[0].should_skip_anchor_nonce(7));
        assert!(runtime.users[1].should_skip_anchor_nonce(7));
        assert_eq!(records.blocks.len(), 1);
        assert_eq!(records.inclusion_candidates.len(), 2);
        assert_eq!(records.inclusions.len(), 2);
        assert_eq!(records.projection_links.len(), 2);
        assert_eq!(records.account_state.len(), 2);
        assert_eq!(records.pool_metrics.len(), 1);
        assert!(
            records
                .txs
                .iter()
                .all(|record| record.privacy_class == "restricted-diagnostic")
        );
        assert!(
            records
                .inclusion_candidates
                .iter()
                .all(|record| record.privacy_class == "builder-visible-simulation")
        );
        assert!(
            records
                .blocks
                .iter()
                .all(|record| record.privacy_class == "stream-metrics")
        );
        assert!(
            records
                .filtering
                .iter()
                .all(|record| record.privacy_class == "stream-metrics")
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
            "blocks.jsonl",
            "scheduler.jsonl",
            "txs.jsonl",
            "witnesses.jsonl",
            "inclusions.jsonl",
            "projection_links.jsonl",
            "account_state.jsonl",
            "pool_metrics.jsonl",
            "filtering.jsonl",
            "outputs/inclusion_candidates.jsonl",
        ] {
            let path = dir.path().join(relative);
            assert!(
                std::fs::metadata(&path).unwrap().len() > 0,
                "{relative} should contain lifecycle records"
            );
        }
        for relative in [
            "openings.jsonl",
            "errors.jsonl",
            "outputs/opened_payload_diagnostics.jsonl",
        ] {
            let path = dir.path().join(relative);
            assert!(std::fs::metadata(&path).is_ok(), "{relative} should exist");
        }
        assert_builder_safe_file(dir.path().join("outputs/inclusion_candidates.jsonl"));
        assert_builder_safe_file(dir.path().join("inclusions.jsonl"));
    }

    fn assert_builder_safe_file(path: std::path::PathBuf) {
        let contents = std::fs::read_to_string(&path).unwrap();
        for (line_index, line) in contents.lines().enumerate() {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            let object = value.as_object().unwrap();
            for forbidden in [
                "sender",
                "nonce",
                "address",
                "user_label",
                "signed_tx_len",
                "ciphertext_hash",
                "payload_len",
                "payload_hash",
                "projection_record_id",
            ] {
                assert!(
                    !object.contains_key(forbidden),
                    "{} line {} unexpectedly contains hidden field {forbidden}",
                    path.display(),
                    line_index + 1
                );
            }
            assert_eq!(
                object.get("privacy_class").and_then(|value| value.as_str()),
                Some("builder-visible-simulation")
            );
        }
    }
}
